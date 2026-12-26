package vfs

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

// errTransferAborted is the reason a pipe is closed when an upload is
// abandoned. The API sees a broken body and the session is aborted, so
// nothing is committed.
var errTransferAborted = errors.New("transfer aborted")

// Filewrite opens a file for writing: create, replace, resume, append, and
// writes at any offset, as OpenSSH's sftp-server allows.
func (f *FS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return f.openWriter(r)
}

// OpenFile opens a file for reading and writing (sshfs, editors). Reads see
// the handle's own writes.
func (f *FS) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	return f.openWriter(r)
}

// openWriter checks the open flags against the file and starts an edit
// session on it. The file changes only when the handle is closed, atomically.
func (f *FS) openWriter(r *sftp.Request) (*writer, error) {
	ctx := r.Context()
	flags := r.Pflags()
	loc, err := f.resolveWrite(ctx, r.Filepath)
	if err != nil {
		return nil, err
	}
	files := f.filesFor(loc)
	exists := true
	var size int64
	e, err := files.Probe(ctx, loc.rest, "write")
	switch {
	case errors.Is(err, apiclient.ErrNotFound):
		exists = false
	case err != nil:
		return nil, f.fail("write stat", err)
	case e.Dir:
		return nil, failure("is a directory")
	default:
		size = e.Size
	}
	if exists && flags.Excl {
		return nil, failure("file exists")
	}
	if !exists && !flags.Creat {
		return nil, sftp.ErrSSHFxNoSuchFile
	}
	release, ok := f.limiter.Acquire(f.user)
	if !ok {
		return nil, failure("too many concurrent transfers")
	}
	keep := exists && !flags.Trunc
	exclusive := flags.Excl || loc.uid != "" && !exists
	edit, err := files.OpenEdit(ctx, loc.rest, keep, exclusive)
	if err != nil {
		release()
		return nil, f.fail("open", err)
	}
	if !keep {
		size = 0
	} else if edit.OpenSize != nil {
		// An intent probe deliberately omits the size. Append to the
		// copy the agent opened, even if the file grew after the probe.
		size = *edit.OpenSize
	}
	f.forgetFile(loc)
	w := &writer{
		ctx:      ctx,
		fs:       f,
		files:    files,
		edit:     edit,
		loc:      loc,
		release:  release,
		create:   !exists || flags.Trunc,
		append:   flags.Append,
		size:     size,
		openSize: size,
		pending:  make(map[int64][]byte),
	}
	f.trackWriter(w)
	return w, nil
}

// Limits on how far out of order a client's writes may arrive and still
// join the current stream. pkg/sftp handles write packets on a pool of
// workers, so pipelined writes from one client reach WriteAt a few chunks out
// of order. Such chunks are held until the gap before them is filled. A chunk
// outside the window ends the stream and is written on its own, so writes
// at any offset work; the window only keeps ordinary uploads in one request.
const (
	maxReorderBytes  = 4 << 20 // furthest a chunk may start beyond the next expected offset, and the cap on held bytes
	maxReorderChunks = 128     // most chunks held at once
)

// writer is an open write handle: an edit session on the agent. Sequential
// bytes go to the session through one streamed PUT (an io.Pipe), so an
// upload costs one request like before; a write elsewhere ends that stream
// and is sent on its own. Close commits the session, which replaces the file
// atomically; an aborted transfer aborts it and the file stays as it was.
type writer struct {
	ctx      context.Context
	fs       *FS
	files    *apiclient.Files
	edit     *apiclient.Edit
	loc      location
	release  func()
	create   bool  // a new or truncated file: a write-less close still commits it (empty)
	append   bool  // writes go to the end of the file (see WriteAt)
	openSize int64 // size when the file was opened
	aborted  atomic.Bool

	mu           sync.Mutex // guards the fields below
	closed       bool
	closeErr     error
	wrote        bool  // the content changed (a write or a truncate)
	size         int64 // current size of the session's copy
	streaming    bool
	next         int64                         // offset the stream expects next
	pw           atomic.Pointer[io.PipeWriter] // the running stream's pipe; read by abort without mu
	finished     chan struct{}                 // closed when the stream goroutine has returned
	streamErr    error                         // result of the stream; written before finished closes
	pending      map[int64][]byte              // chunks ahead of the stream, held until it reaches them
	order        []int64                       // offsets of pending in the order they arrived
	pendingBytes int
	attrs        apiclient.Attrs // mode and times set while open, applied after the commit
	hasAttrs     bool
}

// WriteAt implements io.WriterAt. A chunk at the stream's position blocks
// until the stream has taken the bytes, which gives the client backpressure.
func (w *writer) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.usable(); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, failure("negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if w.append && off < w.openSize {
		// SSH_FXF_APPEND: a write inside the content the file had when it
		// was opened goes to the end, as with O_APPEND. A write past it keeps
		// its offset: pkg/sftp's workers can hand over a client's pipelined
		// appends (OpenSSH "reput") out of order, and their offsets are the
		// right places.
		off = w.size
	}
	if off > math.MaxInt64-int64(len(p)) {
		w.abort(errTransferAborted)
		return 0, sftp.ErrSSHFxOpUnsupported
	}
	w.wrote = true
	end := off + int64(len(p))
	w.size = max(w.size, end)
	switch {
	case w.streaming && off == w.next && !w.overlapsPending(off, end):
		if err := w.push(p); err != nil {
			return 0, err
		}
		if err := w.drain(); err != nil {
			return len(p), err
		}
	case w.streaming && off > w.next && end-w.next <= maxReorderBytes &&
		len(w.pending) < maxReorderChunks && len(p) <= maxReorderBytes-w.pendingBytes &&
		!w.overlapsPending(off, end):
		w.pending[off] = append([]byte(nil), p...)
		w.order = append(w.order, off)
		w.pendingBytes += len(p)
	default:
		// Anywhere else: finish the current stream and the held chunks, so
		// the session holds every earlier byte in the order it was written,
		// and start a new stream here.
		if err := w.endStream(); err != nil {
			return 0, err
		}
		w.begin(off)
		if err := w.push(p); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// overlapsPending reports whether [off, end) overlaps a held chunk. Such a
// write must not overtake the older held bytes.
func (w *writer) overlapsPending(off, end int64) bool {
	for o, c := range w.pending {
		if off < o+int64(len(c)) && o < end {
			return true
		}
	}
	return false
}

// usable refuses writes on a closed or aborted handle. The caller holds mu.
func (w *writer) usable() error {
	if w.closed {
		return failure("file closed")
	}
	if w.aborted.Load() {
		return failure("transfer aborted")
	}
	return nil
}

// begin starts a stream into the session at off. The caller holds mu.
func (w *writer) begin(off int64) {
	pr, pw := io.Pipe()
	w.pw.Store(pw)
	w.streaming = true
	w.next = off
	w.streamErr = nil
	finished := make(chan struct{})
	w.finished = finished
	go func() {
		err := w.edit.Write(w.ctx, off, pr, -1)
		if err != nil {
			w.streamErr = w.fs.fail("write", err)
			_ = pr.CloseWithError(w.streamErr)
		} else {
			_ = pr.Close()
		}
		close(finished)
	}()
}

// push writes one chunk to the stream at its current position.
func (w *writer) push(p []byte) error {
	n, err := w.pw.Load().Write(p)
	w.next += int64(n)
	count(w.fs.onBytes, "write", n)
	if err != nil {
		// The stream ended early, for example with 413 or 507. Its error is
		// the one to report.
		<-w.finished
		w.streaming = false
		w.aborted.Store(true)
		return w.streamFailure()
	}
	return nil
}

// drain streams every held chunk that now continues the stream.
func (w *writer) drain() error {
	for {
		chunk, ok := w.pending[w.next]
		if !ok {
			return nil
		}
		// The pending bytes and their order must stay bounded together.
		// A long stream may fill and drain this window many times.
		if i := slices.Index(w.order, w.next); i >= 0 {
			w.order = slices.Delete(w.order, i, i+1)
		}
		delete(w.pending, w.next)
		w.pendingBytes -= len(chunk)
		if err := w.push(chunk); err != nil {
			return err
		}
	}
}

// endStream finishes the current stream and writes any held chunks on their
// own, so the session holds every byte written so far. The caller holds mu.
func (w *writer) endStream() error {
	if w.streaming {
		_ = w.pw.Load().Close()
		<-w.finished
		w.streaming = false
		if w.streamErr != nil {
			w.aborted.Store(true)
			return w.streamErr
		}
	}
	for _, off := range w.order {
		chunk, ok := w.pending[off]
		if !ok {
			continue
		}
		if err := w.edit.WriteAt(w.ctx, chunk, off); err != nil {
			w.abort(errTransferAborted)
			return w.fs.fail("write", err)
		}
		count(w.fs.onBytes, "write", len(chunk))
	}
	clear(w.pending)
	w.order = w.order[:0]
	w.pendingBytes = 0
	return nil
}

// streamFailure is the error to report once the stream has ended with an
// error. Call it only after finished is closed.
func (w *writer) streamFailure() error {
	if w.streamErr != nil {
		return w.streamErr
	}
	return failure("transfer failed")
}

// abort marks the transfer as abandoned and breaks a running stream. It does
// not take mu, so it is safe during a blocked WriteAt. Close then aborts the
// session.
func (w *writer) abort(err error) {
	w.aborted.Store(true)
	if pw := w.pw.Load(); pw != nil {
		_ = pw.CloseWithError(err)
	}
}

// TransferError is called by pkg/sftp when the connection fails mid-transfer.
// It abandons the upload, so the half-written file is not committed.
func (w *writer) TransferError(err error) {
	if err == nil {
		err = errTransferAborted
	}
	w.abort(err)
}

// ReadAt reads the handle's current content, its own writes included.
func (w *writer) ReadAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.usable(); err != nil {
		return 0, err
	}
	if off < 0 || off > math.MaxInt64-int64(len(p)) {
		return 0, sftp.ErrSSHFxOpUnsupported
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.endStream(); err != nil {
		return 0, err
	}
	n, err := w.edit.ReadAt(w.ctx, p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, w.fs.fail("read", err)
	}
	count(w.fs.onBytes, "read", n)
	return n, err
}

// Sync flushes what was written so far to the volume (fsync@openssh.com).
func (w *writer) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.usable(); err != nil {
		return err
	}
	if err := w.endStream(); err != nil {
		return err
	}
	return w.fs.fail("fsync", w.edit.Sync(w.ctx))
}

// Size reports the current size of the handle's content.
func (w *writer) Size() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.size
}

// setAttrs applies a setstat on the open file: the size at once (in the
// session), mode and times after the commit, so the commit does not see the
// file changed under it.
func (w *writer) setAttrs(a apiclient.Attrs) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.usable(); err != nil {
		return err
	}
	if a.Size != nil {
		if err := w.endStream(); err != nil {
			return err
		}
		if err := w.edit.Truncate(w.ctx, *a.Size); err != nil {
			return w.fs.fail("truncate", err)
		}
		w.size = *a.Size
		w.wrote = true
	}
	if a.Mode != nil {
		w.attrs.Mode, w.hasAttrs = a.Mode, true
	}
	if a.Atime != nil {
		w.attrs.Atime, w.hasAttrs = a.Atime, true
	}
	if a.Mtime != nil {
		w.attrs.Mtime, w.hasAttrs = a.Mtime, true
	}
	return nil
}

// Close ends the handle. A clean end commits the session, then applies the
// mode and times set while the file was open. An aborted transfer aborts the
// session. An existing file opened without truncation and never changed is
// left as it was. Close is idempotent.
func (w *writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.closeErr
	}
	w.closed = true
	defer w.release()
	defer w.fs.forgetFile(w.loc)
	defer w.fs.untrackWriter(w)
	var err error
	if !w.aborted.Load() {
		err = w.endStream()
	}
	switch {
	case w.aborted.Load() || err != nil:
		if w.streaming {
			_ = w.pw.Load().CloseWithError(errTransferAborted)
			<-w.finished
			w.streaming = false
		}
		_ = w.edit.Abort(context.WithoutCancel(w.ctx))
		w.closeErr = failure("transfer aborted")
		if err != nil {
			w.closeErr = err
		}
	case !w.wrote && !w.create:
		w.closeErr = w.fs.fail("close", w.edit.Abort(w.ctx))
		if w.closeErr == nil && w.hasAttrs {
			w.closeErr = w.fs.fail("setstat", w.files.SetAttr(w.ctx, w.loc.rest, w.attrs))
		}
	default:
		w.closeErr = w.fs.fail("commit", w.edit.Commit(w.ctx))
		if w.closeErr == nil && w.hasAttrs {
			w.closeErr = w.fs.fail("setstat", w.files.SetAttr(w.ctx, w.loc.rest, w.attrs))
		}
	}
	return w.closeErr
}
