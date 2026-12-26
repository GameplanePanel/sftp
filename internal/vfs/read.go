package vfs

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

// Fileread opens a file for reading. The file is stat'ed first so a missing
// path, a directory or a virtual node fails at open with the right status.
// The transfer slot taken here is released by Close.
func (f *FS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	ctx := r.Context()
	loc, err := f.resolve(ctx, r.Filepath)
	if err != nil {
		return nil, err
	}
	if loc.virtual() {
		return nil, failure("is a directory")
	}
	release, ok := f.limiter.Acquire(f.user)
	if !ok {
		return nil, failure("too many concurrent transfers")
	}
	files := f.filesFor(loc)
	e, err := files.Probe(ctx, loc.rest, "read")
	if err != nil {
		release()
		return nil, f.fail("read stat", err)
	}
	if e.Dir {
		release()
		return nil, failure("is a directory")
	}
	return &readerAt{
		ctx:     ctx,
		fs:      f,
		files:   files,
		path:    loc.rest,
		size:    e.Size,
		release: release,
		pinned:  loc.uid != "",
	}, nil
}

// readerAt reuses the download for contiguous and nearby pipelined reads.
// A seek outside the stream and its skipped bytes opens a new Range request.
type readerAt struct {
	pinned  bool
	ctx     context.Context
	fs      *FS
	files   *apiclient.Files
	path    string
	size    int64 // size at open; the stream is not reopened past it
	release func()

	mu        sync.Mutex // guards the fields below and serialises reads
	lastRead  time.Time  // last read completion, for idle detection
	verified  time.Time  // start of the most recent authorized download or probe
	cur       io.ReadCloser
	pos       int64 // offset the next byte of cur comes from
	closed    bool
	held      []heldRange // bytes read past while jumping ahead, for late reads
	heldBytes int
}

// Limits for pipelined reads. pkg/sftp handles read packets on a pool of
// workers, so a client's sequential reads can arrive slightly out of order.
// A read a short way ahead of the stream skips forward and keeps the skipped
// bytes, so the read that arrives late is served from memory instead of
// reopening the download.
const (
	maxSkipBytes  = 2 << 20 // largest forward gap bridged on the open stream
	maxHeldBytes  = 4 << 20 // total size of retained backing buffers
	maxHeldRanges = 128     // bound lookups when a client skips many small gaps

	// Buffered bytes must never rely on an authorization older than
	// five seconds. Tolerate short pauses between pipelined batches.
	readRecheckInterval = 5 * time.Second
	readIdleInterval    = 2 * time.Second
)

// heldRange is a run of file bytes read past and kept for a later ReadAt.
type heldRange struct {
	off    int64
	data   []byte
	buffer *heldBuffer
}

// Splitting a gap keeps its original allocation alive. Charge it exactly
// once until the last fragment is consumed or evicted.
type heldBuffer struct {
	bytes int
	refs  int
}

// ReadAt implements io.ReaderAt. A short result always comes with a non-nil
// error, as the ReaderAt contract requires.
func (r *readerAt) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, failure("file closed")
	}
	if off < 0 {
		return 0, failure("negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off > math.MaxInt64-int64(len(p)) || (r.size >= 0 && off >= r.size) {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		r.dropBuffers()
		return 0, r.fs.fail("read", err)
	}
	i := r.heldIndex(off, len(p))
	if r.pinned {
		// Measure idle time after the download or probe finishes. The
		// separate authorization deadline still includes time on the wire.
		defer func() { r.lastRead = time.Now() }()
		if err := r.checkRead(off, i >= 0); err != nil {
			return 0, err
		}
	}
	if i >= 0 {
		r.takeHeld(i, p, off)
		return len(p), nil
	}
	n, err := r.readStream(p, off)
	if !r.pinned || n == 0 {
		return n, err
	}
	// A partial packet can outlive its authorization while closing the
	// first body or resuming the range. pkg/sftp sends a prefix with EOF.
	if err != nil && !errors.Is(err, io.EOF) {
		r.dropBuffers()
		clear(p[:n])
		return 0, err
	}
	if check := r.confirmBytes(); check != nil {
		clear(p[:n])
		return 0, check
	}
	return n, err
}

func (r *readerAt) readStream(p []byte, off int64) (int, error) {
	n := 0
	retried := false
	for n < len(p) {
		pos := off + int64(n)
		if r.size >= 0 && pos >= r.size {
			return n, io.EOF
		}
		if r.cur != nil && pos > r.pos && pos-r.pos <= maxSkipBytes {
			r.skipTo(pos)
		}
		if r.cur == nil || r.pos != pos {
			if err := r.open(pos); err != nil {
				return n, err
			}
		}
		m, err := r.cur.Read(p[n:])
		n += m
		r.pos += int64(m)
		count(r.fs.onBytes, "read", m)
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) && (r.size < 0 || r.pos >= r.size) {
			if n == len(p) {
				return n, nil
			}
			return n, io.EOF
		}
		// The stream broke, or ended before the size seen at open. Retry once
		// from the current offset; a second failure is reported.
		r.dropCur()
		if retried {
			return n, failure("transfer interrupted")
		}
		retried = true
	}
	return n, nil
}

func (r *readerAt) confirmBytes() error {
	if err := r.ctx.Err(); err != nil {
		r.dropBuffers()
		return r.fs.fail("read", err)
	}
	if time.Since(r.verified) < readRecheckInterval {
		return nil
	}
	return r.probeRead()
}

func (r *readerAt) checkRead(off int64, held bool) error {
	now := time.Now()
	idle := now.Sub(r.lastRead) >= readIdleInterval
	// A fresh Range request authorizes itself. Only recheck separately
	// when this read can use held data or the existing HTTP body.
	if !held && (r.cur == nil || off < r.pos || off-r.pos > maxSkipBytes) {
		return nil
	}
	if !idle && now.Sub(r.verified) < readRecheckInterval {
		return nil
	}
	return r.probeRead()
}

func (r *readerAt) probeRead() error {
	now := time.Now()
	if _, err := r.files.Probe(r.ctx, r.path, "read"); err != nil {
		r.dropBuffers()
		return r.fs.fail("read", err)
	}
	if r.ctx.Err() != nil || time.Since(now) >= readRecheckInterval {
		r.dropBuffers()
		return sftp.ErrSSHFxFailure
	}
	r.verified = now
	return nil
}

// skipTo reads the open stream forward to pos and keeps the bytes it passes.
// If the stream breaks, it is dropped and the caller reopens at pos.
func (r *readerAt) skipTo(pos int64) {
	gap := make([]byte, pos-r.pos)
	m, err := io.ReadFull(r.cur, gap)
	count(r.fs.onBytes, "read", m)
	if err != nil {
		r.dropCur()
		return
	}
	r.hold(r.pos, gap)
	r.pos = pos
}

// hold keeps skipped bytes, dropping the oldest when over the cap.
func (r *readerAt) hold(off int64, data []byte) {
	buffer := &heldBuffer{bytes: len(data), refs: 1}
	r.held = append(r.held, heldRange{off: off, data: data, buffer: buffer})
	r.heldBytes += len(data)
	r.trimHeld()
}

func (r *readerAt) trimHeld() {
	for r.heldBytes > maxHeldBytes || len(r.held) > maxHeldRanges {
		r.removeHeld(0)
	}
}

func (r *readerAt) removeHeld(i int) {
	buffer := r.held[i].buffer
	buffer.refs--
	if buffer.refs == 0 {
		r.heldBytes -= buffer.bytes
	}
	r.held = slices.Delete(r.held, i, i+1)
}

func (r *readerAt) heldIndex(off int64, n int) int {
	for i, h := range r.held {
		if off >= h.off && off-h.off <= int64(len(h.data)-n) {
			return i
		}
	}
	return -1
}

// takeHeld consumes a read wholly inside range i, retaining its unused parts.
func (r *readerAt) takeHeld(i int, p []byte, off int64) {
	h := r.held[i]
	start := int(off - h.off)
	end := start + len(p)
	copy(p, h.data[start:end])
	switch {
	case start == 0 && end == len(h.data):
		r.removeHeld(i)
	case start == 0:
		r.held[i].off += int64(end)
		r.held[i].data = h.data[end:]
	case end == len(h.data):
		r.held[i].data = h.data[:start]
	default:
		r.held[i].data = h.data[:start]
		h.buffer.refs++
		tail := heldRange{off: h.off + int64(end), data: h.data[end:], buffer: h.buffer}
		r.held = slices.Insert(r.held, i+1, tail)
		r.trimHeld()
	}
}

// open starts a download at pos. An offset the API rejects with 416 is end of
// file, not an error.
func (r *readerAt) open(pos int64) error {
	r.dropCur()
	started := time.Now()
	body, err := r.files.Download(r.ctx, r.path, pos)
	if err != nil {
		r.dropBuffers()
		if errors.Is(err, apiclient.ErrBadOffset) {
			return io.EOF
		}
		return r.fs.fail("read", err)
	}
	r.cur = body
	r.pos = pos
	r.verified = started
	return nil
}

// dropCur closes the current download body, if any.
func (r *readerAt) dropCur() {
	if r.cur != nil {
		_ = r.cur.Close()
		r.cur = nil
	}
}

func (r *readerAt) dropBuffers() {
	r.dropCur()
	r.held = nil
	r.heldBytes = 0
}

// Close ends the read and releases the transfer slot. It is idempotent.
func (r *readerAt) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	r.dropBuffers()
	r.release()
	return nil
}
