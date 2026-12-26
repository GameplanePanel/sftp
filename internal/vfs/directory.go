package vfs

import (
	"context"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

// pkg/sftp retains a directory's ListerAt from OPENDIR until CLOSE. Pin
// the location once, just as we do for reads, and retire stale pages.
type directoryHandle struct {
	fs  *FS
	ctx context.Context
	loc location

	mu      sync.Mutex
	checked time.Time
	entries []fileInfo
	err     error
}

func (f *FS) openDirectory(ctx context.Context, name string) (sftp.ListerAt, error) {
	start := time.Now()
	loc, err := f.resolve(ctx, name)
	if err != nil {
		return nil, err
	}
	entries, err := f.listLocation(ctx, loc, start)
	if err != nil {
		return nil, err
	}
	return &directoryHandle{fs: f, ctx: ctx, loc: loc, checked: start, entries: entries}, nil
}

// refresh uses the original path to recheck the entire projection, including
// any symlink resolution and breadcrumb-only access. Offset-based paging can
// continue only if each position still refers to the same entry.
func (d *directoryHandle) refresh(ctx context.Context) error {
	start := time.Now()
	entries, err := d.fs.listLocation(ctx, d.loc, start)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(d.entries, entries, func(a, b fileInfo) bool {
		return a.name == b.name && a.serverUID == b.serverUID
	}) {
		return sftp.ErrSSHFxFailure
	}
	d.entries = entries
	d.checked = start
	return nil
}

// ListAt returns at most one page from a current directory listing.
func (d *directoryHandle) ListAt(dst []os.FileInfo, off int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return 0, d.err
	}
	if off < 0 || off >= int64(len(d.entries)) {
		return 0, io.EOF
	}
	if d.ctx.Err() == nil && time.Since(d.checked) >= readRecheckInterval {
		d.err = d.refresh(d.ctx)
	}
	if d.err == nil && (d.ctx.Err() != nil || time.Since(d.checked) >= readRecheckInterval) {
		d.err = sftp.ErrSSHFxFailure
	}
	if d.err != nil {
		d.entries = nil
		return 0, d.err
	}
	// Reuse only the requested page, even when dst is a short view into
	// a larger buffer. Never grow beyond the caller's storage.
	page := dst[:0:len(dst)]
	for _, entry := range d.entries[off:] {
		if len(page) == cap(page) {
			return len(page), nil
		}
		page = append(page, entry)
	}
	return len(page), io.EOF
}
