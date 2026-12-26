package vfs

import (
	"context"
	"encoding/binary"
	"math"
	"time"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

// SSH_FILEXFER_ATTR_* bits of an attribute block's flags.
const (
	attrFlagSize        = 0x00000001
	attrFlagUIDGID      = 0x00000002
	attrFlagPermissions = 0x00000004
	attrFlagACModTime   = 0x00000008
)

// setAttrs is a decoded SFTP attribute block. A nil field was not sent.
type setAttrs struct {
	size     *int64
	uid, gid uint32
	hasOwner bool
	mode     *uint32
	atime    *time.Time
	mtime    *time.Time
}

// parseAttrs decodes the attribute block of a setstat. The block follows the
// flags word: size (8 bytes), uid and gid (4 each), permissions (4), atime
// and mtime (4 each), in that order, each only when its flag is set.
// Extended attributes, if any, are ignored. ok is false when the block is
// shorter than its flags say.
func parseAttrs(flags uint32, b []byte) (a setAttrs, ok bool) {
	take := func(n int) ([]byte, bool) {
		if len(b) < n {
			return nil, false
		}
		v := b[:n]
		b = b[n:]
		return v, true
	}
	if flags&attrFlagSize != 0 {
		v, ok := take(8)
		if !ok {
			return a, false
		}
		u := binary.BigEndian.Uint64(v)
		if u > math.MaxInt64 {
			return a, false
		}
		size := int64(u)
		a.size = &size
	}
	if flags&attrFlagUIDGID != 0 {
		v, ok := take(8)
		if !ok {
			return a, false
		}
		a.uid, a.gid, a.hasOwner = binary.BigEndian.Uint32(v), binary.BigEndian.Uint32(v[4:]), true
	}
	if flags&attrFlagPermissions != 0 {
		v, ok := take(4)
		if !ok {
			return a, false
		}
		mode := binary.BigEndian.Uint32(v) & 0o777
		a.mode = &mode
	}
	if flags&attrFlagACModTime != 0 {
		v, ok := take(8)
		if !ok {
			return a, false
		}
		at := time.Unix(int64(binary.BigEndian.Uint32(v)), 0)
		mt := time.Unix(int64(binary.BigEndian.Uint32(v[4:])), 0)
		a.atime, a.mtime = &at, &mt
	}
	return a, true
}

// ownerAttrs reads the uid and gid of a setstat attribute blob.
func ownerAttrs(flags uint32, attrs []byte) (uid, gid uint32, ok bool) {
	a, ok := parseAttrs(flags&(attrFlagSize|attrFlagUIDGID), attrs)
	if !ok || !a.hasOwner {
		return 0, 0, false
	}
	return a.uid, a.gid, true
}

// apiAttrs is the part of a that SetAttr applies.
func (a setAttrs) apiAttrs() (apiclient.Attrs, bool) {
	out := apiclient.Attrs{Mode: a.mode, Atime: a.atime, Mtime: a.mtime, Size: a.size}
	return out, a.mode != nil || a.atime != nil || a.mtime != nil || a.size != nil
}

// setstat applies a setstat or fsetstat: size, owner, mode and times, in
// that order. A file open for writing on this connection gets the size in
// its session and the mode and times after its commit. Owner changes go to
// the API's chown, which allows only the game's ids and the agent's own.
//
// The attribute flags come from r.Flags: for Setstat (and Fsetstat) pkg/sftp
// stores the packet's attribute flags there.
func (f *FS) setstat(ctx context.Context, r *sftp.Request) error {
	return f.setstatPath(ctx, r.Filepath, r.Flags, r.Attrs, false)
}

// setstatPath is setstat for a path and a raw attribute block. With nofollow
// (lsetstat) a symbolic link at the end of p is changed itself, not its
// target.
func (f *FS) setstatPath(ctx context.Context, p string, flags uint32, attrs []byte, nofollow bool) error {
	a, ok := parseAttrs(flags, attrs)
	if !ok {
		return sftp.ErrSSHFxBadMessage
	}
	loc, err := f.resolveAttr(ctx, p)
	if err != nil {
		return err
	}
	if loc.virtual() && loc.kind != kindServer {
		if a.size != nil || a.hasOwner || a.mode != nil || a.atime != nil {
			return sftp.ErrSSHFxPermissionDenied
		}
		return nil
	}
	serverFolder := loc.kind == kindServer || (loc.kind == kindRemote && (loc.rest == "/" || loc.rest == ""))
	if serverFolder && (a.size != nil || a.mode != nil) {
		// The server's own folder is the game's data root: a mode change
		// could lock the game out of it, and it has no size.
		return sftp.ErrSSHFxPermissionDenied
	}
	api, has := a.apiAttrs()
	api.NoFollow = nofollow
	if w := f.writerFor(loc); w != nil && has && !nofollow {
		if err := w.setAttrs(api); err != nil {
			return err
		}
		if !a.hasOwner {
			return nil
		}
		has = false
	} else if a.size != nil && has {
		// The size first, on its own, so a later failure leaves no partial
		// mode or times change.
		defer f.forget(loc)
		if err := f.fail("truncate", f.filesFor(loc).SetAttr(ctx, loc.rest, apiclient.Attrs{Size: a.size, NoFollow: nofollow})); err != nil {
			return err
		}
		api.Size = nil
		has = api.Mode != nil || api.Atime != nil || api.Mtime != nil
	}
	if a.hasOwner {
		if err := f.chown(ctx, loc, a.uid, a.gid, nofollow); err != nil {
			return err
		}
	}
	if !has {
		if !a.hasOwner && a.size == nil {
			// Nothing to change: answer like a stat would.
			if _, err := f.filesFor(loc).StatFollow(ctx, loc.rest); err != nil {
				return f.fail("setstat", err)
			}
		}
		return nil
	}
	defer f.forget(loc)
	return f.fail("setstat", f.filesFor(loc).SetAttr(ctx, loc.rest, api))
}

// resolveAttr is resolve for a setstat: a path inside a server, or a
// server's own top folder, on a server this session may change.
func (f *FS) resolveAttr(ctx context.Context, p string) (location, error) {
	loc, err := f.resolve(ctx, p)
	if err != nil {
		return location{}, err
	}
	if loc.uid != "" || loc.kind != kindRemote && loc.kind != kindServer {
		return loc, nil
	}
	readOnly, err := f.serverReadOnly(ctx, loc.namespace, loc.server)
	if err != nil {
		return location{}, f.fail("servers", err)
	}
	if readOnly {
		return location{}, sftp.ErrSSHFxPermissionDenied
	}
	return loc, nil
}

// SSH statvfs flag bits.
const (
	statvfsReadOnly = 0x1
	statvfsNoSUID   = 0x2
)

// StatVFS implements sftp.StatVFSFileCmder (statvfs@openssh.com, "df"): the
// figures of the volume that holds the path. A virtual folder has no volume
// and answers zeros.
func (f *FS) StatVFS(r *sftp.Request) (*sftp.StatVFS, error) {
	return f.statVFS(r.Context(), r.Filepath)
}

func (f *FS) statVFS(ctx context.Context, p string) (*sftp.StatVFS, error) {
	loc, err := f.resolve(ctx, p)
	if err != nil {
		return nil, err
	}
	if loc.kind != kindRemote && loc.kind != kindServer {
		return &sftp.StatVFS{Bsize: 4096, Frsize: 4096, Namemax: 255, Flag: statvfsReadOnly | statvfsNoSUID}, nil
	}
	s, err := f.filesFor(loc).Statfs(ctx, loc.rest)
	if err != nil {
		return nil, f.fail("statvfs", err)
	}
	flag := uint64(statvfsNoSUID)
	var readOnly bool
	if loc.uid == "" {
		readOnly, err = f.serverReadOnly(ctx, loc.namespace, loc.server)
		if err != nil {
			return nil, f.fail("servers", err)
		}
	}
	if s.ReadOnly || readOnly {
		flag |= statvfsReadOnly
	}
	return &sftp.StatVFS{
		Bsize:   s.BlockSize,
		Frsize:  s.FragSize,
		Blocks:  s.Blocks,
		Bfree:   s.BlocksFree,
		Bavail:  s.BlocksAvail,
		Files:   s.Files,
		Ffree:   s.FilesFree,
		Favail:  s.FilesFree,
		Fsid:    s.ID,
		Flag:    flag,
		Namemax: s.NameMax,
	}, nil
}

// writerKey names an open file for the writer registry.
func writerKey(loc location) string { return cacheKey(loc, loc.rest) }

// trackWriter records an open write handle, so a setstat or stat on its path
// sees it.
func (f *FS) trackWriter(w *writer) {
	f.writersMu.Lock()
	defer f.writersMu.Unlock()
	if f.writers == nil {
		f.writers = map[string][]*writer{}
	}
	k := writerKey(w.loc)
	f.writers[k] = append(f.writers[k], w)
}

func (f *FS) untrackWriter(w *writer) {
	f.writersMu.Lock()
	defer f.writersMu.Unlock()
	k := writerKey(w.loc)
	list := f.writers[k]
	for i, x := range list {
		if x == w {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(f.writers, k)
	} else {
		f.writers[k] = list
	}
}

// writerFor returns the most recently opened write handle on loc, or nil.
func (f *FS) writerFor(loc location) *writer {
	if loc.kind != kindRemote {
		return nil
	}
	f.writersMu.Lock()
	defer f.writersMu.Unlock()
	list := f.writers[writerKey(loc)]
	if len(list) == 0 {
		return nil
	}
	return list[len(list)-1]
}
