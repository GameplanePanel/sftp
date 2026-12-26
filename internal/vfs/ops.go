package vfs

import (
	"context"
	"errors"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

// Filelist serves List (directory listing) and Stat requests. Readlink goes
// to Readlink.
func (f *FS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	ctx := r.Context()
	switch r.Method {
	case "List":
		return f.openDirectory(ctx, r.Filepath)
	case "Stat":
		return f.stat(ctx, r.Filepath, true)
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

// Lstat answers Lstat requests: a symbolic link is reported as itself.
func (f *FS) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	return f.stat(r.Context(), r.Filepath, false)
}

// stat returns a one-entry lister for p; follow answers for a link's target.
func (f *FS) stat(ctx context.Context, p string, follow bool) (sftp.ListerAt, error) {
	loc, err := f.resolve(ctx, p)
	if err != nil {
		return nil, err
	}
	info, err := f.statLocation(ctx, loc, follow)
	if err != nil {
		return nil, err
	}
	return listerAt{info}, nil
}

// Filecmd handles Setstat, Rename, Mkdir, Rmdir, Remove, Symlink and Link.
func (f *FS) Filecmd(r *sftp.Request) error {
	ctx := r.Context()
	switch r.Method {
	case "Setstat":
		return f.setstat(ctx, r)
	case "Rename":
		return f.rename(ctx, r.Filepath, r.Target, false)
	case "Mkdir":
		return f.mkdir(ctx, r.Filepath)
	case "Rmdir":
		return f.remove(ctx, r.Filepath, true)
	case "Remove":
		return f.remove(ctx, r.Filepath, false)
	case "Symlink":
		// pkg/sftp: Filepath is the link's target as sent, Target the new link.
		return f.symlink(ctx, r.Target, r.Filepath)
	case "Link":
		return f.link(ctx, r.Target, r.Filepath)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

// PosixRename implements sftp.PosixRenameFileCmder. The POSIX extension
// replaces an existing target.
func (f *FS) PosixRename(r *sftp.Request) error {
	return f.rename(r.Context(), r.Filepath, r.Target, true)
}

// chown sets the owner and/or group of one entry. OpenSSH sends both ids,
// the unchanged one copied from its earlier stat, so only the id that differs
// from the current owner goes to the API: "chown 1000 world" on a folder in a
// group the agent may not set still works. Virtual folders and read-only
// servers are refused. With nofollow (lsetstat) a symbolic link's own owner
// is compared and changed, never its target's.
func (f *FS) chown(ctx context.Context, loc location, uid, gid uint32, nofollow bool) error {
	if !loc.writable() {
		return sftp.ErrSSHFxPermissionDenied
	}
	files := f.filesFor(loc)
	stat, change := files.StatFollow, files.Chown
	if nofollow {
		stat, change = files.Stat, files.ChownLink
	}
	e, err := stat(ctx, loc.rest)
	if err != nil {
		return f.fail("chown stat", err)
	}
	newUID, newGID := int64(uid), int64(gid)
	// OpenSSH chown and chgrp send back the id they leave alone as the stat
	// showed it. When that stat came from the listing cache and the owner has
	// changed since, an id equal to the shown one may be either the one left
	// alone or one the user asked for: refuse rather than guess. The entry is
	// dropped from the cache, so a retry stats the current owner and works.
	if servedUID, servedGID, ok := f.servedOwner(loc); ok && e.HasOwner &&
		((servedUID == uid && e.UID != uid) || (servedGID == gid && e.GID != gid)) {
		f.forget(loc)
		return sftp.ErrSSHFxFailure
	}
	if e.HasOwner {
		if e.UID == uid {
			newUID = -1
		}
		if e.GID == gid {
			newGID = -1
		}
	}
	if newUID < 0 && newGID < 0 {
		return nil
	}
	defer f.forget(loc)
	return f.fail("chown", change(ctx, loc.rest, newUID, newGID))
}

// rename moves from to to inside one server. Virtual nodes and the server root
// are refused, and so is a move between servers.
func (f *FS) rename(ctx context.Context, from, to string, overwrite bool) error {
	src, err := f.resolveWrite(ctx, from)
	if err != nil {
		return err
	}
	dst, err := f.resolveWrite(ctx, to)
	if err != nil {
		return err
	}
	if !src.sameServer(dst) {
		return sftp.ErrSSHFxOpUnsupported
	}
	defer f.forget(src)
	defer f.forget(dst)
	return f.fail("rename", f.filesFor(src).Rename(ctx, src.rest, dst.rest, overwrite))
}

// mkdir creates a directory. An existing path, file or directory, is an error.
func (f *FS) mkdir(ctx context.Context, p string) error {
	loc, err := f.resolveWrite(ctx, p)
	if err != nil {
		return err
	}
	files := f.filesFor(loc)
	_, err = files.Probe(ctx, loc.rest, "mkdir")
	switch {
	case err == nil:
		return failure("file exists")
	case !errors.Is(err, apiclient.ErrNotFound):
		return f.fail("mkdir", err)
	}
	defer f.forget(loc)
	return f.fail("mkdir", files.Mkdir(ctx, loc.rest))
}

// remove always sends a non-recursive typed delete. UID-aware agents
// check access and type as part of deletion, so no preliminary stat is
// needed, even for files that have scrolled out of the listing cache.
func (f *FS) remove(ctx context.Context, p string, dir bool) error {
	loc, err := f.resolveWrite(ctx, p)
	if err != nil {
		return err
	}
	files := f.filesFor(loc)
	op, mismatch, unlink := "remove", "is a directory", files.DeleteFile
	if dir {
		op, mismatch, unlink = "rmdir", "not a directory", files.DeleteDir
	}
	if loc.uid == "" {
		// Older agents may ignore the requested type.
		info, cached := f.cachedInfo(loc, removeCacheTTL)
		isDir := info.IsDir()
		if dir || !cached {
			entry, err := files.Stat(ctx, loc.rest)
			if err != nil {
				return f.fail(op, err)
			}
			isDir = entry.Dir
		}
		if isDir != dir {
			return failure(mismatch)
		}
	}
	err = unlink(ctx, loc.rest)
	if !dir && err == nil {
		f.forgetFile(loc)
	} else {
		f.forget(loc)
	}
	if errors.Is(err, apiclient.ErrExists) {
		return failure(mismatch)
	}
	return f.fail(op, err)
}
