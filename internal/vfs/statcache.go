package vfs

import (
	"path"
	"strings"
	"time"
)

// How long an entry learned from a directory listing answers in place of the
// API. Clients glob by listing a folder and then stat-ing every match one by
// one (OpenSSH "rm *" does this before it removes anything), so without the
// cache each glob match costs one API round trip.
const (
	// statCacheTTL bounds how stale a Stat or Lstat answer may be. It is short
	// because sizes and times change while a game server runs.
	statCacheTTL = 5 * time.Second
	// removeCacheTTL bounds how old the file-or-folder answer that Remove
	// checks may be. A type change between listing and removal is rare, and the
	// API delete is never recursive, so a stale answer can at most remove an
	// empty folder or refuse a file. It covers a long "rm *" run.
	removeCacheTTL = 2 * time.Minute
	// statCacheMax caps the entries kept for one connection. A listing that
	// would go past it is not cached.
	statCacheMax = 20000
)

// cachedStat is a listing entry and when it was listed.
type cachedStat struct {
	info fileInfo
	at   time.Time
}

// cacheKey names a path inside a server for the stat cache.
func cacheKey(loc location, p string) string {
	return loc.namespace + "/" + loc.server + "\x00" + p
}

// rememberListing records the entries of a listed folder, so the stats that
// usually follow a listing need no API call.
func (f *FS) rememberListing(loc location, infos []fileInfo) {
	// UID-aware APIs authorize list, stat and delete independently on each path.
	if loc.uid != "" {
		return
	}
	now := time.Now()
	f.statMu.Lock()
	defer f.statMu.Unlock()
	// A new listing replaces the folder's earlier entries, so a file that has
	// gone since is no longer answered from the cache, and the folder's own
	// entries do not count twice against the cap.
	dir := cacheKey(loc, loc.rest)
	if loc.rest != "/" {
		dir += "/"
	}
	for k, c := range f.stats {
		if now.Sub(c.at) >= removeCacheTTL || (strings.HasPrefix(k, dir) && !strings.Contains(k[len(dir):], "/")) {
			delete(f.stats, k)
		}
	}
	if len(f.stats)+len(infos) > statCacheMax {
		return
	}
	if f.stats == nil {
		f.stats = make(map[string]cachedStat, len(infos))
	}
	for _, info := range infos {
		f.stats[cacheKey(loc, path.Join(loc.rest, info.name))] = cachedStat{info: info, at: now}
	}
}

// cachedInfo returns the listed entry for loc when it is younger than maxAge.
func (f *FS) cachedInfo(loc location, maxAge time.Duration) (fileInfo, bool) {
	if loc.uid != "" {
		return fileInfo{}, false
	}
	f.statMu.Lock()
	defer f.statMu.Unlock()
	c, ok := f.stats[cacheKey(loc, loc.rest)]
	if !ok || time.Since(c.at) >= maxAge {
		return fileInfo{}, false
	}
	return c.info, true
}

// forget drops loc and everything below it from the cache. Every change made
// through this connection calls it, so the connection never sees its own
// change through a stale entry.
func (f *FS) forget(loc location) {
	key := cacheKey(loc, loc.rest)
	f.statMu.Lock()
	defer f.statMu.Unlock()
	for k := range f.stats {
		if k == key || strings.HasPrefix(k, key+"/") {
			delete(f.stats, k)
		}
	}
}
