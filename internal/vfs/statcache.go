package vfs

import (
	"path"
	"strings"
	"time"
)

// Clients glob by listing a folder and then stat-ing every match one by
// one. A cached entry saves an agent round trip for each of those stats.
const (
	// statCacheTTL bounds how stale a Stat or Lstat answer may be. It is short
	// because sizes and times change while a game server runs.
	statCacheTTL = 5 * time.Second
	// Legacy servers also use the listing for Remove's type check during
	// a long "rm *" run. UID-pinned deletes check the type atomically.
	removeCacheTTL = 2 * time.Minute
	// statCacheMax caps the entries kept for one connection. A listing that
	// would go past it is not cached.
	statCacheMax = 20000
)

// cachedStat is a listing entry and when it was listed.
type cachedStat struct {
	info   fileInfo
	at     time.Time
	pinned bool
}

// cacheKey names a path inside a server for the stat cache.
func cacheKey(loc location, p string) string {
	return loc.namespace + "/" + loc.server + "\x00" + loc.uid + "\x00" + p
}

// A LIST may race a local write or delete. Mark its start so that a late
// response cannot put invalidated entries back or extend their lifetime.
type listingStart struct {
	at       time.Time
	revision uint64
}

func (f *FS) startListing() listingStart {
	f.statMu.Lock()
	defer f.statMu.Unlock()
	return listingStart{at: time.Now(), revision: f.statRevision}
}

// rememberListing caches metadata only. Stat still checks the current
// path and UID with the API before returning any pinned entry.
func (f *FS) rememberListing(loc location, infos []fileInfo, start listingStart) {
	f.statMu.Lock()
	defer f.statMu.Unlock()
	if f.statRevision != start.revision {
		return
	}
	now := time.Now()
	// A new listing replaces the folder's earlier entries, so a file that has
	// gone since is no longer answered from the cache, and the folder's own
	// entries do not count twice against the cap.
	dir := cacheKey(loc, loc.rest)
	if loc.rest != "/" {
		dir += "/"
	}
	for k, c := range f.stats {
		lifetime := removeCacheTTL
		if c.pinned {
			lifetime = statCacheTTL
		}
		if now.Sub(c.at) >= lifetime || (strings.HasPrefix(k, dir) && !strings.Contains(k[len(dir):], "/")) {
			delete(f.stats, k)
		}
	}
	if len(f.stats)+len(infos) > statCacheMax || now.Sub(start.at) >= removeCacheTTL ||
		(loc.uid != "" && now.Sub(start.at) >= statCacheTTL) {
		return
	}
	if f.stats == nil {
		f.stats = make(map[string]cachedStat, len(infos))
	}
	for _, info := range infos {
		// A scoped listing may include a directory name only to lead to
		// a visible descendant. A real stat needs the complete metadata.
		if loc.uid != "" && info.IsDir() && info.modTime.IsZero() {
			continue
		}
		f.stats[cacheKey(loc, path.Join(loc.rest, info.name))] = cachedStat{info: info, at: start.at, pinned: loc.uid != ""}
	}
}

// cachedInfo returns the listed entry for loc when it is younger than maxAge.
func (f *FS) cachedInfo(loc location, maxAge time.Duration) (fileInfo, bool) {
	f.statMu.Lock()
	defer f.statMu.Unlock()
	c, ok := f.stats[cacheKey(loc, loc.rest)]
	if !ok || time.Since(c.at) >= maxAge {
		return fileInfo{}, false
	}
	return c.info, true
}

// A successful typed unlink needs only one map deletion, even in a
// directory containing thousands of matches.
func (f *FS) forgetFile(loc location) {
	f.statMu.Lock()
	defer f.statMu.Unlock()
	f.statRevision++
	delete(f.stats, cacheKey(loc, loc.rest))
}

// forget drops loc and everything below it from the cache. Every change made
// through this connection calls it, so the connection never sees its own
// change through a stale entry.
func (f *FS) forget(loc location) {
	key := cacheKey(loc, loc.rest)
	f.statMu.Lock()
	defer f.statMu.Unlock()
	f.statRevision++
	for k := range f.stats {
		if k == key || strings.HasPrefix(k, key+"/") {
			delete(f.stats, k)
		}
	}
}
