package vfs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

const (
	testToken = "gpsftp_test"
	testNS    = DefaultNamespace
	otherNS   = "mods"
)

// SFTP open and attribute flag bits, as sent on the wire.
const (
	fxfRead   = 0x01
	fxfWrite  = 0x02
	fxfAppend = 0x04
	fxfCreat  = 0x08
	fxfTrunc  = 0x10
	fxfExcl   = 0x20

	attrSize    = 0x01
	attrUIDGID  = 0x02
	attrPerm    = 0x04
	attrModTime = 0x08
)

var fixedTime = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

// testServers are the servers every tree test starts from: one in the default
// namespace and one in another namespace.
var testServers = []apiclient.ServerRef{
	{Namespace: testNS, Server: "survival"},
	{Namespace: otherNS, Server: "modded"},
}

type node struct {
	dir  bool
	data []byte
	mod  time.Time
	// owner, when set, is reported as uid/gid like a current agent does.
	owner *[2]uint32
	// mode is the permission bits set by setattr; hasMode false means the
	// default for the node's kind.
	mode    uint32
	hasMode bool
	// link, when set, makes the node a symbolic link with this target. A hard
	// link is a second tree entry holding the same *node.
	link string
}

// stats is a copy of the fake's call counters, taken under its lock.
type stats struct {
	serversCalls  int
	listCalls     int
	statCalls     int
	listedChecks  int
	statfsCalls   int
	downloads     int
	ranges        []string
	streamQueries []url.Values
	deletes       []url.Values
	chowns        []url.Values
	editOpens     []url.Values
	editWrites    []url.Values
	editTruncates []url.Values
	editSyncs     int
	editCommits   int
	editAborts    int
	setattrs      []url.Values
	symlinks      []url.Values
	hardlinks     []url.Values
	readlinks     []url.Values
	statFollows   int
}

// editSession is an open edit session: a copy of the file that replaces the
// file at commit. tree is the ns/server the session belongs to; excl records
// an open that refused an existing file, which the commit checks again.
type editSession struct {
	tree string
	path string
	data []byte
	excl bool
}

// fakeAPI is an in-memory stand-in for the Gameplane API's SFTP file routes.
// It keeps one tree per namespace and server. Like the real agent, it commits
// an upload only when the body ends cleanly.
type fakeAPI struct {
	srv     *httptest.Server
	fileUID string // when set, the only server UID accepted on a file request

	mu         sync.Mutex
	servers    []apiclient.ServerRef
	trees      map[string]map[string]*node
	edits      map[string]*editSession // open edit sessions by id
	nextEdit   int
	streamFail int  // when non-zero, PUT (stream and editwrite) answers this status without applying the body
	chownFail  int  // when non-zero, chown answers this status without changing anything
	volumeRO   bool // statfs reports the volume read-only
	st         stats
}

func newFakeAPI(t *testing.T, servers []apiclient.ServerRef) *fakeAPI {
	t.Helper()
	f := &fakeAPI{servers: servers, trees: map[string]map[string]*node{}, edits: map[string]*editSession{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// client returns a real apiclient.Client aimed at the fake.
func (f *fakeAPI) client(t *testing.T) *apiclient.Client {
	t.Helper()
	c, err := apiclient.NewWithHTTPClient(apiclient.Config{BaseURL: f.srv.URL, ServiceToken: "gpsftps_test"}, f.srv.Client())
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return c
}

// tree returns the node map for ns/server, creating the root. Caller holds mu.
func (f *fakeAPI) tree(ns, server string) map[string]*node {
	key := ns + "/" + server
	m, ok := f.trees[key]
	if !ok {
		m = map[string]*node{"/": {dir: true, mod: fixedTime}}
		f.trees[key] = m
	}
	return m
}

// seedFile creates a file, and any missing parent folders, before a test runs.
func (f *fakeAPI) seedFile(ns, server, p string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.tree(ns, server)
	ensureParents(m, p)
	m[p] = &node{data: append([]byte(nil), data...), mod: fixedTime}
}

// seedDir creates a folder, and any missing parents, before a test runs.
func (f *fakeAPI) seedDir(ns, server, p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.tree(ns, server)
	ensureParents(m, p)
	m[p] = &node{dir: true, mod: fixedTime}
}

// removeNode deletes one entry, as another client would between two calls.
func (f *fakeAPI) removeNode(ns, server, p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tree(ns, server), p)
}

// has reports whether a path exists in ns/server.
func (f *fakeAPI) has(ns, server, p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.tree(ns, server)[p]
	return ok
}

// fileData returns a committed file's bytes.
func (f *fakeAPI) fileData(ns, server, p string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.tree(ns, server)[p]
	if !ok || n.dir {
		return nil, false
	}
	return n.data, true
}

// setStreamFail makes every later PUT (stream or editwrite) fail with status
// code. The body is read but not applied, so nothing is committed.
func (f *fakeAPI) setStreamFail(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.streamFail = code
}

// setVolumeReadOnly makes statfs report the volume read-only.
func (f *fakeAPI) setVolumeReadOnly(ro bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volumeRO = ro
}

// dropEdits forgets every open edit session, as if the agent had lost them.
func (f *fakeAPI) dropEdits() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.edits = map[string]*editSession{}
}

// openSessions counts the edit sessions still open.
func (f *fakeAPI) openSessions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.edits)
}

// snapshot copies the call counters.
func (f *fakeAPI) snapshot() stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.st
	s.ranges = append([]string(nil), f.st.ranges...)
	s.streamQueries = append([]url.Values(nil), f.st.streamQueries...)
	s.deletes = append([]url.Values(nil), f.st.deletes...)
	s.chowns = append([]url.Values(nil), f.st.chowns...)
	s.editOpens = append([]url.Values(nil), f.st.editOpens...)
	s.editWrites = append([]url.Values(nil), f.st.editWrites...)
	s.editTruncates = append([]url.Values(nil), f.st.editTruncates...)
	s.setattrs = append([]url.Values(nil), f.st.setattrs...)
	s.symlinks = append([]url.Values(nil), f.st.symlinks...)
	s.hardlinks = append([]url.Values(nil), f.st.hardlinks...)
	s.readlinks = append([]url.Values(nil), f.st.readlinks...)
	return s
}

// resize returns data cut or zero-extended to n bytes.
func resize(data []byte, n int64) []byte {
	if int64(len(data)) >= n {
		return data[:n]
	}
	return append(data, make([]byte, n-int64(len(data)))...)
}

// modeString renders a node's mode like the agent's Entry.Mode: a type
// character and nine rwx characters.
func modeString(n *node) string {
	perm := uint32(0o644)
	if n.dir {
		perm = 0o755
	}
	if n.hasMode {
		perm = n.mode
	}
	const rwx = "rwxrwxrwx"
	b := []byte("---------")
	for i := range b {
		if perm&(1<<(8-i)) != 0 {
			b[i] = rwx[i]
		}
	}
	if n.dir {
		return "d" + string(b)
	}
	if n.link != "" {
		return "L" + string(b)
	}
	return "-" + string(b)
}

// session returns the open edit session id on ns/server for p, or nil when
// the id is unknown or belongs to another tree or path. Caller holds mu.
func (f *fakeAPI) session(ns, server, p, id string) *editSession {
	s := f.edits[id]
	if s == nil || s.tree != ns+"/"+server || s.path != p {
		return nil
	}
	return s
}

// ensureParents creates the folders above p that do not exist yet.
func ensureParents(m map[string]*node, p string) {
	for d := path.Dir(p); ; d = path.Dir(d) {
		if _, ok := m[d]; !ok {
			m[d] = &node{dir: true, mod: fixedTime}
		}
		if d == "/" || d == "." {
			return
		}
	}
}

// hasChildren reports whether anything lies below dir.
func hasChildren(m map[string]*node, dir string) bool {
	prefix := strings.TrimSuffix(dir, "/") + "/"
	for k := range m {
		if k != dir && strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// wireEntry is the JSON shape of the API's Entry.
type wireEntry struct {
	Name    string  `json:"name"`
	Path    string  `json:"path"`
	Size    int64   `json:"size"`
	Mode    string  `json:"mode"`
	Dir     bool    `json:"dir"`
	ModTime string  `json:"modTime"`
	UID     *uint32 `json:"uid,omitempty"`
	GID     *uint32 `json:"gid,omitempty"`
}

func toWire(p string, n *node) wireEntry {
	name := path.Base(p)
	if p == "/" {
		name = ""
	}
	mt := n.mod
	if mt.IsZero() {
		mt = fixedTime
	}
	size := int64(len(n.data))
	if n.link != "" {
		size = int64(len(n.link))
	}
	e := wireEntry{Name: name, Path: p, Size: size, Mode: modeString(n), Dir: n.dir, ModTime: mt.UTC().Format(time.RFC3339)}
	if n.owner != nil {
		uid, gid := n.owner[0], n.owner[1]
		e.UID, e.GID = &uid, &gid
	}
	return e
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// serve routes the SFTP-facing API paths. It holds mu for the whole request.
func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/sftp/v1/servers" {
		f.st.serversCalls++
		items := f.servers
		if items == nil {
			items = []apiclient.ServerRef{}
		}
		writeJSON(w, map[string]any{"items": items})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "servers" || parts[2] != "files" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	if f.fileUID != "" && (len(q["expectedUID"]) != 1 || q.Get("expectedUID") != f.fileUID) {
		http.NotFound(w, r)
		return
	}
	if q.Has("cluster") {
		http.Error(w, "cluster is not a client parameter", http.StatusBadRequest)
		return
	}
	ns := q.Get("namespace")
	if ns == "" {
		ns = testNS
	}
	server := parts[1]
	if !f.serverExists(ns, server) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	want := map[string]string{
		"list": http.MethodGet, "stat": http.MethodGet, "download": http.MethodGet,
		"mkdir": http.MethodPost, "rename": http.MethodPost, "chown": http.MethodPost,
		"delete": http.MethodDelete, "stream": http.MethodPut,
		"editopen": http.MethodPost, "editwrite": http.MethodPut, "editread": http.MethodGet,
		"editstat": http.MethodGet, "edittruncate": http.MethodPost, "editsync": http.MethodPost,
		"editcommit": http.MethodPost, "editabort": http.MethodDelete,
		"setattr": http.MethodPost, "statfs": http.MethodGet,
		"symlink": http.MethodPost, "link": http.MethodPost, "readlink": http.MethodGet,
	}[parts[3]]
	if want == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != want {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Like the agent: a reserved name in any path is a 400, then a ".."
	// component is a 400 (it is refused, never clamped at the root).
	if status, msg := checkPath(q.Get("path")); status != 0 {
		http.Error(w, msg, status)
		return
	}
	p := path.Clean("/" + q.Get("path"))
	m := f.tree(ns, server)
	// Like the agent, every link on the way is followed inside the tree; the
	// last component by every route that acts on a link's target, never by
	// the ones that act on the link itself (delete, rename, mkdir, readlink,
	// symlink, link, a plain stat) or by setattr and chown with nofollow.
	followLast := followsLastLink(parts[3], q)
	rp, status := resolveLinks(m, p, followLast)
	if status != 0 {
		http.Error(w, "link error", status)
		return
	}
	if fakeReserved(rp) {
		http.Error(w, "dotfile access denied", http.StatusBadRequest)
		return
	}
	p = rp
	if n := m[p]; followLast && n != nil && n.link != "" {
		// A dangling final link: stat that follows it finds nothing, every
		// other route that follows is refused by the agent's walk.
		if parts[3] == "stat" {
			f.st.statCalls++
			f.st.statFollows++
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		http.Error(w, "path escapes root (symbolic link in path)", http.StatusBadRequest)
		return
	}
	switch parts[3] {
	case "list":
		f.st.listCalls++
		f.list(w, m, p)
	case "stat":
		if q.Get("listed") == "1" && q.Get("expectedUID") != "" && !q.Has("intent") {
			f.st.listedChecks++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.st.statCalls++
		if q.Get("follow") == "true" {
			f.st.statFollows++
		}
		n, ok := m[p]
		if !ok {
			if underFile(m, p) {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if q.Get("intent") == "write" {
			writeJSON(w, map[string]bool{"dir": n.dir})
			return
		}
		writeJSON(w, toWire(p, n))
	case "symlink":
		f.symlink(w, m, p, q)
	case "link":
		f.hardlink(w, m, p, q)
	case "readlink":
		f.readlink(w, m, p, q)
	case "download":
		f.download(w, r, m, p)
	case "mkdir":
		f.mkdir(w, m, p)
	case "rename":
		f.rename(w, r, m)
	case "delete":
		f.delete(w, m, p, q)
	case "stream":
		f.stream(w, r, m, p, q)
	case "chown":
		f.chown(w, m, p, q)
	case "editopen":
		f.editOpen(w, ns, server, m, p, q)
	case "editwrite":
		f.editWrite(w, r, ns, server, p, q)
	case "editread":
		f.editRead(w, ns, server, p, q)
	case "editstat":
		if s := f.session(ns, server, p, q.Get("id")); s != nil {
			writeJSON(w, map[string]int64{"size": int64(len(s.data))})
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	case "edittruncate":
		f.editTruncate(w, ns, server, p, q)
	case "editsync":
		if f.session(ns, server, p, q.Get("id")) == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		f.st.editSyncs++
		w.WriteHeader(http.StatusNoContent)
	case "editcommit":
		f.editCommit(w, ns, server, m, p, q)
	case "editabort":
		if f.session(ns, server, p, q.Get("id")) == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		delete(f.edits, q.Get("id"))
		f.st.editAborts++
		w.WriteHeader(http.StatusNoContent)
	case "setattr":
		f.setAttr(w, m, p, q)
	case "statfs":
		f.statfs(w, m, p)
	}
}

// editOpen starts an edit session on a copy of the file: the file's content
// with keep, nothing otherwise. excl refuses an existing file now and at commit.
func (f *fakeAPI) editOpen(w http.ResponseWriter, ns, server string, m map[string]*node, p string, q url.Values) {
	f.st.editOpens = append(f.st.editOpens, q)
	s := &editSession{tree: ns + "/" + server, path: p, excl: q.Has("excl")}
	// Like the agent, the file's folder must exist and be a folder; a file in
	// the way is ENOTDIR, a 400.
	if underFile(m, p) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if d, ok := m[path.Dir(p)]; !ok || !d.dir {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if q.Get("existing") == "true" && m[p] == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if n, ok := m[p]; ok {
		if n.dir {
			http.Error(w, "is a directory", http.StatusBadRequest)
			return
		}
		if s.excl {
			http.Error(w, "exists", http.StatusConflict)
			return
		}
		if q.Get("keep") == "true" {
			s.data = append([]byte(nil), n.data...)
		}
	}
	f.nextEdit++
	id := "e" + strconv.Itoa(f.nextEdit)
	f.edits[id] = s
	writeJSON(w, map[string]any{"id": id, "size": len(s.data)})
}

// editWrite applies one PUT body to the session's copy at offset. Like the
// stream route, a body that does not read cleanly, or a stream failure, is
// not applied.
func (f *fakeAPI) editWrite(w http.ResponseWriter, r *http.Request, ns, server, p string, q url.Values) {
	if f.session(ns, server, p, q.Get("id")) == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	off, err := strconv.ParseInt(q.Get("offset"), 10, 64)
	if err != nil || off < 0 {
		http.Error(w, "bad offset", http.StatusBadRequest)
		return
	}
	// A stream stays open until the client closes it, so the body is read
	// without holding mu: the test can use the fake while a write is open.
	f.mu.Unlock()
	body, readErr := io.ReadAll(r.Body)
	f.mu.Lock()
	s := f.session(ns, server, p, q.Get("id"))
	if s == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	f.st.editWrites = append(f.st.editWrites, q)
	if readErr != nil {
		http.Error(w, "body read", http.StatusBadRequest)
		return
	}
	if f.streamFail != 0 {
		http.Error(w, "injected", f.streamFail)
		return
	}
	s.data = resize(s.data, max(int64(len(s.data)), off+int64(len(body))))
	copy(s.data[off:], body)
	w.WriteHeader(http.StatusNoContent)
}

// editRead returns length bytes of the session's copy at offset, fewer (or
// none) at the end of it.
func (f *fakeAPI) editRead(w http.ResponseWriter, ns, server, p string, q url.Values) {
	s := f.session(ns, server, p, q.Get("id"))
	if s == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	off, errOff := strconv.ParseInt(q.Get("offset"), 10, 64)
	length, errLen := strconv.ParseInt(q.Get("length"), 10, 64)
	if errOff != nil || errLen != nil || off < 0 || length < 0 {
		http.Error(w, "bad range", http.StatusBadRequest)
		return
	}
	var part []byte
	if end := min(off+length, int64(len(s.data))); off < end {
		part = s.data[off:end]
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(part)
}

// editTruncate sets the size of the session's copy.
func (f *fakeAPI) editTruncate(w http.ResponseWriter, ns, server, p string, q url.Values) {
	s := f.session(ns, server, p, q.Get("id"))
	if s == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	size, err := strconv.ParseInt(q.Get("size"), 10, 64)
	if err != nil || size < 0 {
		http.Error(w, "bad size", http.StatusBadRequest)
		return
	}
	f.st.editTruncates = append(f.st.editTruncates, q)
	s.data = resize(s.data, size)
	w.WriteHeader(http.StatusNoContent)
}

// editCommit replaces the file with the session's copy and ends the session.
// Any refusal at commit (a parent folder missing, an excl file that now
// exists) ends the session too, so the file is left as it was.
func (f *fakeAPI) editCommit(w http.ResponseWriter, ns, server string, m map[string]*node, p string, q url.Values) {
	id := q.Get("id")
	s := f.session(ns, server, p, id)
	if s == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	delete(f.edits, id)
	n, exists := m[p]
	switch {
	case exists && n.dir:
		http.Error(w, "is a directory", http.StatusBadRequest)
		return
	case exists && s.excl:
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	if _, ok := m[path.Dir(p)]; !ok {
		http.Error(w, "no such folder", http.StatusNotFound)
		return
	}
	next := &node{data: s.data, mod: time.Now()}
	if exists {
		// A rewrite keeps the file's mode and owner, as an in-place write would.
		next.mode, next.hasMode, next.owner = n.mode, n.hasMode, n.owner
	}
	m[p] = next
	f.st.editCommits++
	w.WriteHeader(http.StatusNoContent)
}

// setAttr applies mode, mtime and size to one entry. Access times are
// accepted but not kept.
func (f *fakeAPI) setAttr(w http.ResponseWriter, m map[string]*node, p string, q url.Values) {
	f.st.setattrs = append(f.st.setattrs, q)
	n, ok := m[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// With nofollow only the link's own times change: a mode or size change
	// has to open the entry, which the agent never does through a link.
	if n.link != "" && (q.Get("mode") != "" || q.Get("size") != "") {
		http.Error(w, "path escapes root (symbolic link in path)", http.StatusBadRequest)
		return
	}
	if v := q.Get("mode"); v != "" {
		mode, err := strconv.ParseUint(v, 8, 32)
		if err != nil {
			http.Error(w, "bad mode", http.StatusBadRequest)
			return
		}
		n.mode, n.hasMode = uint32(mode), true
	}
	if v := q.Get("mtime"); v != "" {
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			http.Error(w, "bad mtime", http.StatusBadRequest)
			return
		}
		n.mod = time.Unix(sec, 0).UTC()
	}
	if v := q.Get("size"); v != "" {
		size, err := strconv.ParseInt(v, 10, 64)
		if err != nil || size < 0 {
			http.Error(w, "bad size", http.StatusBadRequest)
			return
		}
		n.data = resize(n.data, size)
	}
	w.WriteHeader(http.StatusNoContent)
}

// statfs answers fixed volume figures for an existing path.
func (f *fakeAPI) statfs(w http.ResponseWriter, m map[string]*node, p string) {
	f.st.statfsCalls++
	if _, ok := m[p]; !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{
		"blockSize": 4096, "fragmentSize": 4096, "blocks": 1000, "blocksFree": 400,
		"blocksAvailable": 300, "files": 100, "filesFree": 50, "nameMax": 255,
		"readOnly": f.volumeRO, "id": 42,
	})
}

func (f *fakeAPI) serverExists(ns, server string) bool {
	for _, s := range f.servers {
		if s.Namespace == ns && s.Server == server {
			return true
		}
	}
	return false
}

func (f *fakeAPI) list(w http.ResponseWriter, m map[string]*node, p string) {
	n, ok := m[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !n.dir {
		http.Error(w, "not a directory", http.StatusBadRequest)
		return
	}
	out := []wireEntry{}
	for k, c := range m {
		// Reserved names are listed too, so the file system's own filter is tested.
		if k == "/" || path.Dir(k) != p {
			continue
		}
		out = append(out, toWire(k, c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, out)
}

func (f *fakeAPI) download(w http.ResponseWriter, r *http.Request, m map[string]*node, p string) {
	n, ok := m[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if n.dir {
		http.Error(w, "is a directory", http.StatusBadRequest)
		return
	}
	f.st.downloads++
	f.st.ranges = append(f.st.ranges, r.Header.Get("Range"))
	http.ServeContent(w, r, path.Base(p), n.mod, bytes.NewReader(n.data))
}

func (f *fakeAPI) mkdir(w http.ResponseWriter, m map[string]*node, p string) {
	if n, ok := m[p]; ok {
		if n.dir {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	ensureParents(m, p)
	m[p] = &node{dir: true, mod: time.Now()}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeAPI) rename(w http.ResponseWriter, r *http.Request, m map[string]*node) {
	var in struct {
		From      string `json:"from"`
		To        string `json:"to"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	for _, raw := range []string{in.From, in.To} {
		if status, msg := checkPath(raw); status != 0 {
			http.Error(w, msg, status)
			return
		}
	}
	from := path.Clean("/" + in.From)
	to := path.Clean("/" + in.To)
	if from == "/" || to == "/" {
		http.Error(w, "root", http.StatusBadRequest)
		return
	}
	if _, ok := m[from]; !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if _, ok := m[to]; ok {
		if !in.Overwrite {
			http.Error(w, "exists", http.StatusConflict)
			return
		}
		for k := range m {
			if k == to || strings.HasPrefix(k, to+"/") {
				delete(m, k)
			}
		}
	}
	var moved []string
	for k := range m {
		if k == from || strings.HasPrefix(k, from+"/") {
			moved = append(moved, k)
		}
	}
	for _, k := range moved {
		n := m[k]
		delete(m, k)
		m[to+strings.TrimPrefix(k, from)] = n
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeAPI) delete(w http.ResponseWriter, m map[string]*node, p string, q url.Values) {
	if p == "/" {
		http.Error(w, "root", http.StatusBadRequest)
		return
	}
	n, ok := m[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if n.dir && hasChildren(m, p) {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Like the agent, type=file refuses a directory and type=dir anything else.
	if (q.Get("type") == "file" && n.dir) || (q.Get("type") == "dir" && !n.dir) {
		http.Error(w, "wrong type", http.StatusConflict)
		return
	}
	delete(m, p)
	f.st.deletes = append(f.st.deletes, q)
	w.WriteHeader(http.StatusNoContent)
}

// stream reads the whole body, then commits it. It commits nothing when the
// body ends in an error, which is how an aborted upload stays uncommitted.
func (f *fakeAPI) stream(w http.ResponseWriter, r *http.Request, m map[string]*node, p string, q url.Values) {
	off, err := strconv.ParseInt(q.Get("offset"), 10, 64)
	if err != nil || off < 0 {
		http.Error(w, "bad offset", http.StatusBadRequest)
		return
	}
	if n, ok := m[p]; ok && n.dir {
		http.Error(w, "is a directory", http.StatusBadRequest)
		return
	}
	var prefix []byte
	if off > 0 {
		n, ok := m[p]
		if !ok || off > int64(len(n.data)) {
			http.Error(w, "bad offset", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		prefix = n.data[:off]
	}
	f.st.streamQueries = append(f.st.streamQueries, q)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "body read", http.StatusBadRequest)
		return
	}
	if f.streamFail != 0 {
		http.Error(w, "injected", f.streamFail)
		return
	}
	data := append(append([]byte(nil), prefix...), body...)
	ensureParents(m, p)
	m[p] = &node{data: data, mod: time.Now()}
	w.WriteHeader(http.StatusNoContent)
}

// fixture is one FS on top of a fresh fake API.
type fixture struct {
	api *fakeAPI
	fs  *FS
}

func newFixture(t *testing.T, target *apiclient.Target, opts Options, servers []apiclient.ServerRef) fixture {
	t.Helper()
	api := newFakeAPI(t, servers)
	sess := apiclient.Session{Token: testToken, User: "Alice", Target: target}
	return fixture{api: api, fs: New(api.client(t), sess, opts)}
}

// opReq is a request for a path-only operation.
func opReq(method, p string) *sftp.Request {
	return &sftp.Request{Method: method, Filepath: p}
}

// openReq is a Put or Get request carrying open flags.
func openReq(p string, flags uint32) *sftp.Request {
	return &sftp.Request{Method: "Put", Filepath: p, Flags: flags}
}

// listNames lists everything a ListerAt holds, following pkg/sftp's paging.
func listNames(t *testing.T, l sftp.ListerAt) []os.FileInfo {
	t.Helper()
	var out []os.FileInfo
	buf := make([]os.FileInfo, 4)
	var off int64
	for {
		n, err := l.ListAt(buf, off)
		out = append(out, buf[:n]...)
		off += int64(n)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("ListAt: %v", err)
		}
		if n == 0 {
			t.Fatal("ListAt made no progress")
		}
	}
}

// names returns the names of a ListerAt's entries.
func names(t *testing.T, l sftp.ListerAt) []string {
	t.Helper()
	var out []string
	for _, fi := range listNames(t, l) {
		out = append(out, fi.Name())
	}
	return out
}

// chownAllowed are the ids the fake's agent accepts: the game's (1000) and
// its own (65532), like an agent started with --chown-uid=1000.
var chownAllowed = map[string]bool{"1000": true, "65532": true}

// chown sets the owner of one entry. Caller holds mu.
func (f *fakeAPI) chown(w http.ResponseWriter, m map[string]*node, p string, q url.Values) {
	f.st.chowns = append(f.st.chowns, q)
	if f.chownFail != 0 {
		http.Error(w, "chown refused", f.chownFail)
		return
	}
	n, ok := m[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	owner := [2]uint32{65532, 65532}
	if n.owner != nil {
		owner = *n.owner
	}
	for i, key := range []string{"uid", "gid"} {
		v := q.Get(key)
		if v == "" {
			continue
		}
		if !chownAllowed[v] {
			http.Error(w, "owner not allowed", http.StatusForbidden)
			return
		}
		id, _ := strconv.ParseUint(v, 10, 32)
		owner[i] = uint32(id)
	}
	n.owner = &owner
	w.WriteHeader(http.StatusNoContent)
}

// setOwner gives a seeded entry an owner the fake reports.
func (f *fakeAPI) setOwner(ns, server, p string, uid, gid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tree(ns, server)[p].owner = &[2]uint32{uid, gid}
}

// ownerOf returns the owner set on one entry (65532/65532 when none is set).
func (f *fakeAPI) ownerOf(ns, server, p string) [2]uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n, ok := f.tree(ns, server)[p]; ok && n.owner != nil {
		return *n.owner
	}
	return [2]uint32{65532, 65532}
}

// setChownFail makes every later chown answer status code.
func (f *fakeAPI) setChownFail(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chownFail = code
}

// fakeReservedPrefixes are the names the agent refuses in any path. They are
// spelled out here, apart from the file system's own list, so a change to
// either shows up as a failing test.
var fakeReservedPrefixes = []string{
	".gameplane",
	".write-", ".create-", ".upload-", ".stream-", ".edit-",
	".archive-", ".manifest-", ".ex-", ".up-", ".dl-",
}

// fakeReserved reports whether any component of p is reserved.
func fakeReserved(p string) bool {
	for _, c := range strings.Split(p, "/") {
		for _, pre := range fakeReservedPrefixes {
			if strings.HasPrefix(c, pre) {
				return true
			}
		}
	}
	return false
}

// checkPath refuses a path the agent answers with a 400: a reserved
// component first, then a ".." component. It answers a zero status for a path
// that passes.
func checkPath(raw string) (int, string) {
	if fakeReserved(raw) {
		return http.StatusBadRequest, "dotfile access denied"
	}
	if slices.Contains(strings.Split(strings.TrimPrefix(raw, "/"), "/"), "..") {
		return http.StatusBadRequest, "path escapes root"
	}
	return 0, ""
}

// followsLastLink reports whether the agent route follows a symbolic link at
// the end of the path.
func followsLastLink(route string, q url.Values) bool {
	switch route {
	case "list", "download", "stream", "statfs",
		"editopen", "editwrite", "editread", "editstat", "edittruncate", "editsync", "editcommit", "editabort":
		return true
	case "stat":
		return q.Get("follow") == "true"
	case "setattr", "chown":
		return q.Get("nofollow") != "true"
	}
	return false
}

// resolveLinks resolves the symbolic links of p inside the tree, like the
// agent: an absolute target and ".." stay inside the root. The last
// component is resolved only with followLast, and only when its target
// exists: a dangling final link is kept as the link itself (the agent's walk
// then refuses it). It answers a status (400 for a loop) when it fails.
func resolveLinks(m map[string]*node, p string, followLast bool) (string, int) {
	hops := 0
	return resolveLinksHops(m, p, followLast, &hops)
}

func resolveLinksHops(m map[string]*node, p string, followLast bool, hops *int) (string, int) {
	queue := strings.Split(p, "/")
	var resolved []string
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		cand := "/" + strings.Join(append(append([]string(nil), resolved...), c), "/")
		n := m[cand]
		if n != nil && n.link != "" && len(queue) == 0 && followLast {
			if *hops++; *hops > 40 {
				return "", http.StatusBadRequest
			}
			tp := "/" + strings.Join(resolved, "/") + "/" + n.link
			if strings.HasPrefix(n.link, "/") {
				tp = n.link
			}
			target, status := resolveLinksHops(m, tp, true, hops)
			if status != 0 {
				return "", status
			}
			if m[target] == nil {
				// Dangling: the link stays, not its target.
				resolved = append(resolved, c)
				continue
			}
			return target, 0
		}
		if n != nil && n.link != "" && len(queue) > 0 {
			if *hops++; *hops > 40 {
				return "", http.StatusBadRequest
			}
			if strings.HasPrefix(n.link, "/") {
				resolved = nil
			}
			queue = append(strings.Split(n.link, "/"), queue...)
			continue
		}
		resolved = append(resolved, c)
	}
	return "/" + strings.Join(resolved, "/"), 0
}

// underFile reports whether an ancestor of p is a regular file (ENOTDIR).
func underFile(m map[string]*node, p string) bool {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if n := m[d]; n != nil && !n.dir && n.link == "" {
			return true
		}
	}
	return false
}

// symlink creates a link at p whose target is stored as given.
func (f *fakeAPI) symlink(w http.ResponseWriter, m map[string]*node, p string, q url.Values) {
	f.st.symlinks = append(f.st.symlinks, q)
	target := q.Get("target")
	if target == "" {
		http.Error(w, "invalid link target", http.StatusBadRequest)
		return
	}
	if _, ok := m[p]; ok || p == "/" {
		http.Error(w, "exists", http.StatusConflict)
		return
	}
	if d, ok := m[path.Dir(p)]; !ok || !d.dir {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// Like the agent, a new link's target is relative, stays inside the root
	// counted from the link's real folder and names no reserved entry.
	if status, msg := fakeTargetInRoot(strings.Count(strings.Trim(p, "/"), "/"), target); status != 0 {
		http.Error(w, msg, status)
		return
	}
	m[p] = &node{link: target, mod: time.Now()}
	w.WriteHeader(http.StatusNoContent)
}

// hardlink makes p a second name of the file target: both entries hold the
// same node. A folder is refused with 409.
func (f *fakeAPI) hardlink(w http.ResponseWriter, m map[string]*node, p string, q url.Values) {
	f.st.hardlinks = append(f.st.hardlinks, q)
	if status, msg := checkPath(q.Get("target")); status != 0 {
		http.Error(w, msg, status)
		return
	}
	src, status := resolveLinks(m, path.Clean("/"+q.Get("target")), false)
	if status != 0 {
		http.Error(w, "link error", status)
		return
	}
	n, ok := m[src]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if _, exists := m[p]; exists || n.dir || p == "/" {
		http.Error(w, "exists or folder", http.StatusConflict)
		return
	}
	if d, ok := m[path.Dir(p)]; !ok || !d.dir {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	m[p] = n
	w.WriteHeader(http.StatusNoContent)
}

// readlink answers {"target"} for a link; anything else is 409.
func (f *fakeAPI) readlink(w http.ResponseWriter, m map[string]*node, p string, q url.Values) {
	f.st.readlinks = append(f.st.readlinks, q)
	n, ok := m[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if n.link == "" {
		http.Error(w, "not a link", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]string{"target": n.link})
}

// seedSymlink creates a link, and any missing parent folders, before a test runs.
func (f *fakeAPI) seedSymlink(ns, server, p, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.tree(ns, server)
	ensureParents(m, p)
	m[p] = &node{link: target, mod: fixedTime}
}

// fakeTargetInRoot is the agent's check of a new link's target, read from a
// folder depth levels below the root. It answers a zero status when the
// target passes.
func fakeTargetInRoot(depth int, target string) (int, string) {
	if strings.HasPrefix(target, "/") {
		return http.StatusBadRequest, "path escapes root (absolute link target)"
	}
	// ".." may only lead the target: after a name it is refused.
	named := false
	for _, c := range strings.Split(target, "/") {
		switch {
		case c == "" || c == ".":
		case c == "..":
			if depth--; named || depth < 0 {
				return http.StatusBadRequest, "path escapes root (link target)"
			}
		case fakeReserved(c):
			return http.StatusBadRequest, "dotfile access denied"
		default:
			named = true
			depth++
		}
	}
	return 0, ""
}

// modTime returns an entry's modification time.
func (f *fakeAPI) modTime(ns, server, p string) time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tree(ns, server)[p].mod
}

// linkTarget returns the target of the link at p; ok is false when p is not a link.
func (f *fakeAPI) linkTarget(ns, server, p string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.tree(ns, server)[p]
	if !ok || n.link == "" {
		return "", false
	}
	return n.link, true
}
