package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Attrs are the attributes SetAttr changes. A nil field is left unchanged.
type Attrs struct {
	Mode  *uint32 // permission bits, at most 0o777
	Atime *time.Time
	Mtime *time.Time
	Size  *int64
	// NoFollow changes a symbolic link itself instead of its target.
	NoFollow bool
}

// SetAttr changes the mode, times and/or size of one entry. The agent follows
// a symbolic link at the end of path (inside the data root) unless NoFollow
// is set, and keeps a folder's setgid bit.
func (f *Files) SetAttr(ctx context.Context, path string, a Attrs) error {
	q := url.Values{"path": {path}}
	if a.Mode != nil {
		q.Set("mode", strconv.FormatUint(uint64(*a.Mode&0o777), 8))
	}
	if a.Atime != nil {
		q.Set("atime", strconv.FormatInt(a.Atime.Unix(), 10))
	}
	if a.Mtime != nil {
		q.Set("mtime", strconv.FormatInt(a.Mtime.Unix(), 10))
	}
	if a.Size != nil {
		q.Set("size", strconv.FormatInt(*a.Size, 10))
	}
	if a.NoFollow {
		q.Set("nofollow", "true")
	}
	return f.c.exec(ctx, "setattr", http.MethodPost, f.endpoint("setattr"), f.token, f.query(q), nil)
}

// Statfs holds the statvfs(3) figures of the volume behind a path.
type Statfs struct {
	BlockSize   uint64 `json:"blockSize"`
	FragSize    uint64 `json:"fragmentSize"`
	Blocks      uint64 `json:"blocks"`
	BlocksFree  uint64 `json:"blocksFree"`
	BlocksAvail uint64 `json:"blocksAvailable"`
	Files       uint64 `json:"files"`
	FilesFree   uint64 `json:"filesFree"`
	NameMax     uint64 `json:"nameMax"`
	ReadOnly    bool   `json:"readOnly"`
	ID          uint64 `json:"id"`
}

// Statfs returns the volume figures of the volume that holds path.
func (f *Files) Statfs(ctx context.Context, path string) (Statfs, error) {
	var out Statfs
	q := f.query(url.Values{"path": {path}})
	if err := f.c.callJSON(ctx, "statfs", http.MethodGet, f.endpoint("statfs"), f.token, q, nil, &out, maxListBody); err != nil {
		return Statfs{}, err
	}
	return out, nil
}

// Edit is an open edit session on one file: writes at any offset go to a
// temporary copy that replaces the file at Commit. Abort, or a session left
// idle, leaves the file untouched.
type Edit struct {
	f    *Files
	path string
	id   string
	// OpenSize is the size of the copy the agent actually opened. Older
	// agents omit this field, but cannot serve a UID-pinned edit.
	OpenSize *int64
}

// OpenEdit starts an edit session on path. keep starts from the file's
// current content (a missing file starts empty); excl refuses an existing
// file (ErrExists), now and at the commit.
func (f *Files) OpenEdit(ctx context.Context, path string, keep, excl bool) (*Edit, error) {
	q := url.Values{"path": {path}}
	if keep {
		q.Set("keep", "true")
	}
	if excl {
		q.Set("excl", "true")
	} else if f.uid != "" {
		// UID-pinned writers choose either an exclusive create or a
		// replacement. Never turn an intervening deletion into a create.
		q.Set("existing", "true")
	}
	var out struct {
		ID   string `json:"id"`
		Size *int64 `json:"size"`
	}
	resp, err := f.c.send(ctx, call{
		op: "editopen", method: http.MethodPost, endpoint: f.endpoint("editopen"),
		token: f.token, query: f.query(q), hc: f.c.streamHC,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := decodeJSON(resp.Body, &out); err != nil || out.ID == "" {
		return nil, &Error{Op: "editopen", Status: resp.StatusCode, Msg: "invalid response body", Err: ErrFailure}
	}
	e := &Edit{f: f, path: path, id: out.ID, OpenSize: out.Size}
	if f.uid != "" && (out.Size == nil || *out.Size < 0 || !keep && *out.Size != 0) {
		_ = e.Abort(ctx)
		return nil, &Error{Op: "editopen", Status: resp.StatusCode, Msg: "invalid edit size", Err: ErrFailure}
	}
	return e, nil
}

func (e *Edit) query(extra url.Values) url.Values {
	q := url.Values{"path": {e.path}, "id": {e.id}}
	for k, v := range extra {
		q[k] = v
	}
	return e.f.query(q)
}

// Write writes body at offset. A negative length sends the body chunked.
func (e *Edit) Write(ctx context.Context, offset int64, body io.Reader, length int64) error {
	resp, err := e.f.c.send(ctx, call{
		op: "editwrite", method: http.MethodPut, endpoint: e.f.endpoint("editwrite"),
		token: e.f.token, query: e.query(url.Values{"offset": {strconv.FormatInt(offset, 10)}}),
		body: plainReader{r: body}, length: length, contentType: "application/octet-stream",
		hc: e.f.c.streamHC,
	})
	if err != nil {
		return err
	}
	return drainClose(resp)
}

// WriteAt writes p at offset in one request.
func (e *Edit) WriteAt(ctx context.Context, p []byte, offset int64) error {
	return e.Write(ctx, offset, bytes.NewReader(p), int64(len(p)))
}

// ReadAt reads up to len(p) bytes at offset from the session's copy. It
// returns io.EOF with fewer bytes at the end of the copy.
func (e *Edit) ReadAt(ctx context.Context, p []byte, offset int64) (int, error) {
	q := e.query(url.Values{"offset": {strconv.FormatInt(offset, 10)}, "length": {strconv.Itoa(len(p))}})
	resp, err := e.f.c.send(ctx, call{
		op: "editread", method: http.MethodGet, endpoint: e.f.endpoint("editread"),
		token: e.f.token, query: q, hc: e.f.c.hc,
	})
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	n, err := io.ReadFull(resp.Body, p)
	switch {
	case err == nil:
		return n, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return n, io.EOF
	default:
		return n, &Error{Op: "editread", Msg: err.Error(), Err: ErrUnavailable}
	}
}

// Size returns the current size of the session's copy.
func (e *Edit) Size(ctx context.Context) (int64, error) {
	var out struct {
		Size int64 `json:"size"`
	}
	if err := e.f.c.callJSON(ctx, "editstat", http.MethodGet, e.f.endpoint("editstat"), e.f.token, e.query(nil), nil, &out, maxListBody); err != nil {
		return 0, err
	}
	return out.Size, nil
}

// Truncate sets the size of the session's copy.
func (e *Edit) Truncate(ctx context.Context, size int64) error {
	return e.f.c.exec(ctx, "edittruncate", http.MethodPost, e.f.endpoint("edittruncate"), e.f.token,
		e.query(url.Values{"size": {strconv.FormatInt(size, 10)}}), nil)
}

// Sync flushes the session's copy to the volume.
func (e *Edit) Sync(ctx context.Context) error {
	return e.f.c.exec(ctx, "editsync", http.MethodPost, e.f.endpoint("editsync"), e.f.token, e.query(nil), nil)
}

// Commit replaces the file with the session's copy and ends the session.
func (e *Edit) Commit(ctx context.Context) error {
	resp, err := e.f.c.send(ctx, call{
		op: "editcommit", method: http.MethodPost, endpoint: e.f.endpoint("editcommit"),
		token: e.f.token, query: e.query(nil), hc: e.f.c.streamHC,
	})
	if err != nil {
		return err
	}
	return drainClose(resp)
}

// Abort ends the session and leaves the file untouched.
func (e *Edit) Abort(ctx context.Context) error {
	return e.f.c.exec(ctx, "editabort", http.MethodDelete, e.f.endpoint("editabort"), e.f.token, e.query(nil), nil)
}

// decodeJSON decodes a small JSON answer.
func decodeJSON(r io.Reader, out any) error {
	return json.NewDecoder(io.LimitReader(r, maxErrorBody)).Decode(out)
}
