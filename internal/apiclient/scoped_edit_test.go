package apiclient

import (
	"errors"
	"net/http"
	"testing"
)

func TestPinnedOpenRequiresActualSizeAndAbortsUnusableSessions(t *testing.T) {
	for _, answer := range []string{`{"id":"e7"}`, `{"id":"e7","size":-1}`, `{"id":"e7","size":2}`} {
		rc := &recorder{}
		c := newTestClient(t, rc.serve(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(answer))
		}))
		files := c.Files("gpsftp_tok", "mods", "survival").ForUID("first")
		if edit, err := files.OpenEdit(t.Context(), "/file", false, true); edit != nil || !errors.Is(err, ErrFailure) {
			t.Fatalf("accepted %s: %v, %v", answer, edit, err)
		}
		req := rc.last(t)
		wantOp(t, req, http.MethodDelete, "editabort")
		if req.query.Get("expectedUID") != "first" || req.query.Get("id") != "e7" || req.query.Get("path") != "/file" {
			t.Fatalf("abort query = %v", req.query)
		}
	}
}
