package vfs

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
)

func TestPinnedTargetAndTreeFileHandles(t *testing.T) {
	for _, targeted := range []bool{false, true} {
		t.Run(fmt.Sprintf("target-%t", targeted), func(t *testing.T) {
			var stale atomic.Bool
			var removed atomic.Bool
			h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sftp/v1/servers" {
					_, _ = io.WriteString(w, `{"items":[{"namespace":"gameplane-games","server":"one","uid":"old","write":false}]}`)
					return
				}
				if r.URL.Query().Get("expectedUID") != "old" {
					t.Error("missing immutable UID")
					http.Error(w, "uid", http.StatusForbidden)
					return
				}
				if stale.Load() {
					http.Error(w, "denied", http.StatusForbidden)
					return
				}
				switch r.URL.Path {
				case "/servers/one/files/list":
					_, _ = io.WriteString(w, `[{"name":"file","dir":false}]`)
				case "/servers/one/files/stat":
					switch r.URL.Query().Get("intent") {
					case "read", "delete":
						_, _ = io.WriteString(w, `{"size":8,"dir":false}`)
					case "mkdir":
						http.NotFound(w, r)
					default:
						http.Error(w, "stat denied", http.StatusForbidden)
					}
				case "/servers/one/files/download":
					_, _ = io.WriteString(w, "contents")
				case "/servers/one/files/mkdir":
					w.WriteHeader(http.StatusNoContent)
				case "/servers/one/files/delete":
					if r.Method != http.MethodDelete || r.URL.Query().Get("type") != "file" {
						t.Error("expected a file-only delete")
					}
					removed.Store(true)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected %s", r.URL)
				}
			}))
			defer h.Close()
			c, err := apiclient.NewWithHTTPClient(apiclient.Config{BaseURL: h.URL, ServiceToken: "service"}, h.Client())
			if err != nil {
				t.Fatal(err)
			}
			session := apiclient.Session{Token: "gpsftp_user", User: "user"}
			prefix := "/one"
			if targeted {
				session.Target = &apiclient.Target{Namespace: testNS, Server: "one", UID: "old"}
				prefix = ""
			}
			f := New(c, session, Options{})
			if err := f.Filecmd(opReq("Mkdir", prefix+"/new")); err != nil {
				t.Fatal("upload hint denied mkdir", err)
			}
			if _, err := f.Filelist(opReq("List", prefix+"/listed")); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Filelist(opReq("Stat", prefix+"/listed/file")); err == nil {
				t.Fatal("stat allowed")
			}
			if err := f.Filecmd(opReq("Remove", prefix+"/listed/file")); err != nil || !removed.Load() {
				t.Fatalf("remove after listing: %v, deleted: %t", err, removed.Load())
			}
			file, err := f.Fileread(openReq(prefix+"/file", fxfRead))
			if err != nil {
				t.Fatal(err)
			}
			reader := file.(*readerAt)
			defer reader.Close()
			if _, err = reader.ReadAt(make([]byte, 1), 1); err != nil {
				t.Fatal(err)
			}
			if _, err = reader.ReadAt(make([]byte, 1), 4); err != nil {
				t.Fatal(err)
			}
			stale.Store(true)
			reader.lastRead = time.Now().Add(-2 * time.Second)
			if _, err = reader.ReadAt(make([]byte, 1), 0); err == nil || errors.Is(err, io.EOF) {
				t.Fatal("served a revoked or replaced file", err)
			}
			// A denied fresh range must invalidate the gap held from
			// the earlier download even if the idle timer just reset.
			buf := []byte{'?'}
			if n, err := reader.ReadAt(buf, 2); n != 0 || err == nil || errors.Is(err, io.EOF) || buf[0] != '?' {
				t.Fatalf("served buffered data after denial: %q n=%d err=%v", buf, n, err)
			}
		})
	}
}
