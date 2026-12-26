package vfs

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

func directoryForTest(t *testing.T, fx fixture, path string) *directoryHandle {
	t.Helper()
	list, err := fx.fs.Filelist(opReq("List", path).WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	return list.(*directoryHandle)
}

func assertDirectoryRefused(t *testing.T, d *directoryHandle, offset int64) {
	t.Helper()
	d.checked = time.Now().Add(-readRecheckInterval)
	var dst [1]os.FileInfo
	for range 2 {
		if n, err := d.ListAt(dst[:], offset); n != 0 || err == nil || errors.Is(err, io.EOF) || dst[0] != nil {
			t.Fatalf("stale page: n=%d err=%v entry=%v", n, err, dst[0])
		}
	}
}

func TestDirectoryHandlePageBounds(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	fx.api.seedFile(testNS, "survival", "/a", []byte("a"))
	d := directoryForTest(t, fx, "/")
	if n, err := d.ListAt(nil, 0); n != 0 || err != nil {
		t.Fatalf("empty buffer: n=%d err=%v", n, err)
	}
	var dst [2]os.FileInfo
	if n, err := d.ListAt(dst[:0], 0); n != 0 || err != nil || dst[0] != nil {
		t.Fatalf("empty view into a larger buffer: n=%d err=%v entries=%v", n, err, dst)
	}
	for _, off := range []int64{-1, 1, 1 << 62} {
		if n, err := d.ListAt(dst[:], off); n != 0 || !errors.Is(err, io.EOF) || dst[0] != nil {
			t.Fatalf("offset %d: n=%d err=%v entries=%v", off, n, err, dst)
		}
	}
	if n, err := d.ListAt(dst[:], 0); n != 1 || !errors.Is(err, io.EOF) || dst[0] == nil || dst[0].Name() != "a" || dst[1] != nil {
		t.Fatalf("oversized buffer: n=%d err=%v entries=%v", n, err, dst)
	}
}

func TestDirectoryHandleRefreshesOnlyWhenDue(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	for _, name := range []string{"/a", "/b", "/c"} {
		fx.api.seedFile(testNS, "survival", name, []byte("abc"))
	}
	d := directoryForTest(t, fx, "/")
	var page [1]os.FileInfo
	for i, want := range []string{"a", "b"} {
		if n, err := d.ListAt(page[:], int64(i)); n != 1 || err != nil || page[0].Name() != want {
			t.Fatalf("page %d: n=%d err=%v entry=%v", i, n, err, page[0])
		}
	}
	if _, err := fx.fs.Lstat(opReq("Lstat", "/b")); err != nil {
		t.Fatal(err)
	}
	if s := fx.api.snapshot(); s.listCalls != 1 || s.listedChecks != 1 || s.statCalls != 0 || s.serversCalls != 0 {
		t.Fatalf("short listing: %+v", s)
	}
	d.checked = time.Now().Add(-readRecheckInterval)
	fx.api.seedFile(testNS, "survival", "/c", []byte("updated"))
	if n, err := d.ListAt(page[:], 2); n != 1 || !errors.Is(err, io.EOF) || page[0].Name() != "c" || page[0].Size() != 7 {
		t.Fatalf("refreshed page: n=%d err=%v entry=%v", n, err, page[0])
	}
	if s := fx.api.snapshot(); s.listCalls != 2 || s.statCalls != 0 || s.serversCalls != 0 {
		t.Fatalf("stale listing: %+v", s)
	}
}

func TestDirectoryHandleRejectsStaleEntries(t *testing.T) {
	for _, scenario := range []string{"hidden child", "symlink retargeted", "target UID replaced", "server folder UID replaced"} {
		t.Run(scenario, func(t *testing.T) {
			target := &apiclient.Target{Namespace: testNS, Server: "survival", UID: "first"}
			if scenario == "server folder UID replaced" {
				target = nil
			}
			fx := newFixture(t, target, Options{}, []apiclient.ServerRef{{Namespace: testNS, Server: "survival", UID: "first"}})
			fx.api.requireUID("first")
			dir := "/"
			switch scenario {
			case "symlink retargeted":
				dir = "/alias"
				fx.api.seedSymlink(testNS, "survival", dir, "original")
				fx.api.seedFile(testNS, "survival", "/original/a", nil)
				fx.api.seedFile(testNS, "survival", "/original/b", nil)
				fx.api.seedFile(testNS, "survival", "/different/a", nil)
			default:
				if scenario == "server folder UID replaced" {
					dir = "/survival"
				}
				fx.api.seedFile(testNS, "survival", "/a", nil)
				fx.api.seedFile(testNS, "survival", "/b", nil)
			}
			d := directoryForTest(t, fx, dir)
			var first [1]os.FileInfo
			if n, err := d.ListAt(first[:], 0); n != 1 || err != nil || first[0].Name() != "a" {
				t.Fatalf("first page: %d %v %v", n, err, first)
			}
			switch scenario {
			case "hidden child":
				fx.api.removeNode(testNS, "survival", "/b")
			case "symlink retargeted":
				fx.api.seedSymlink(testNS, "survival", dir, "different")
			default:
				fx.api.requireUID("replacement")
			}
			assertDirectoryRefused(t, d, 1)
		})
	}
}

func TestVirtualDirectoryHandleRechecksVisibilityAndUID(t *testing.T) {
	for _, dir := range []string{"/", "/_namespaces", "/_namespaces/" + otherNS} {
		t.Run(dir, func(t *testing.T) {
			servers := []apiclient.ServerRef{
				{Namespace: testNS, Server: "survival", UID: "first"},
				{Namespace: otherNS, Server: "modded", UID: "second"},
			}
			fx := newFixture(t, nil, Options{}, servers)
			d := directoryForTest(t, fx, dir)
			if s := fx.api.snapshot(); s.serversCalls != 1 || s.listCalls != 0 {
				t.Fatalf("inventory calls=%d file calls=%d", s.serversCalls, s.listCalls)
			}
			fx.api.mu.Lock()
			switch dir {
			case "/":
				fx.api.servers[0].UID = "replaced"
			case "/_namespaces":
				fx.api.servers = fx.api.servers[:1]
			default:
				fx.api.servers[1].UID = "replaced"
			}
			fx.api.mu.Unlock()
			assertDirectoryRefused(t, d, 0)
			if got := fx.api.snapshot().serversCalls; got != 2 {
				t.Fatalf("refused handle used %d inventory calls", got)
			}
		})
	}
}

func TestVirtualStatDoesNotDiscloseWithdrawnServer(t *testing.T) {
	fx := newFixture(t, nil, Options{}, testServers)
	_ = directoryForTest(t, fx, "/")
	fx.api.mu.Lock()
	fx.api.servers = nil
	fx.api.mu.Unlock()
	for _, name := range []string{"/survival", "/_namespaces/" + otherNS, "/_namespaces/" + otherNS + "/modded"} {
		if _, err := fx.fs.Filelist(opReq("Stat", name)); !errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
			t.Fatalf("stat %s after withdrawal: %v", name, err)
		}
	}
	if got := names(t, directoryForTest(t, fx, "/")); len(got) != 0 {
		t.Fatalf("revoked root listing: %v", got)
	}
}

func TestCanceledDirectoryDropsUnsentEntries(t *testing.T) {
	fx := newFixture(t, nil, Options{}, testServers)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	list, err := fx.fs.Filelist(opReq("List", "/").WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	var dst [1]os.FileInfo
	if n, err := list.ListAt(dst[:], 0); n != 0 || !errors.Is(err, sftp.ErrSSHFxFailure) || dst[0] != nil {
		t.Fatalf("cancelled listing: n=%d err=%v entry=%v", n, err, dst[0])
	}
}
