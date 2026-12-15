package vfs

import (
	"errors"
	"io"
	"math"
	"testing"
	"time"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
	"github.com/pkg/sftp"
)

func pinnedFixture(t *testing.T) fixture {
	t.Helper()
	return newFixture(t, &apiclient.Target{Namespace: testNS, Server: "survival", UID: "first"}, Options{}, testServers)
}

func TestPinnedGlobChecksStatWithoutASecondAgentRead(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.seedFile(testNS, "survival", "/mods/a", []byte("one"))
	fx.api.seedDir(testNS, "survival", "/mods/b")
	if _, err := fx.fs.Filelist(opReq("List", "/mods")); err != nil {
		t.Fatal(err)
	}
	list, err := fx.fs.Lstat(opReq("Lstat", "/mods/a"))
	if err != nil || list.(listerAt)[0].Size() != 3 {
		t.Fatalf("cached lstat: %v, %v", list, err)
	}
	if _, err := fx.fs.Filelist(opReq("Stat", "/mods/b")); err != nil {
		t.Fatal(err)
	}
	if err := fx.fs.Filecmd(opReq("Rmdir", "/mods/a")); !errors.Is(err, sftp.ErrSSHFxFailure) {
		t.Fatalf("rmdir file: %v", err)
	}
	if err := fx.fs.Filecmd(opReq("Remove", "/mods/b")); !errors.Is(err, sftp.ErrSSHFxFailure) {
		t.Fatalf("remove directory: %v", err)
	}
	if err := fx.fs.Filecmd(opReq("Remove", "/mods/a")); err != nil {
		t.Fatal(err)
	}
	if err := fx.fs.Filecmd(opReq("Rmdir", "/mods/b")); err != nil {
		t.Fatal(err)
	}
	got := fx.api.snapshot()
	if got.statCalls != 0 || got.listedChecks != 2 || len(got.deletes) != 2 {
		t.Fatalf("full stats=%d, authorizations=%d, deletes=%v", got.statCalls, got.listedChecks, got.deletes)
	}
	for _, q := range got.deletes {
		if q.Get("expectedUID") != "first" {
			t.Fatalf("delete missing UID: %v", q)
		}
	}
}

func TestListedMetadataCannotCrossServerIdentities(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.seedFile(testNS, "survival", "/a", []byte("original"))
	if _, err := fx.fs.Filelist(opReq("List", "/")); err != nil {
		t.Fatal(err)
	}
	fx.api.seedFile(testNS, "survival", "/a", []byte("new"))
	fx.fs.target.UID = "replacement"
	list, err := fx.fs.Filelist(opReq("Stat", "/a"))
	if err != nil || list.(listerAt)[0].Size() != 3 {
		t.Fatalf("stat after replacement: %v, %v", list, err)
	}
	if got := fx.api.snapshot(); got.statCalls != 1 || got.listedChecks != 0 {
		t.Fatalf("reused a different UID's listing: %+v", got)
	}
}

func TestPinnedReadRechecksAfterIdleAndDuringContinuousReads(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.seedFile(testNS, "survival", "/file", []byte("0123456789"))
	handle, err := fx.fs.Fileread(openReq("/file", fxfRead))
	if err != nil {
		t.Fatal(err)
	}
	reader := handle.(*readerAt)
	defer reader.Close()
	read := func(off int64, probes int) {
		t.Helper()
		var data [1]byte
		if n, err := reader.ReadAt(data[:], off); n != 1 || err != nil || data[0] != '0'+byte(off) {
			t.Fatalf("read at %d: %q, %v", off, data, err)
		}
		if got := fx.api.snapshot().statCalls; got != probes {
			t.Fatalf("read at %d: probes including open = %d, want %d", off, got, probes)
		}
	}
	read(0, 1)
	reader.verified = time.Now().Add(-2 * time.Second)
	reader.checked = time.Now()
	read(1, 1)
	read(4, 1) // Hold bytes 2 and 3.
	reader.checked = time.Now().Add(-2 * time.Second)
	if n, err := reader.ReadAt(make([]byte, 1), math.MaxInt64); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("offset past EOF: %d %v", n, err)
	}
	read(0, 1) // A backward seek outside the held range needs only the new download.
	if got := fx.api.snapshot().downloads; got != 2 {
		t.Fatalf("backward seek opened %d downloads", got)
	}
	reader.checked = time.Now().Add(-2 * time.Second)
	read(2, 2)
	reader.verified = time.Now().Add(-6 * time.Second)
	reader.checked = time.Now()
	read(3, 3)
	reader.verified = time.Now().Add(-6 * time.Second)
	read(0, 3) // A new download verifies the backward seek itself.
	if got := fx.api.snapshot().downloads; got != 3 {
		t.Fatalf("held reads and a backward seek opened %d downloads", got)
	}
}
