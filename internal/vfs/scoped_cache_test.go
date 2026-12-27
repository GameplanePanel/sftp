package vfs

import (
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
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

func checkPinnedRead(t *testing.T, reader io.ReaderAt, api *fakeAPI) func(int64, int) {
	t.Helper()
	return func(off int64, probes int) {
		t.Helper()
		var data [1]byte
		if n, err := reader.ReadAt(data[:], off); n != 1 || err != nil || data[0] != '0'+byte(off) {
			t.Fatalf("read at %d: %q, %v", off, data, err)
		}
		if got := api.snapshot().statCalls; got != probes {
			t.Fatalf("read at %d: probes including open = %d, want %d", off, got, probes)
		}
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
	read := checkPinnedRead(t, reader, fx.api)
	read(0, 1)
	reader.verified = time.Now().Add(-2 * time.Second)
	reader.lastRead = time.Now()
	read(1, 1)
	reader.lastRead = time.Now().Add(-1250 * time.Millisecond) // A short batch pause must not cost a probe.
	read(4, 1)                                                 // Hold bytes 2 and 3.
	reader.lastRead = time.Now().Add(-2 * time.Second)
	if n, err := reader.ReadAt(make([]byte, 1), math.MaxInt64); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("offset past EOF: %d %v", n, err)
	}
	read(0, 1) // A backward seek outside the held range needs only the new download.
	if got := fx.api.snapshot().downloads; got != 2 {
		t.Fatalf("backward seek opened %d downloads", got)
	}
	reader.lastRead = time.Now().Add(-2 * time.Second)
	read(2, 2)
	reader.verified = time.Now().Add(-6 * time.Second)
	reader.lastRead = time.Now()
	read(3, 3)
	reader.verified = time.Now().Add(-6 * time.Second)
	read(0, 3) // A new download verifies the backward seek itself.
	if got := fx.api.snapshot().downloads; got != 3 {
		t.Fatalf("held reads and a backward seek opened %d downloads", got)
	}
}

type timedFileTransport struct {
	api   *fakeAPI
	delay time.Duration
}

func (tr *timedFileTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	tr.api.serve(w, req)
	time.Sleep(tr.delay)
	return w.Result(), nil
}

func TestPinnedReadMeasuresIdleFromCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeAPI{servers: testServers, fileUID: "first", trees: map[string]map[string]*node{}}
		api.seedFile(testNS, "survival", "/file", []byte("0123456789"))
		transport := &timedFileTransport{api: api}
		client, err := apiclient.NewWithHTTPClient(apiclient.Config{BaseURL: "https://panel.test"}, &http.Client{Transport: transport})
		if err != nil {
			t.Fatal(err)
		}
		target := &apiclient.Target{Namespace: testNS, Server: "survival", UID: "first"}
		fs := New(client, apiclient.Session{Token: testToken, User: "Alice", Target: target}, Options{})
		handle, err := fs.Fileread(openReq("/file", fxfRead))
		if err != nil {
			t.Fatal(err)
		}
		reader := handle.(*readerAt)
		defer reader.Close()
		read := checkPinnedRead(t, reader, api)

		transport.delay = 2 * time.Second
		read(0, 1) // The download took two seconds.
		read(3, 1) // The next packet is already waiting. Hold bytes 1 and 2.
		time.Sleep(1500 * time.Millisecond)
		read(1, 1)
		time.Sleep(1500 * time.Millisecond)
		read(2, 2) // Five seconds since download start, despite no idle gap.
		read(4, 2) // A two-second probe must not cause another probe.
		transport.delay = 0
		time.Sleep(2 * time.Second)
		read(5, 3) // A real gap still requires a probe.
		if got := api.snapshot().downloads; got != 1 {
			t.Fatalf("pipelined reads opened %d downloads, want one", got)
		}

		transport.delay = 5 * time.Second
		time.Sleep(2 * time.Second)
		if n, err := reader.ReadAt(make([]byte, 1), 6); n != 0 || err == nil || reader.cur != nil {
			t.Fatalf("probe expired in transit: n=%d, err=%v, stream open=%t", n, err, reader.cur != nil)
		}
	})
}

type delayedRead struct {
	io.ReadCloser
	reader *readerAt
}

func (d delayedRead) Read(dst []byte) (int, error) {
	n, err := d.ReadCloser.Read(dst)
	// Simulate an authorization deadline passing inside the HTTP read.
	d.reader.verified = time.Now().Add(-readRecheckInterval)
	return n, err
}

func TestPinnedReadRechecksBeforeReturningSlowBytes(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	fx.api.seedFile(testNS, "survival", "/file", []byte("0123456789"))
	handle, err := fx.fs.Fileread(openReq("/file", fxfRead))
	if err != nil {
		t.Fatal(err)
	}
	reader := handle.(*readerAt)
	defer reader.Close()
	var data [1]byte
	if n, err := reader.ReadAt(data[:], 0); err != nil || n != 1 || data[0] != '0' {
		t.Fatalf("first byte: %d %v %q", n, err, data)
	}
	reader.cur = delayedRead{reader.cur, reader}
	fx.api.requireUID("replacement")
	if n, err := reader.ReadAt(data[:], 1); n != 0 || err == nil || data[0] != 0 || reader.cur != nil {
		t.Fatalf("returned data from a replaced server: %d %v %q", n, err, data)
	}
}

type delayedReadClose struct {
	io.ReadCloser
	reader *readerAt
}

func (d delayedReadClose) Close() error {
	// The first body supplied a prefix. Its authorization expires before
	// the range retry, after the last successful Read on this body.
	d.reader.verified = time.Now().Add(-readRecheckInterval)
	return d.ReadCloser.Close()
}

func TestPinnedReadConfirmsPartialPacketAfterRangeRetry(t *testing.T) {
	for _, tc := range []struct {
		name          string
		slow, revoked bool
		probes        int
	}{
		{"shortened", false, false, 1},
		{"slow EOF", true, false, 2},
		{"replaced", true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := pinnedFixture(t)
			fx.api.requireUID("first")
			fx.api.seedFile(testNS, "survival", "/file", []byte("abc"))
			handle, err := fx.fs.Fileread(openReq("/file", fxfRead))
			if err != nil {
				t.Fatal(err)
			}
			reader := handle.(*readerAt)
			defer reader.Close()
			// Shorten the file between the opening stat and the download.
			// The next packet reads b and resumes at offset 2, now EOF.
			fx.api.seedFile(testNS, "survival", "/file", []byte("ab"))
			var data [2]byte
			if n, err := reader.ReadAt(data[:1], 0); n != 1 || err != nil || data[0] != 'a' {
				t.Fatalf("initial read = %d, %v, %q", n, err, data)
			}
			if tc.slow {
				reader.cur = delayedReadClose{reader.cur, reader}
			}
			if tc.revoked {
				fx.api.requireUID("replacement")
			}
			n, err := reader.ReadAt(data[:], 1)
			if tc.revoked {
				if n != 0 || err == nil || errors.Is(err, io.EOF) || data[0] != 0 || reader.cur != nil {
					t.Fatalf("denied resume returned a prefix: %d, %v, %q", n, err, data)
				}
			} else if n != 1 || !errors.Is(err, io.EOF) || data[0] != 'b' {
				t.Fatalf("short read = %d, %v, %q", n, err, data)
			}
			got := fx.api.snapshot()
			if got.statCalls != tc.probes {
				t.Fatalf("got %d probes including open, want %d", got.statCalls, tc.probes)
			}
			if !tc.revoked && (got.downloads != 2 || len(got.ranges) != 2 || got.ranges[1] != "bytes=2-") {
				t.Fatalf("got %d downloads, ranges %q", got.downloads, got.ranges)
			}
		})
	}
}
