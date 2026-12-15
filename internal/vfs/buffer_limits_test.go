package vfs

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

func TestPinnedCacheInvalidatesInFlightListing(t *testing.T) {
	fs := pinnedFixture(t).fs
	dir := location{namespace: testNS, server: "survival", uid: "first", rest: "/"}
	file := dir
	file.rest = "/a"
	entries := []fileInfo{{name: "a", size: 1}}
	for _, invalidate := range []func(location){fs.forgetFile, fs.forget} {
		fs.rememberListing(dir, entries, fs.startListing())
		if _, ok := fs.cachedInfo(file, statCacheTTL); !ok {
			t.Fatal("listing was not cached")
		}
		start := fs.startListing()
		invalidate(file)
		fs.rememberListing(dir, entries, start)
		if _, ok := fs.cachedInfo(file, statCacheTTL); ok {
			t.Fatal("late listing restored invalidated metadata")
		}
	}
}

func TestPinnedListingReleasesExpiredEntries(t *testing.T) {
	fs := pinnedFixture(t).fs
	dir := location{namespace: testNS, server: "survival", rest: "/sub", uid: "first"}
	old := time.Now().Add(-2 * statCacheTTL)
	fs.stats = map[string]cachedStat{
		"expired": {pinned: true, at: old},
		"legacy":  {at: old},
	}
	fs.rememberListing(dir, []fileInfo{{name: "b"}}, fs.startListing())
	if _, ok := fs.stats["expired"]; ok || len(fs.stats) != 2 {
		t.Fatalf("wrong entries retained: %v", fs.stats)
	}
}

func TestReadGapAccountingSurvivesSplitAndEviction(t *testing.T) {
	var r readerAt
	r.hold(0, []byte("abcdef"))
	var data [2]byte
	r.takeHeld(0, data[:], 2)
	if string(data[:]) != "cd" || len(r.held) != 2 || r.heldBytes != 6 {
		t.Fatalf("split %q: ranges=%d charged=%d", data, len(r.held), r.heldBytes)
	}
	r.takeHeld(1, data[:], 4)
	if string(data[:]) != "ef" || r.heldBytes != 6 {
		t.Fatalf("tail %q: charged=%d", data, r.heldBytes)
	}
	r.takeHeld(0, data[:], 0)
	if string(data[:]) != "ab" || r.heldBytes != 0 || len(r.held) != 0 {
		t.Fatalf("final %q: charged=%d", data, r.heldBytes)
	}
	for i := range maxHeldRanges + 1 {
		r.hold(int64(i), []byte{byte(i)})
	}
	if len(r.held) != maxHeldRanges || r.heldIndex(0, 1) >= 0 || r.heldBytes != maxHeldRanges {
		t.Fatalf("tiny gaps: ranges=%d bytes=%d", len(r.held), r.heldBytes)
	}
	r.hold(1000, make([]byte, maxSkipBytes))
	r.hold(1000+maxSkipBytes, make([]byte, maxSkipBytes))
	if len(r.held) != 2 || r.heldBytes != maxHeldBytes {
		t.Fatalf("large gaps: ranges=%d bytes=%d", len(r.held), r.heldBytes)
	}
}

func TestUnrepresentableWriteRangeAbortsUpload(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.seedFile(testNS, "survival", "/file", []byte("original"))
	h, err := fx.fs.Filewrite(openReq("/file", fxfWrite|fxfTrunc))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := h.WriteAt([]byte("xx"), math.MaxInt64-1); n != 0 || !errors.Is(err, sftp.ErrSSHFxOpUnsupported) {
		t.Fatalf("overflow accepted: %d %v", n, err)
	}
	if err := h.(*writer).Close(); err == nil {
		t.Fatal("close accepted aborted upload")
	}
	if got, ok := fx.api.fileData(testNS, "survival", "/file"); !ok || string(got) != "original" {
		t.Fatalf("changed file after abort: %q", got)
	}
}
