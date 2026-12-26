package vfs

import (
	"bytes"
	"errors"
	"math"
	"os"
	"testing"

	"github.com/pkg/sftp"
)

func (f *fakeAPI) requireUID(uid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fileUID = uid
}

func TestPinnedLinkRequiresFreshTargetStat(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	fx.api.seedFile(testNS, "survival", "/payload", []byte("original"))
	fx.api.seedSymlink(testNS, "survival", "/link", "payload")
	if _, err := fx.fs.Filelist(opReq("List", "/")); err != nil {
		t.Fatal(err)
	}
	l, err := fx.fs.Lstat(opReq("Lstat", "/link"))
	if err != nil || listNames(t, l)[0].Mode()&os.ModeSymlink == 0 {
		t.Fatalf("lstat = %v, %v", l, err)
	}
	fx.api.seedFile(testNS, "survival", "/payload", []byte("new"))
	l, err = fx.fs.Filelist(opReq("Stat", "/link"))
	if err != nil || listNames(t, l)[0].Size() != 3 {
		t.Fatalf("stat = %v, %v", l, err)
	}
	r, err := fx.fs.Fileread(openReq("/link", fxfRead))
	if err != nil {
		t.Fatal(err)
	}
	defer closeOrFail(t, r)
	var b [3]byte
	if n, err := r.ReadAt(b[:], 0); err != nil || n != len(b) || string(b[:]) != "new" {
		t.Fatalf("read = %d %q, %v", n, b, err)
	}
	if got := fx.api.snapshot(); got.listedChecks != 1 || got.statFollows != 2 || got.statCalls != 2 {
		t.Fatalf("checks=%d followed=%d stats=%d", got.listedChecks, got.statFollows, got.statCalls)
	}
}

func TestPinnedEditCannotMoveToReplacement(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	h, err := fx.fs.Filewrite(openReq("/draft", fxfWrite|fxfCreat))
	if err != nil {
		t.Fatal(err)
	}
	w := h.(*writer)
	defer func() { _ = w.Close() }()
	if _, err := w.WriteAt([]byte("draft"), 0); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if l, err := fx.fs.Filelist(opReq("Stat", "/draft")); err != nil || listNames(t, l)[0].Size() != 5 {
		t.Fatalf("open file stat: %v, %v", l, err)
	}
	buf := make([]byte, 5)
	if n, err := w.ReadAt(buf, 0); n != len(buf) || err != nil || string(buf) != "draft" {
		t.Fatalf("read before replacement = %d %q, %v", n, buf, err)
	}
	fx.api.requireUID("second")
	if _, err := fx.fs.Filelist(opReq("Stat", "/draft")); !errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
		t.Fatalf("stat after replacement = %v", err)
	}
	if n, err := w.ReadAt(buf, 0); n != 0 || !errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
		t.Fatalf("read after replacement = %d, %v", n, err)
	}
	if err := w.Close(); !errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
		t.Fatalf("commit after replacement = %v", err)
	}
	if _, ok := fx.api.fileData(testNS, "survival", "/draft"); ok {
		t.Fatal("wrote to replacement")
	}
}

func TestPinnedNegativeOffsetLeavesTheEditUsable(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	fx.api.seedFile(testNS, "survival", "/file", []byte("before"))
	w, err := fx.fs.Filewrite(openReq("/file", fxfWrite))
	if err != nil {
		t.Fatal(err)
	}
	defer closeOrFail(t, w)
	if n, err := w.WriteAt([]byte("x"), -1); n != 0 || !errors.Is(err, sftp.ErrSSHFxFailure) {
		t.Fatalf("negative write = %d, %v", n, err)
	}
	if n, err := w.WriteAt([]byte("B"), 0); n != 1 || err != nil {
		t.Fatalf("retry = %d, %v", n, err)
	}
	var buf [6]byte
	if n, err := w.(*writer).ReadAt(buf[:], 0); n != len(buf) || err != nil || string(buf[:]) != "Before" {
		t.Fatalf("retried edit = %q, %v", buf, err)
	}
}

func TestPinnedPendingOffsetsExpireWithChunks(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	h, err := fx.fs.Filewrite(openReq("/file", fxfWrite|fxfCreat))
	if err != nil {
		t.Fatal(err)
	}
	w := h.(*writer)
	defer func() { _ = w.Close() }()
	if _, err := w.WriteAt([]byte("a"), 0); err != nil {
		t.Fatal(err)
	}
	for i := range 2 * maxReorderChunks {
		for _, offset := range []int{2*i + 2, 2*i + 1} {
			if n, err := w.WriteAt([]byte("a"), int64(offset)); n != 1 || err != nil {
				t.Fatalf("write %d = %d, %v", offset, n, err)
			}
		}
		if len(w.pending) != 0 || w.pendingBytes != 0 || len(w.order) != 0 {
			t.Fatalf("retained drained offsets after %d gaps", i+1)
		}
	}
	if n, err := w.ReadAt(make([]byte, 2), math.MaxInt64-1); n != 0 || !errors.Is(err, sftp.ErrSSHFxOpUnsupported) {
		t.Fatalf("unrepresentable read = %d, %v", n, err)
	}
	closeOrFail(t, w)
	got, _ := fx.api.fileData(testNS, "survival", "/file")
	if !bytes.Equal(got, bytes.Repeat([]byte("a"), 1+4*maxReorderChunks)) {
		t.Fatalf("unexpected committed content, length %d", len(got))
	}
	if s := fx.api.snapshot(); len(s.editWrites) != 1 || s.editCommits != 1 || s.serversCalls != 0 {
		t.Fatalf("writes=%d commits=%d inventory=%d", len(s.editWrites), s.editCommits, s.serversCalls)
	}
}

func TestPinnedAttributesUseLiveFileDecision(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	fx.api.seedFile(testNS, "survival", "/data", []byte("original"))
	if err := fx.fs.Filecmd(&sftp.Request{Method: "Setstat", Filepath: "/data", Flags: attrPerm, Attrs: be32(0o600)}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.fs.StatVFS(opReq("StatVFS", "/data")); err != nil {
		t.Fatal(err)
	}
	if got := fx.api.snapshot(); got.serversCalls != 0 || len(got.setattrs) != 1 || got.statfsCalls != 1 {
		t.Fatalf("inventory=%d attrs=%d statfs=%d", got.serversCalls, len(got.setattrs), got.statfsCalls)
	}
}

func TestPinnedAppendUsesTheAgentCopySize(t *testing.T) {
	fx := pinnedFixture(t)
	fx.api.requireUID("first")
	fx.api.seedFile(testNS, "survival", "/data", []byte("kept"))
	h, err := fx.fs.Filewrite(openReq("/data", fxfWrite|fxfAppend))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.WriteAt([]byte("!"), 0); err != nil {
		t.Fatal(err)
	}
	closeOrFail(t, h)
	if data, ok := fx.api.fileData(testNS, "survival", "/data"); !ok || string(data) != "kept!" {
		t.Fatalf("append = %q", data)
	}
	s := fx.api.snapshot()
	if len(s.editOpens) != 1 || s.editOpens[0].Get("existing") != "true" || s.editOpens[0].Has("excl") ||
		len(s.editWrites) != 1 || s.editWrites[0].Get("offset") != "4" || s.statCalls != 1 {
		t.Fatalf("opens=%v writes=%v probes=%d", s.editOpens, s.editWrites, s.statCalls)
	}
}
