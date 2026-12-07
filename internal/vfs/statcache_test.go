package vfs

import (
	"errors"
	"testing"

	"github.com/pkg/sftp"
)

// A globbed "rm *" lists the folder, stats every match, then removes each one.
// After the listing, neither the stats nor the removes may call the API's stat.
func TestGlobbedRemoveUsesListing(t *testing.T) {
	fx := newFixture(t, nil, Options{}, testServers)
	files := []string{"a.jar", "b.jar", "c.jar"}
	for _, name := range files {
		fx.api.seedFile(testNS, "survival", "/mods/"+name, []byte(name))
	}
	fx.api.seedDir(testNS, "survival", "/mods/sub")

	if _, err := fx.fs.Filelist(opReq("List", "/survival/mods")); err != nil {
		t.Fatalf("list: %v", err)
	}
	before := fx.api.snapshot().statCalls
	for _, name := range append(files, "sub") {
		if _, err := fx.fs.Lstat(opReq("Lstat", "/survival/mods/"+name)); err != nil {
			t.Fatalf("lstat %s: %v", name, err)
		}
	}
	for _, name := range files {
		if err := fx.fs.Filecmd(opReq("Remove", "/survival/mods/"+name)); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	if err := fx.fs.Filecmd(opReq("Remove", "/survival/mods/sub")); !errors.Is(err, sftp.ErrSSHFxFailure) {
		t.Fatalf("remove listed folder err = %v, want failure", err)
	}
	got := fx.api.snapshot()
	if n := got.statCalls - before; n != 0 {
		t.Fatalf("stat calls after listing = %d, want 0", n)
	}
	if len(got.deletes) != len(files) {
		t.Fatalf("deletes = %d, want %d (the listed folder must not be deleted)", len(got.deletes), len(files))
	}
	for _, name := range files {
		if fx.api.has(testNS, "survival", "/mods/"+name) {
			t.Fatalf("%s still exists", name)
		}
	}
	if !fx.api.has(testNS, "survival", "/mods/sub") {
		t.Fatal("listed folder was removed")
	}
}

// A change made through the connection drops the listed entry, so a later stat
// asks the API again instead of answering from the listing.
func TestOwnChangesDropListedEntries(t *testing.T) {
	fx := newFixture(t, nil, Options{}, testServers)
	fx.api.seedFile(testNS, "survival", "/d/gone.txt", []byte("g"))
	fx.api.seedFile(testNS, "survival", "/d/old.txt", []byte("o"))

	if _, err := fx.fs.Filelist(opReq("List", "/survival/d")); err != nil {
		t.Fatalf("list: %v", err)
	}
	if err := fx.fs.Filecmd(opReq("Remove", "/survival/d/gone.txt")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := fx.fs.Filelist(opReq("Stat", "/survival/d/gone.txt")); !errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
		t.Fatalf("stat removed file err = %v, want no such file", err)
	}
	if err := fx.fs.Filecmd(&sftp.Request{Method: "Rename", Filepath: "/survival/d/old.txt", Target: "/survival/d/new.txt"}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := fx.fs.Filelist(opReq("Stat", "/survival/d/old.txt")); !errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
		t.Fatalf("stat renamed source err = %v, want no such file", err)
	}
}

// A folder put in place of a listed file is not removed: remove asks the API
// to delete a file only, and the API refuses the folder. rmdir likewise asks
// for a folder only.
func TestRemoveRefusesSwappedType(t *testing.T) {
	fx := newFixture(t, nil, Options{}, testServers)
	fx.api.seedFile(testNS, "survival", "/d/was-file", []byte("f"))
	fx.api.seedDir(testNS, "survival", "/d/was-dir")

	if _, err := fx.fs.Filelist(opReq("List", "/survival/d")); err != nil {
		t.Fatalf("list: %v", err)
	}
	fx.api.mu.Lock()
	m := fx.api.tree(testNS, "survival")
	m["/d/was-file"] = &node{dir: true, mod: fixedTime}
	fx.api.mu.Unlock()

	if err := fx.fs.Filecmd(opReq("Remove", "/survival/d/was-file")); !errors.Is(err, sftp.ErrSSHFxFailure) {
		t.Fatalf("remove swapped folder err = %v, want failure", err)
	}
	if !fx.api.has(testNS, "survival", "/d/was-file") {
		t.Fatal("folder that replaced a listed file was removed")
	}
	got := fx.api.snapshot().deletes
	if len(got) != 0 {
		t.Fatalf("deletes = %v, want none committed", got)
	}

	// rmdir stats first, so swap after a successful stat is simulated by
	// replacing the folder with a file between list and rmdir: the stat sees
	// the file and refuses before any delete.
	fx.api.mu.Lock()
	m["/d/was-dir"] = &node{data: []byte("x"), mod: fixedTime}
	fx.api.mu.Unlock()
	if err := fx.fs.Filecmd(opReq("Rmdir", "/survival/d/was-dir")); !errors.Is(err, sftp.ErrSSHFxFailure) {
		t.Fatalf("rmdir on file err = %v, want failure", err)
	}
	if !fx.api.has(testNS, "survival", "/d/was-dir") {
		t.Fatal("file was removed by rmdir")
	}
}

// remove and rmdir name the type they expect on the delete call.
func TestDeleteSendsType(t *testing.T) {
	fx := newFixture(t, nil, Options{}, testServers)
	fx.api.seedFile(testNS, "survival", "/f", []byte("f"))
	fx.api.seedDir(testNS, "survival", "/d")
	if err := fx.fs.Filecmd(opReq("Remove", "/survival/f")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := fx.fs.Filecmd(opReq("Rmdir", "/survival/d")); err != nil {
		t.Fatalf("rmdir: %v", err)
	}
	got := fx.api.snapshot().deletes
	if len(got) != 2 || got[0].Get("type") != "file" || got[1].Get("type") != "dir" {
		t.Fatalf("delete queries = %v, want type=file then type=dir", got)
	}
}
