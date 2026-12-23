package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFindMapping reads device names from files laid out as sysfs lays them out.
func TestFindMapping(t *testing.T) {
	sysfs := t.TempDir()
	previous := mappingNames
	t.Cleanup(func() { mappingNames = previous })
	mappingNames = filepath.Join(sysfs, "dm-*/dm/name")
	if err := os.MkdirAll(filepath.Join(sysfs, "dm-0/dm"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfs, "dm-0/dm/name"), []byte("root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if directory, found, err := findMapping("root"); err != nil || !found || directory != filepath.Join(sysfs, "dm-0/dm") {
		t.Errorf("findMapping(root) = %q, %v, %v", directory, found, err)
	}
	if _, found, err := findMapping(varMapping); err != nil || found {
		t.Errorf("a locked /var reads as mapped: %v, %v", found, err)
	}
}
