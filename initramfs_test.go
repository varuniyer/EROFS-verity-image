package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestModuleFiles(t *testing.T) {
	directory := t.TempDir()
	for name, content := range map[string]string{
		"modules.dep":     "k/dm-verity.ko.xz: k/dm-bufio.ko.xz\nk/dm-bufio.ko.xz:\nk/nvme.ko.xz: k/nvme-core.ko.xz k/auth.ko.xz\nk/nvme-core.ko.xz: k/auth.ko.xz\nk/auth.ko.xz:\n",
		"modules.builtin": "k/erofs.ko\n",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := moduleFiles(directory, []string{"nvme", "dm-verity", "erofs"})
	want := []string{"k/auth.ko.xz", "k/nvme-core.ko.xz", "k/nvme.ko.xz", "k/dm-bufio.ko.xz", "k/dm-verity.ko.xz"}
	if err != nil || !slices.Equal(files, want) {
		t.Errorf("%v, %v", files, err)
	}
	if _, err := moduleFiles(directory, []string{"overlay"}); err == nil {
		t.Error("a missing module passed")
	}
	// A kernel with the initramfs's four drivers built in leaves the initramfs without a module, whether or not it
	// builds other modules.
	for _, others := range []string{"", "kernel/net/other.ko: kernel/net/dependency.ko\nkernel/net/dependency.ko:\n"} {
		directory := t.TempDir()
		for name, content := range map[string]string{
			"modules.dep":     others,
			"modules.builtin": "kernel/drivers/nvme/host/nvme.ko\nkernel/drivers/md/dm-verity.ko\nkernel/fs/erofs/erofs.ko\nkernel/fs/overlayfs/overlay.ko\n",
		} {
			if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if files, err := moduleFiles(directory, []string{"nvme", "dm-verity", "erofs", "overlay"}); err != nil || len(files) != 0 {
			t.Errorf("built-in drivers beside the modules %q: %v, %v", others, files, err)
		}
	}
}
