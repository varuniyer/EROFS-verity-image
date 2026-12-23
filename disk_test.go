package main

import (
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// command runs an external tool and returns its combined output, and skips the test where the tool is absent.
func command(t *testing.T, stdin string, name string, arguments ...string) string {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skip(name + " is absent")
	}
	run := exec.Command(name, arguments...)
	run.Stdin = strings.NewReader(stdin)
	output, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", name, err, output)
	}
	return string(output)
}

// TestAppendPartition grows a disk past its table, as the VM's volume is larger than the image, and has sfdisk
// verify the table that appendPartition leaves.
func TestAppendPartition(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(disk, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(disk, 64<<20); err != nil {
		t.Fatal(err)
	}
	command(t, "label: gpt\nname=esp, size=8MiB\nname=root-a, size=16MiB\n", "sfdisk", "--quiet", disk)
	if err := os.Truncate(disk, 256<<20); err != nil {
		t.Fatal(err)
	}
	if err := appendPartition(disk, "var", varPartitionType); err != nil {
		t.Fatal(err)
	}
	if report := command(t, "", "sfdisk", "--verify", disk); !strings.Contains(report, "No errors detected") {
		t.Errorf("sfdisk reports: %s", report)
	}
	listed := command(t, "", "sfdisk", "--dump", disk)
	table, err := readPartitionTable(disk)
	if err != nil {
		t.Fatal(err)
	}
	if len(table.Partitions) != 3 || table.Partitions[2].label != "var" || table.Partitions[2].number != 3 {
		t.Fatalf("the table holds %+v", table.Partitions)
	}
	for _, partition := range table.Partitions {
		for _, part := range []string{`name="` + partition.label + `"`, "uuid=" + strings.ToUpper(partition.GUID)} {
			if !strings.Contains(listed, part) {
				t.Errorf("sfdisk's listing lacks %s: %s", part, listed)
			}
		}
	}
	if end := table.Partitions[2].Start + table.Partitions[2].Size; end < (255<<20)/512 {
		t.Errorf("var ends at sector %d, short of the disk's end", end)
	}
	// The second copy at the disk's end serves a disk whose first copy is damaged.
	file, err := os.OpenFile(disk, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteAt([]byte("damaged!"), 512); err != nil {
		t.Fatal(err)
	}
	if fallback, err := readPartitionTable(disk); err != nil || len(fallback.Partitions) != 3 {
		t.Errorf("the backup table reads as %+v, %v", fallback.Partitions, err)
	}
}

// makeVarTemplate writes a compressed, empty 512 MiB ext4 filesystem with metadata_csum_seed.
func makeVarTemplate(t *testing.T, path string) {
	plain := strings.TrimSuffix(path, ".gz")
	command(t, "", "mke2fs", "-q", "-t", "ext4", "-b", "4096", "-I", "256", "-i", "16384", "-O", "metadata_csum,metadata_csum_seed",
		"-J", "size=128", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", plain, "512M")
	source, err := os.Open(plain)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed := gzip.NewWriter(file)
	if _, err := io.Copy(compressed, source); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestWriteFilesystem has e2fsck check the filesystem with its new UUID and hash seed.
func TestWriteFilesystem(t *testing.T) {
	directory := t.TempDir()
	previous := varTemplate
	t.Cleanup(func() { varTemplate = previous })
	varTemplate = filepath.Join(directory, "var.ext4.gz")
	makeVarTemplate(t, varTemplate)
	var identities []string
	for _, name := range []string{"first", "second"} {
		volume := filepath.Join(directory, name)
		if err := os.WriteFile(volume, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeFilesystem(volume); err != nil {
			t.Fatal(err)
		}
		command(t, "", "e2fsck", "-f", "-n", volume)
		for _, line := range strings.Split(command(t, "", "dumpe2fs", "-h", volume), "\n") {
			if strings.HasPrefix(line, "Filesystem UUID:") || strings.HasPrefix(line, "Directory Hash Seed:") {
				identities = append(identities, line)
			}
		}
	}
	if len(identities) != 4 || identities[0] == identities[2] || identities[1] == identities[3] {
		t.Errorf("two volumes hold %q", identities)
	}
}
