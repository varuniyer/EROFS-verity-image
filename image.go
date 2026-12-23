package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// blockSize is the data and hash block size of the image's dm-verity tree and of its EROFS filesystem.
const blockSize = 4096

// verity is what the signed command line holds about an image: the hash tree follows the DataBlocks data
// blocks in the same partition, without a superblock, so the signed command line states every value.
type verity struct {
	DataBlocks     uint64
	Salt, RootHash string
}

// makeImage writes the EROFS filesystem of a tree with its hash tree appended, and the verity values the
// kernel's command line takes.
func makeImage(arguments []string) error {
	flags := flag.NewFlagSet("make-image", flag.ContinueOnError)
	root := flags.String("root", "", "The value is the tree to make the image from.")
	var fileContexts *string
	optionalFlag(flags, &fileContexts, "file-contexts", "The value is the SELinux file_contexts that labels the tree.")
	outputFile := flags.String("output", "", "The value is the image file to write.")
	verityFile := flags.String("verity", "", "The value is the file that receives the image's verity values.")
	if err := parseFlags(flags, arguments, "file-contexts"); err != nil {
		return err
	}
	// A fixed time and UUID leave the filesystem's bytes to the tree alone.
	mkfs := []string{"-zlz4hc", "-T0", "-U", "00000000-0000-0000-0000-000000000000"}
	if fileContexts != nil {
		mkfs = append(mkfs, "--file-contexts="+*fileContexts)
	}
	if _, err := run(nil, "mkfs.erofs", append(mkfs, *outputFile, *root)...); err != nil {
		return err
	}
	status, err := os.Stat(*outputFile)
	if err != nil {
		return err
	}
	if status.Size()%blockSize != 0 {
		return fmt.Errorf("the filesystem's size %d must be a multiple of %d", status.Size(), blockSize)
	}
	salt := make([]byte, 32)
	rand.Read(salt)
	values := verity{DataBlocks: uint64(status.Size() / blockSize), Salt: hex.EncodeToString(salt)}
	report, err := run(nil, "veritysetup", "format", "--no-superblock", fmt.Sprintf("--data-blocks=%d", values.DataBlocks),
		fmt.Sprintf("--hash-offset=%d", status.Size()), fmt.Sprintf("--data-block-size=%d", blockSize),
		fmt.Sprintf("--hash-block-size=%d", blockSize), "--salt="+values.Salt, *outputFile, *outputFile)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(report), "\n") {
		if value, found := strings.CutPrefix(line, "Root hash:"); found {
			values.RootHash = strings.TrimSpace(value)
		}
	}
	if len(values.RootHash) != 64 {
		return fmt.Errorf("veritysetup format's report lacks a root hash: %s", report)
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return err
	}
	return os.WriteFile(*verityFile, encoded, 0o644)
}
