package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"slices"
)

// hashTree returns the dm-verity hash tree over the data blocks and its root hash, in hash type 1 with SHA-256. Each
// digest covers the salt and then one block. The tree holds the root's block first and the data's digests last, and
// zeros fill each level to a whole block. One data block needs no tree, and its digest is the root hash.
func hashTree(data io.Reader, blocks uint64, salt []byte) (tree []byte, root []byte, err error) {
	digest := sha256.New()
	appendDigest := func(digests, block []byte) []byte {
		digest.Reset()
		digest.Write(salt)
		digest.Write(block)
		return digest.Sum(digests)
	}
	var level []byte
	block := make([]byte, blockSize)
	for range blocks {
		if _, err := io.ReadFull(data, block); err != nil {
			return nil, nil, err
		}
		level = appendDigest(level, block)
	}
	for len(level) > sha256.Size {
		level = append(level, make([]byte, -len(level)&(blockSize-1))...)
		tree = append(bytes.Clone(level), tree...)
		var above []byte
		for hashed := range slices.Chunk(level, blockSize) {
			above = appendDigest(above, hashed)
		}
		level = above
	}
	return tree, level, nil
}
