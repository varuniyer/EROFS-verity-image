package main

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"testing"
)

// TestHashTreeMatchesVeritysetup compares against the root hash and the appended tree's SHA-256 that `veritysetup
// format --no-superblock` of cryptsetup 2.8.9 gave for a zero-seeded ChaCha8 stream under the salt 00, 01, ..., 1f.
// The block counts are those where the number of levels, or a level's number of blocks, changes.
func TestHashTreeMatchesVeritysetup(t *testing.T) {
	salt := make([]byte, 32)
	for index := range salt {
		salt[index] = byte(index)
	}
	for _, expected := range []struct {
		blocks     uint64
		root, tree string
	}{
		{1, "412bb24eac14b680fc7aa68a7670705a5f31a42a4c59fdf890a76840b3b135f9", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{2, "7f387e578d168fd3bb9a32714621a3104a48817ef655e87e960c8d8d19440688", "e7b6116cadd8a45994c1e66a022693b9c8d9460df5714c7e5b21ddae1302cb9b"},
		{128, "5d0706bb75ab75641573e17c7795d6ab1853d5119e94f360e7bda6faab0b2043", "171615bcac3665975cb1c44c5590457d69f0356b03f4ed948a10affd8034696f"},
		{129, "275e70b45f50a25a866d2ddb7ac0f2053d2203a8f6bc99a63175e4013d221fae", "794fef484ce19ddc68dc906ac38d3634bbc3a615808161fb0fb25d7f642d2842"},
		{16384, "6f36899e79cb389c1a19c7c016d6da60f537e86a2c34ad1297278ab3968aa9b2", "6b21c1d3dea712283e571a4de0e274caeb5d09cf19fa5f9e7b88913c3fdeea50"},
		{16385, "c174c426ea125178371b947da267b54cabb96d09e2b9de2c9ce9fba5aa97fe48", "a675ad0c53f0a555cedbb25c9d3cb02ce9fd6f816efe110fde88a6f7da0cb3c4"},
	} {
		tree, root, err := hashTree(rand.NewChaCha8([32]byte{}), expected.blocks, salt)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(root) != expected.root {
			t.Errorf("%d blocks: root hash %x, veritysetup gives %s", expected.blocks, root, expected.root)
		}
		if digest := sha256.Sum256(tree); hex.EncodeToString(digest[:]) != expected.tree {
			t.Errorf("%d blocks: a tree of %d bytes differs from veritysetup's", expected.blocks, len(tree))
		}
	}
}
