package main

import (
	"strings"
	"testing"
)

func TestKernelArguments(t *testing.T) {
	salt, root := strings.Repeat("a", 64), strings.Repeat("b", 64)
	line := "ro init=/sbin/init erofs-verity-image.release=7 erofs-verity-image.verity=12:" + salt + ":" + root
	parsed, err := parseKernelArguments(line)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.release != 7 || parsed.verity != (verity{12, salt, root}) || parsed.init == nil || *parsed.init != "/sbin/init" {
		t.Errorf("%+v", parsed)
	}
	for _, refused := range []string{
		"erofs-verity-image.release=7", line + " erofs-verity-image.release=8", strings.Replace(line, "erofs-verity-image.release=7", "erofs-verity-image.release=0", 1),
		strings.Replace(line, salt, salt[1:], 1), strings.Replace(line, "=12:", "=-1:", 1),
	} {
		if _, err := parseKernelArguments(refused); err == nil {
			t.Errorf("accepted %q", refused)
		}
	}
}
