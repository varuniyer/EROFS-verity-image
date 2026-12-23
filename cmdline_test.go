package main

import (
	"strings"
	"testing"
)

func TestKernelArguments(t *testing.T) {
	salt, root := strings.Repeat("a", 64), strings.Repeat("b", 64)
	line := "ro init=/sbin/init iu.release=7 iu.verity=12:" + salt + ":" + root
	parsed, err := parseKernelArguments(line)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.release != 7 || parsed.verity != (verity{12, salt, root}) || parsed.init == nil || *parsed.init != "/sbin/init" {
		t.Errorf("%+v", parsed)
	}
	for _, refused := range []string{
		"iu.release=7", line + " iu.release=8", strings.Replace(line, "iu.release=7", "iu.release=0", 1),
		strings.Replace(line, salt, salt[1:], 1), strings.Replace(line, "=12:", "=-1:", 1),
	} {
		if _, err := parseKernelArguments(refused); err == nil {
			t.Errorf("accepted %q", refused)
		}
	}
}
