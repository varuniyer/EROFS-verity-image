package main

import (
	"strings"
	"testing"
)

func TestCheckCipher(t *testing.T) {
	good := "0 100 crypt aes-xts-plain64 :64:logon:cryptsetup:x 0 259:4 32768\n"
	if err := checkCipher(good); err != nil {
		t.Error(err)
	}
	for _, table := range []string{
		strings.Replace(good, "aes-xts-plain64", "cipher_null-ecb", 1), good + good, "0 100 linear 259:4 0\n", "",
	} {
		if err := checkCipher(table); err == nil {
			t.Errorf("accepted %q", table)
		}
	}
}
