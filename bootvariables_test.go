package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"
)

func TestLoadOption(t *testing.T) {
	// The expected bytes are the UEFI specification's layout, written out field by field. The GUID is the ESP
	// partition type's, whose stored form the specification gives.
	option, err := slotEntry{release: 7, triesLeft: 2}.loadOption(
		espLocation{partitionNumber: 1, start: 2048, size: 4096, guid: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"}, "EFI/a")
	if err != nil {
		t.Fatal(err)
	}
	ucs2 := func(text string) (encoded []byte) {
		for _, letter := range []byte(text + "\x00") {
			encoded = append(encoded, letter, 0)
		}
		return encoded
	}
	devicePath, err := hex.DecodeString("04012a00" + "01000000" + "0008000000000000" + "0010000000000000" +
		"28732ac11ff8d211ba4b00a0c93ec93b" + "0202" + "04041200" + "5c004500460049005c0061000000" + "7fff0400")
	if err != nil {
		t.Fatal(err)
	}
	want := binary.LittleEndian.AppendUint16([]byte{1, 0, 0, 0}, uint16(len(devicePath)))
	want = append(append(want, ucs2("erofs-verity-image release 7, tries left 2")...), devicePath...)
	if !bytes.Equal(option, want) {
		t.Errorf("load option\n%x\nwant\n%x", option, want)
	}
	if entry, ours := parseSlotEntry(option); !ours || entry != (slotEntry{release: 7, triesLeft: 2}) {
		t.Errorf("entry %+v, %v", entry, ours)
	}
	if _, ours := parseSlotEntry(append([]byte{1, 0, 0, 0, 0, 0}, ucs2("UEFI Misc Device")...)); ours {
		t.Error("another program's entry reads as a slot's")
	}
}

func TestBootOrder(t *testing.T) {
	variables := efiVariables(t.TempDir())
	if err := variables.setBootOrder([]uint16{0xA001, 3, 0xA000}); err != nil {
		t.Fatal(err)
	}
	if err := variables.write("BootNext", []byte{0x01, 0xA0}); err != nil {
		t.Fatal(err)
	}
	// Removing an entry other than the one BootNext names leaves BootNext.
	if err := variables.removeFromBootOrder(0xA000); err != nil {
		t.Fatal(err)
	}
	if _, set, err := variables.read("BootNext"); !set || err != nil {
		t.Fatalf("BootNext %v, %v", set, err)
	}
	if err := variables.removeFromBootOrder(0xA001); err != nil {
		t.Fatal(err)
	}
	order, err := variables.bootOrder()
	if err != nil || !slices.Equal(order, []uint16{3}) {
		t.Errorf("BootOrder %v, %v", order, err)
	}
	if _, set, err := variables.read("BootNext"); set || err != nil {
		t.Errorf("BootNext %v, %v", set, err)
	}
}
