package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
)

const (
	// globalVariable is the vendor GUID of the variables that the UEFI specification defines.
	globalVariable = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	// variableAttributes are non-volatile, boot service access, and runtime access.
	variableAttributes = 0x7
	loadOptionActive   = 0x1
)

// entryNumber is the number of the slot's Boot#### variable, whose entry starts the slot's kernel.
func entryNumber(slot string) uint16 { return 0xA000 + uint16(slices.Index(slotNames, slot)) }

func entryVariable(slot string) string { return fmt.Sprintf("Boot%04X", entryNumber(slot)) }

// efiVariables is the directory where efivarfs is mounted.
type efiVariables string

func (v efiVariables) path(name string) string {
	return filepath.Join(string(v), name+"-"+globalVariable)
}

// read returns a variable's value, which efivarfs precedes with 4 bytes of attributes.
func (v efiVariables) read(name string) ([]byte, bool, error) {
	content, err := os.ReadFile(v.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err == nil && len(content) < 4 {
		err = fmt.Errorf("the variable %s holds %d bytes, fewer than its attributes take", name, len(content))
	}
	if err != nil {
		return nil, false, err
	}
	return content[4:], true, nil
}

// write sets a variable. efivarfs takes the attributes and the whole value in one write.
func (v efiVariables) write(name string, value []byte) error {
	return os.WriteFile(v.path(name), append(binary.LittleEndian.AppendUint32(nil, variableAttributes), value...), 0o644)
}

func (v efiVariables) remove(name string) error {
	if err := os.Remove(v.path(name)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// bootOrder returns the entries that the firmware tries in turn.
func (v efiVariables) bootOrder() ([]uint16, error) {
	value, _, err := v.read("BootOrder")
	if err != nil || len(value)%2 != 0 {
		return nil, errors.Join(err, errors.New("BootOrder must hold 2 bytes for each entry"))
	}
	order := make([]uint16, len(value)/2)
	for index := range order {
		order[index] = binary.LittleEndian.Uint16(value[2*index:])
	}
	return order, nil
}

func (v efiVariables) setBootOrder(order []uint16) error {
	var value []byte
	for _, number := range order {
		value = binary.LittleEndian.AppendUint16(value, number)
	}
	return v.write("BootOrder", value)
}

// removeFromBootOrder takes the entry out of BootOrder.
func (v efiVariables) removeFromBootOrder(number uint16) error {
	order, err := v.bootOrder()
	if err != nil || !slices.Contains(order, number) {
		return err
	}
	return v.setBootOrder(slices.DeleteFunc(order, func(listed uint16) bool { return listed == number }))
}

// espLocation is what a boot entry states about the ESP, in sectors of the disk. guid is the partition's own.
type espLocation struct {
	number      uint32
	start, size uint64
	guid        string
}

func appendUTF16(to []byte, text string) []byte {
	for _, unit := range utf16.Encode([]rune(text + "\x00")) {
		to = binary.LittleEndian.AppendUint16(to, unit)
	}
	return to
}

// loadOption encodes the EFI_LOAD_OPTION that starts the release's kernel, the file on the ESP. Its description
// is the entry's name in the firmware's menu. Its device path is a hard drive node that names the partition by
// GUID, a file path node, and the end node.
func loadOption(release uint64, esp espLocation, file string) ([]byte, error) {
	guid, err := guidBytes(esp.guid)
	if err != nil {
		return nil, err
	}
	devicePath := []byte{4, 1, 42, 0}
	devicePath = binary.LittleEndian.AppendUint32(devicePath, esp.number)
	devicePath = binary.LittleEndian.AppendUint64(devicePath, esp.start)
	devicePath = binary.LittleEndian.AppendUint64(devicePath, esp.size)
	// The partition table is a GPT, and the node's signature is a GUID.
	devicePath = append(append(devicePath, guid...), 2, 2)
	name := appendUTF16(nil, `\`+strings.ReplaceAll(file, "/", `\`))
	devicePath = binary.LittleEndian.AppendUint16(append(devicePath, 4, 4), uint16(4+len(name)))
	devicePath = append(append(devicePath, name...), 0x7f, 0xff, 4, 0)
	option := binary.LittleEndian.AppendUint32(nil, loadOptionActive)
	option = binary.LittleEndian.AppendUint16(option, uint16(len(devicePath)))
	option = appendUTF16(option, fmt.Sprintf("erofs-verity-image release %d", release))
	return append(option, devicePath...), nil
}
