// Package efitest makes the files that tests of the UEFI and PE formats read.
package efitest

import "encoding/binary"

// PE returns a PE32+ file of one header page and two sections of 512 bytes, followed by 8 bytes.
func PE() []byte {
	file := make([]byte, 3*512+8)
	copy(file, "MZ")
	binary.LittleEndian.PutUint32(file[0x3c:], 0x40)
	copy(file[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(file[0x44:], 0xaa64) // the machine, arm64
	binary.LittleEndian.PutUint16(file[0x46:], 2)      // sections
	binary.LittleEndian.PutUint16(file[0x54:], 240)    // the optional header's size
	optional := file[0x58:]
	binary.LittleEndian.PutUint16(optional, 0x20b)
	binary.LittleEndian.PutUint32(optional[60:], 512) // SizeOfHeaders
	binary.LittleEndian.PutUint32(optional[108:], 16) // NumberOfRvaAndSizes
	for index, offset := range []uint32{512, 1024} {
		section := file[0x58+240+40*index:]
		copy(section, ".text")
		binary.LittleEndian.PutUint32(section[16:], 512)
		binary.LittleEndian.PutUint32(section[20:], offset)
	}
	return file
}
