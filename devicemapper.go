package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// These sizes come from the kernel's device-mapper interface in include/uapi/linux/dm-ioctl.h.
const (
	dmHeaderSize = 312
	dmNameOffset = 48
	dmTargetSize = 40
)

// dmTarget is the one target of a device-mapper table, which covers the device's sectors from 0.
type dmTarget struct {
	kind, parameters string
	sectors          uint64
}

// dmRequest returns a struct dm_ioctl for the device name. A table load carries the target.
func dmRequest(name string, target *dmTarget, flags uint32) []byte {
	size := dmHeaderSize
	if target != nil {
		size += (dmTargetSize + len(target.parameters) + 1 + 7) &^ 7
	}
	request := make([]byte, size)
	order := binary.NativeEndian
	// The request states version 4.0.0 of the interface.
	order.PutUint32(request[0:], 4)
	order.PutUint32(request[12:], uint32(size))
	order.PutUint32(request[16:], dmHeaderSize)
	order.PutUint32(request[28:], flags)
	copy(request[dmNameOffset:dmNameOffset+127], name)
	if target != nil {
		order.PutUint32(request[20:], 1)
		spec := request[dmHeaderSize:]
		order.PutUint64(spec[8:], target.sectors)
		copy(spec[24:39], target.kind)
		copy(spec[dmTargetSize:], target.parameters)
	}
	return request
}

func dmIoctl(command int, request []byte) error {
	control, err := os.OpenFile("/dev/mapper/control", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer control.Close()
	// The ioctl number is _IOWR(0xfd, command, struct dm_ioctl).
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, control.Fd(), uintptr(3<<30|dmHeaderSize<<16|0xfd<<8|command), uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		return fmt.Errorf("the kernel refused device-mapper command %d: %w", command, errno)
	}
	return nil
}

// mapVerity creates /dev/mapper/name over the partition numbered deviceNumber. The hash tree
// follows the data in that partition.
func mapVerity(name, deviceNumber string, values verity, panicOnCorruption bool) error {
	table := fmt.Sprintf("1 %s %s %d %d %d %d sha256 %s %s", deviceNumber, deviceNumber, blockSize, blockSize, values.DataBlocks, values.DataBlocks, values.RootHash, values.Salt)
	if panicOnCorruption {
		table += " 1 panic_on_corruption"
	}
	create := dmRequest(name, nil, 0)
	if err := dmIoctl(3, create); err != nil { // DM_DEV_CREATE
		return err
	}
	err := dmIoctl(9, dmRequest(name, &dmTarget{"verity", table, values.DataBlocks * (blockSize / 512)}, 1)) // DM_TABLE_LOAD, DM_READONLY_FLAG
	if err == nil {
		// A suspend request with a clear suspend flag resumes the device, which activates the loaded table.
		err = dmIoctl(6, dmRequest(name, nil, 0)) // DM_DEV_SUSPEND
	}
	if err != nil {
		removeMapping(name)
		return err
	}
	// Only devtmpfs names devices during boot, as dm-<minor>, so this links the name under /dev/mapper.
	// A device number holds the minor's low 8 bits at its bottom and the rest from bit 20.
	os.Remove("/dev/mapper/" + name)
	// The answer to the create request holds the device number at offset 40. It is below 1<<8 here, so the number
	// masked to its low byte is the minor.
	return os.Symlink(fmt.Sprintf("/dev/dm-%d", binary.NativeEndian.Uint64(create[40:])&0xff), "/dev/mapper/"+name)
}

func removeMapping(name string) error {
	os.Remove("/dev/mapper/" + name)
	return dmIoctl(4, dmRequest(name, nil, 0)) // DM_DEV_REMOVE
}
