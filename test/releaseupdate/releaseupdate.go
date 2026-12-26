// Package releaseupdate runs erofs-verity-image's update as a test's init does, beside the server of its releases.
package releaseupdate

import (
	"net"
	"os"
	"os/exec"
)

// Command starts serve-releases on a Unix socket under /tmp and returns the update command that reads from it.
func Command(verityImage func(arguments ...string) *exec.Cmd) (*exec.Cmd, error) {
	const path = "/tmp/releases.socket"
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	socket, err := listener.(*net.UnixListener).File()
	if err != nil {
		return nil, err
	}
	server := verityImage("serve-releases")
	server.ExtraFiles = []*os.File{socket}
	if err := server.Start(); err != nil {
		return nil, err
	}
	return verityImage("update", "-socket", path, "-exit-zero-on-failure"), nil
}
