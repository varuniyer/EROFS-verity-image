package main

import (
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// moduleList names the file of the initramfs that lists its modules in the order to load them.
const moduleList = "modules/load"

// cpio writes an archive in the newc format, which the kernel unpacks as an initramfs.
type cpio struct {
	writer io.Writer
	inode  int
	err    error
}

func (c *cpio) add(name string, mode, major, minor uint32, content []byte) {
	if c.err != nil {
		return
	}
	c.inode++
	header := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%s\x00",
		c.inode, mode, 0, 0, 1, 0, len(content), 0, 0, major, minor, len(name)+1, 0, name)
	// The header with its name, and the content, each end on a multiple of 4 bytes.
	for _, part := range [][]byte{[]byte(header), content} {
		if _, c.err = c.writer.Write(append(part, make([]byte, (4-len(part)%4)%4)...)); c.err != nil {
			return
		}
	}
}

// moduleFiles returns the files of the named modules and of the modules they depend on, each after its
// dependencies, from the modules.dep of a kernel's module directory.
func moduleFiles(directory string, names []string) ([]string, error) {
	canonical := func(file string) string {
		name, _, _ := strings.Cut(path.Base(file), ".")
		return strings.ReplaceAll(name, "-", "_")
	}
	lines := func(file string, each func(string)) error {
		opened, err := os.Open(filepath.Join(directory, file))
		if err != nil {
			return err
		}
		defer opened.Close()
		scanner := bufio.NewScanner(opened)
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			each(scanner.Text())
		}
		return scanner.Err()
	}
	files, dependencies, builtin := map[string]string{}, map[string][]string{}, map[string]bool{}
	if err := lines("modules.dep", func(line string) {
		file, rest, _ := strings.Cut(line, ":")
		files[canonical(file)] = file
		dependencies[file] = strings.Fields(rest)
	}); err != nil {
		return nil, err
	}
	if err := lines("modules.builtin", func(line string) { builtin[canonical(line)] = true }); err != nil {
		return nil, err
	}
	var ordered []string
	var add func(file string)
	add = func(file string) {
		if slices.Contains(ordered, file) {
			return
		}
		for _, dependency := range dependencies[file] {
			add(dependency)
		}
		ordered = append(ordered, file)
	}
	for _, name := range names {
		key := canonical(name)
		if file, found := files[key]; found {
			add(file)
		} else if !builtin[key] {
			return nil, fmt.Errorf("the kernel lacks the module %s", name)
		}
	}
	return ordered, nil
}

func makeInitramfs(arguments []string) error {
	flags := flag.NewFlagSet("initramfs", flag.ContinueOnError)
	modules := flags.String("modules", "", "The value is the kernel's module directory, lib/modules/<version>.")
	initBinary := flags.String("init", "", "The value is a static erofs-verity-image binary for the VM's architecture.")
	var extraModules *string
	optionalFlag(flags, &extraModules, "extra-modules", "The value lists further modules, separated by commas.")
	outputFile := flags.String("output", "", "The value is the initramfs to write.")
	if err := parseFlags(flags, arguments, "extra-modules"); err != nil {
		return err
	}
	// Reading the root image takes these on the VM, whose disk is NVMe.
	names := []string{"nvme", "dm-verity", "erofs", "overlay"}
	if extraModules != nil {
		names = append(names, strings.Split(*extraModules, ",")...)
	}
	ordered, err := moduleFiles(*modules, names)
	if err != nil {
		return err
	}
	file, err := os.Create(*outputFile)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed := gzip.NewWriter(file)
	archive := &cpio{writer: compressed}
	const isDirectory, isRegular, isCharacterDevice = 0o040000, 0o100000, 0o020000
	for _, name := range []string{"dev", "modules", "proc", "sys", "sysroot", "run"} {
		archive.add(name, isDirectory|0o755, 0, 0, nil)
	}
	// The kernel opens /dev/console as the init's standard streams before devtmpfs is mounted.
	archive.add("dev/console", isCharacterDevice|0o600, 5, 1, nil)
	binary, err := os.ReadFile(*initBinary)
	if err != nil {
		return err
	}
	archive.add("init", isRegular|0o755, 0, 0, binary)
	var list strings.Builder
	for _, module := range ordered {
		content, err := os.ReadFile(filepath.Join(*modules, module))
		if err != nil {
			return err
		}
		name := "modules/" + path.Base(module)
		archive.add(name, isRegular|0o644, 0, 0, content)
		list.WriteString(name + "\n")
	}
	archive.add(moduleList, isRegular|0o644, 0, 0, []byte(list.String()))
	archive.add("TRAILER!!!", 0, 0, 0, nil)
	if archive.err != nil {
		return archive.err
	}
	if err := compressed.Close(); err != nil {
		return err
	}
	return file.Close()
}
