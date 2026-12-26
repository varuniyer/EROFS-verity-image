# Tests

## Go Tests

`go test ./...` installs releases from a bucket in memory into a directory and a file, checks every refusal of the updater, and reads from a stand-in for IMDS and S3, which includes a redirect, an answer longer than its range, and an untrusted TLS certificate. A further test signs the request of AWS's SigV4 example. It also covers the command line's parser and the module order. A further test seals a key with `swtpm` and is refused it. Another checks an added partition with `sfdisk`. A third checks the filesystem that the first boot writes, with `mke2fs`, `e2fsck`, and `dumpe2fs`. Each of these skips where its tool is absent.

`go run ./check` runs the Go tests and fails on a skipped test. When root runs it on a machine with `dnf`, it first installs the packages that hold the tools of the Go tests.

## EC2 Test

`go run ./test/ec2 -bucket B -work DIRECTORY`, from the repository's root, builds a release with a kernel for a Graviton instance and signs it for Secure Boot. It runs as root on a disposable arm64 machine with the programs that build a release and a kernel. `B` names the bucket that the image reads releases from. `test/ec2/instance-init` is the image's init.
