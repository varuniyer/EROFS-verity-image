# Tests

## Go Tests

`go test ./...` installs releases from a bucket in memory into a directory and a file, checks every refusal of the updater and its warning about an old newest release, and reads from a stand-in for IMDS and S3, which includes a redirect, an answer longer than its range, and an untrusted TLS certificate. A further test signs the request of AWS's SigV4 example. It also covers the command line's parser and the module order. The `authenticode` package's tests compare a signed file's digest with the one that `pesign -h` states and refuse a signature of a key that the certificate lacks, and the `uefivars` package's test compares its store with one that `virt-fw-vars` wrote. Another test starts the program as PID 1 of new user and PID namespaces, where it runs its command under its own name and the init as `/init`. A further test seals a key with `swtpm` and is refused it. Another checks an added partition with `sfdisk`. A third checks the filesystem that the first boot writes, with `mke2fs`, `e2fsck`, and `dumpe2fs`. Each of these skips where its tool is absent.

`go run ./check` fails on a skipped test, and runs every Go test except the `swtpm` one, which a person runs by hand with `go test -run TestSealedKey`. It also fails on a package from outside Go's standard library other than signed-go-build's `sigv4`.

## EC2 Test

`go run ./test/ec2 -bucket B -instance-profile P -security-group G -volume V -work DIRECTORY`, from the repository's root, boots releases on a real `m9g.medium` instance with NitroTPM and UEFI Secure Boot. It runs as root on an arm64 EC2 instance. It needs the AWS CLI and the programs that build a release and a kernel. The AWS CLI also needs a region, such as `AWS_REGION`, which names where the test's resources live. The credentials must allow registering an AMI and snapshotting the spare volume `V`. They must also allow running the test instance. Instance profile `P` reads the empty bucket `B`, and security group `G` holds outbound rules alone. `test/ec2/instance-init` is the instance's init. The test checks that:

- the first boot, under Secure Boot, creates `/var`, and a second unseal in the same boot is refused,
- a release installs the next one, which keeps `/var`,
- the root volume as it was under the first release, restored from a snapshot, boots and leaves `/var` locked.

It removes the instance, the AMI, its two snapshots, and the bucket's objects when it ends.
