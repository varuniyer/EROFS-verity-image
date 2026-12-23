package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"syscall"
	"time"
)

// The numbers below come from the TCG's TPM 2.0 Library specification, part 2.
const (
	tpmEvictControl      = 0x120
	tpmHierarchyChange   = 0x129
	tpmNVDefineSpace     = 0x12A
	tpmCreatePrimary     = 0x131
	tpmNVIncrement       = 0x134
	tpmPolicyNV          = 0x149
	tpmNVRead            = 0x14E
	tpmCreate            = 0x153
	tpmLoad              = 0x157
	tpmUnseal            = 0x15E
	tpmFlushContext      = 0x165
	tpmLoadExternal      = 0x167
	tpmPolicyAuthorize   = 0x16A
	tpmPolicyOR          = 0x171
	tpmStartAuthSession  = 0x176
	tpmVerifySignature   = 0x177
	tpmGetCapability     = 0x17A
	tpmPolicyPCR         = 0x17F
	tpmPCRExtend         = 0x182
	tpmPolicyGetDigest   = 0x189
	tpmOwner             = 0x40000001
	tpmNullHandle        = 0x40000007
	tpmPasswordSession   = 0x40000009
	tpmLockout           = 0x4000000A
	tpmAlgorithmRSA      = 0x0001
	tpmAlgorithmAES      = 0x0006
	tpmAlgorithmKeyed    = 0x0008
	tpmAlgorithmSHA256   = 0x000B
	tpmAlgorithmNull     = 0x0010
	tpmAlgorithmRSASSA   = 0x0014
	tpmAlgorithmECC      = 0x0023
	tpmAlgorithmCFB      = 0x0043
	tpmCurveNISTP256     = 0x0003
	tpmPolicySession     = 0x01
	tpmTrialSession      = 0x03
	tpmCapabilityHandles = 1
	tpmCapabilityValues  = 6
	tpmPermanentValues   = 0x200

	objectFixedTPM            = 0x00000002
	objectFixedParent         = 0x00000010
	objectSensitiveDataOrigin = 0x00000020
	objectUserWithAuth        = 0x00000040
	objectAdminWithPolicy     = 0x00000080
	objectNoDA                = 0x00000400
	objectRestricted          = 0x00010000
	objectDecrypt             = 0x00020000
	objectSign                = 0x00040000

	nvAuthWrite = 0x00000004
	nvCounter   = 0x00000010
	nvAuthRead  = 0x00040000
	nvNoDA      = 0x02000000
	nvWritten   = 0x20000000
)

// tpmDevice is the kernel's TPM resource manager, which flushes a connection's objects and sessions when the
// connection closes.
var tpmDevice = func() (io.ReadWriteCloser, error) {
	fd, err := syscall.Open("/dev/tpmrm0", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	return blockingDevice(fd), err
}

// blockingDevice reads and writes with blocking system calls. The device runs a command during the write and
// answers it in one read, but an os.File may make its descriptor nonblocking, which changes both.
type blockingDevice int

func (d blockingDevice) Read(to []byte) (int, error) {
	return retryInterrupted(func() (int, error) { return syscall.Read(int(d), to) })
}

func (d blockingDevice) Write(from []byte) (int, error) {
	return retryInterrupted(func() (int, error) { return syscall.Write(int(d), from) })
}

func (d blockingDevice) Close() error { return syscall.Close(int(d)) }

func retryInterrupted(call func() (int, error)) (int, error) {
	for {
		if length, err := call(); err != syscall.EINTR {
			return length, err
		}
	}
}

// tpmError is a response code other than success.
type tpmError struct{ command, code uint32 }

func (e tpmError) Error() string {
	return fmt.Sprintf("the TPM answered command %#x with code %#x", e.command, e.code)
}

// tpm is one connection to the TPM. Each command sends its parameters and secrets as plaintext.
type tpm struct{ device io.ReadWriteCloser }

func openTPM() (tpm, error) {
	device, err := tpmDevice()
	return tpm{device}, err
}

func (t tpm) close() { t.device.Close() }

// sized is a TPM2B: two bytes of length, then the bytes.
func sized(content []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(content))), content...)
}

func be16(values ...uint16) []byte {
	var out []byte
	for _, value := range values {
		out = binary.BigEndian.AppendUint16(out, value)
	}
	return out
}

func be32(values ...uint32) []byte {
	var out []byte
	for _, value := range values {
		out = binary.BigEndian.AppendUint32(out, value)
	}
	return out
}

// request is one command. Each of its sessions authorizes one of the first handles, and a responseHandle
// states that the answer starts with a handle.
type request struct {
	code           uint32
	handles        []uint32
	sessions       []uint32
	parameters     []byte
	responseHandle bool
}

// send returns the response's handle and parameters.
func (t tpm) send(r request) (uint32, []byte, error) {
	tag, body := uint16(0x8001), be32(r.handles...)
	if len(r.sessions) > 0 {
		tag = 0x8002
		// Each session states its handle, an empty nonce, continueSession, and an empty HMAC, which stands for
		// an empty password, and for a policy session's empty authorization.
		var area []byte
		for _, session := range r.sessions {
			area = slices.Concat(area, be32(session), sized(nil), []byte{1}, sized(nil))
		}
		body = slices.Concat(body, be32(uint32(len(area))), area)
	}
	body = append(body, r.parameters...)
	command := slices.Concat(be16(tag), be32(uint32(10+len(body)), r.code), body)
	for attempt := 0; ; attempt++ {
		if _, err := t.device.Write(command); err != nil {
			return 0, nil, fmt.Errorf("writing to the TPM failed: %w", err)
		}
		response := make([]byte, 4096)
		length, err := t.device.Read(response)
		if err != nil {
			return 0, nil, fmt.Errorf("reading from the TPM failed: %w", err)
		}
		response = response[:length]
		if length < 10 || binary.BigEndian.Uint32(response[2:]) != uint32(length) {
			return 0, nil, fmt.Errorf("the TPM's answer to command %#x is malformed", r.code)
		}
		code := binary.BigEndian.Uint32(response[6:])
		// TPM_RC_YIELDED, TPM_RC_TESTING, and TPM_RC_RETRY ask for the same command again.
		if (code == 0x908 || code == 0x90A || code == 0x922) && attempt < 20 {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if code != 0 {
			return 0, nil, tpmError{r.code, code}
		}
		answer := reader{rest: response[10:]}
		var handle uint32
		if r.responseHandle {
			handle = answer.uint32()
		}
		parameters := answer.rest
		if len(r.sessions) > 0 {
			parameters = answer.next(int(answer.uint32()))
		}
		return handle, parameters, answer.err
	}
}

// reader takes a response apart, and keeps the first failure.
type reader struct {
	rest []byte
	err  error
}

func (r *reader) next(length int) []byte {
	if r.err != nil || length < 0 || length > len(r.rest) {
		r.err = errors.Join(r.err, errors.New("the TPM's answer is too short"))
		return nil
	}
	taken := r.rest[:length]
	r.rest = r.rest[length:]
	return taken
}

func (r *reader) uint32() uint32 {
	if taken := r.next(4); taken != nil {
		return binary.BigEndian.Uint32(taken)
	}
	return 0
}

func (r *reader) sized() []byte {
	length := r.next(2)
	if length == nil {
		return nil
	}
	return r.next(int(binary.BigEndian.Uint16(length)))
}

// flush removes a transient object or a session. Its failure leaves the object to the close of the connection.
func (t tpm) flush(handle uint32) { t.send(request{code: tpmFlushContext, handles: []uint32{handle}}) }

// capability returns what follows the capability's number in a GetCapability answer: the count and the entries.
func (t tpm) capability(capability, property, count uint32) (reader, error) {
	_, answer, err := t.send(request{code: tpmGetCapability, parameters: be32(capability, property, count)})
	if err != nil {
		return reader{}, err
	}
	listed := reader{rest: answer}
	listed.next(5) // moreData and the capability
	return listed, listed.err
}

// hasHandle reports whether the TPM holds an object or index at the handle.
func (t tpm) hasHandle(handle uint32) (bool, error) {
	listed, err := t.capability(tpmCapabilityHandles, handle, 1)
	if err != nil {
		return false, err
	}
	found := listed.uint32() > 0 && listed.uint32() == handle
	return found, listed.err
}

func (t tpm) extendPCR(pcr int, word string) error {
	digest := sha256.Sum256([]byte(word))
	_, _, err := t.send(request{code: tpmPCRExtend, handles: []uint32{uint32(pcr)}, sessions: []uint32{tpmPasswordSession},
		parameters: slices.Concat(be32(1), be16(tpmAlgorithmSHA256), digest[:])})
	return err
}

// lockHierarchy gives the owner or lockout hierarchy a random password and discards it. Clearing the TPM takes
// the lockout password, and removing or replacing the counter or the key takes the owner's, so both then stay.
func (t tpm) lockHierarchy(hierarchy uint32) error {
	listed, err := t.capability(tpmCapabilityValues, tpmPermanentValues, 1)
	if err != nil {
		return err
	}
	count, property, value := listed.uint32(), listed.uint32(), listed.uint32()
	if listed.err != nil || count != 1 || property != tpmPermanentValues {
		return errors.New("the TPM's report lacks its permanent attributes")
	}
	// TPMA_PERMANENT's bit 0 is ownerAuthSet, and its bit 2 is lockoutAuthSet.
	set := value&1 != 0
	if hierarchy == tpmLockout {
		set = value&4 != 0
	}
	if set {
		return nil
	}
	password := make([]byte, sha256.Size)
	rand.Read(password)
	_, _, err = t.send(request{code: tpmHierarchyChange, handles: []uint32{hierarchy}, sessions: []uint32{tpmPasswordSession}, parameters: sized(password)})
	return err
}

// counterArea is the public area of the release counter's NV index, apart from the written attribute, which the
// TPM sets at the first increment.
func counterArea(attributes uint32) []byte {
	return slices.Concat(be32(counterIndex), be16(tpmAlgorithmSHA256), be32(attributes), sized(nil), be16(counterSize))
}

const counterAttributes = nvAuthWrite | nvCounter | nvAuthRead | nvNoDA

func (t tpm) defineCounter() error {
	defined, err := t.hasHandle(counterIndex)
	if err != nil {
		return err
	}
	if !defined {
		if _, _, err := t.send(request{code: tpmNVDefineSpace, handles: []uint32{tpmOwner}, sessions: []uint32{tpmPasswordSession},
			parameters: slices.Concat(sized(nil), sized(counterArea(counterAttributes)))}); err != nil {
			return err
		}
	}
	// A counter holds a value only once it has been incremented.
	if _, err := t.readCounter(); err != nil {
		return t.incrementCounter()
	}
	return nil
}

func (t tpm) incrementCounter() error {
	_, _, err := t.send(request{code: tpmNVIncrement, handles: []uint32{counterIndex, counterIndex}, sessions: []uint32{tpmPasswordSession}})
	return err
}

func (t tpm) readCounter() (uint64, error) {
	_, answer, err := t.send(request{code: tpmNVRead, handles: []uint32{counterIndex, counterIndex}, sessions: []uint32{tpmPasswordSession},
		parameters: be16(counterSize, 0)})
	if err != nil {
		return 0, err
	}
	read := reader{rest: answer}
	value := read.sized()
	if len(value) != counterSize {
		return 0, fmt.Errorf("the release counter holds %d bytes", len(value))
	}
	return binary.BigEndian.Uint64(value), nil
}

// raiseCounter counts up to the release, after which the TPM refuses /var to every older release.
func (t tpm) raiseCounter(release uint64) error {
	count, err := t.readCounter()
	if err != nil {
		return err
	}
	for ; count < release; count++ {
		if err := t.incrementCounter(); err != nil {
			return err
		}
	}
	return nil
}

// loadPublic loads an RSA public key that verifies signatures, and returns its handle and name. The sealed key's
// policy holds the name, which covers the attributes, so every release states them the same.
func (t tpm) loadPublic(modulus []byte, exponent int) (uint32, []byte, error) {
	public := slices.Concat(be16(tpmAlgorithmRSA, tpmAlgorithmSHA256), be32(objectUserWithAuth|objectSign), sized(nil),
		be16(tpmAlgorithmNull, tpmAlgorithmNull, uint16(8*len(modulus))), be32(uint32(exponent)), sized(modulus))
	handle, answer, err := t.send(request{code: tpmLoadExternal, parameters: slices.Concat(sized(nil), sized(public), be32(tpmOwner)), responseHandle: true})
	if err != nil {
		return 0, nil, err
	}
	read := reader{rest: answer}
	name := read.sized()
	return handle, name, read.err
}

// startSession starts an unbound, unsalted SHA-256 session, a policy session or a trial one.
func (t tpm) startSession(purpose byte) (uint32, error) {
	nonce := make([]byte, sha256.Size)
	rand.Read(nonce)
	handle, _, err := t.send(request{code: tpmStartAuthSession, handles: []uint32{tpmNullHandle, tpmNullHandle},
		parameters: slices.Concat(sized(nonce), sized(nil), []byte{purpose}, be16(tpmAlgorithmNull, tpmAlgorithmSHA256)), responseHandle: true})
	return handle, err
}

// pcrSelection selects registers of the SHA-256 bank.
func pcrSelection(pcrs ...int) []byte {
	var bits [3]byte
	for _, pcr := range pcrs {
		bits[pcr/8] |= 1 << (pcr % 8)
	}
	return slices.Concat(be32(1), be16(tpmAlgorithmSHA256), []byte{3}, bits[:])
}

// policyPCR adds to the session's policy the registers' current values.
func (t tpm) policyPCR(session uint32, pcrs ...int) error {
	_, _, err := t.send(request{code: tpmPolicyPCR, handles: []uint32{session}, parameters: slices.Concat(sized(nil), pcrSelection(pcrs...))})
	return err
}

func (t tpm) policyOR(session uint32, branches [][]byte) error {
	list := be32(uint32(len(branches)))
	for _, branch := range branches {
		list = append(list, sized(branch)...)
	}
	_, _, err := t.send(request{code: tpmPolicyOR, handles: []uint32{session}, parameters: list})
	return err
}

// policyCounterAtMost adds "the release counter is at most release".
func (t tpm) policyCounterAtMost(session uint32, release uint64) error {
	operand, comparison := counterComparison(release)
	_, _, err := t.send(request{code: tpmPolicyNV, handles: []uint32{counterIndex, counterIndex, session}, sessions: []uint32{tpmPasswordSession},
		parameters: slices.Concat(sized(operand), comparison)})
	return err
}

// verifySignature has the TPM check an RSASSA-PKCS1-v1_5 SHA-256 signature, and returns the ticket that states it did.
func (t tpm) verifySignature(key uint32, digest, signature []byte) ([]byte, error) {
	_, ticket, err := t.send(request{code: tpmVerifySignature, handles: []uint32{key},
		parameters: slices.Concat(sized(digest), be16(tpmAlgorithmRSASSA, tpmAlgorithmSHA256), sized(signature))})
	return ticket, err
}

// policyAuthorize replaces the session's policy, if it is the approved one that the ticket covers, with a
// policy that names the signing key.
func (t tpm) policyAuthorize(session uint32, approved, keyName, ticket []byte) error {
	_, _, err := t.send(request{code: tpmPolicyAuthorize, handles: []uint32{session},
		parameters: slices.Concat(sized(approved), sized(nil), sized(keyName), ticket)})
	return err
}

func (t tpm) policyDigest(session uint32) ([]byte, error) {
	_, answer, err := t.send(request{code: tpmPolicyGetDigest, handles: []uint32{session}})
	if err != nil {
		return nil, err
	}
	read := reader{rest: answer}
	digest := read.sized()
	return digest, read.err
}

// createPrimary makes an ECC storage key under the owner hierarchy, which wraps the objects made under it.
func (t tpm) createPrimary() (uint32, error) {
	public := slices.Concat(be16(tpmAlgorithmECC, tpmAlgorithmSHA256),
		be32(objectFixedTPM|objectFixedParent|objectSensitiveDataOrigin|objectUserWithAuth|objectRestricted|objectDecrypt), sized(nil),
		be16(tpmAlgorithmAES, 128, tpmAlgorithmCFB, tpmAlgorithmNull, tpmCurveNISTP256, tpmAlgorithmNull), sized(nil), sized(nil))
	handle, _, err := t.send(request{code: tpmCreatePrimary, handles: []uint32{tpmOwner}, sessions: []uint32{tpmPasswordSession}, responseHandle: true,
		parameters: slices.Concat(sized(slices.Concat(sized(nil), sized(nil))), sized(public), sized(nil), be32(0))})
	return handle, err
}

// seal keeps data in the TPM at the persistent handle, which releases it only to a session that satisfies the
// policy. The object's authorization is its policy alone.
func (t tpm) seal(data, policy []byte, persistent uint32) error {
	primary, err := t.createPrimary()
	if err != nil {
		return err
	}
	defer t.flush(primary)
	public := slices.Concat(be16(tpmAlgorithmKeyed, tpmAlgorithmSHA256),
		be32(objectFixedTPM|objectFixedParent|objectAdminWithPolicy|objectNoDA), sized(policy), be16(tpmAlgorithmNull), sized(nil))
	_, answer, err := t.send(request{code: tpmCreate, handles: []uint32{primary}, sessions: []uint32{tpmPasswordSession},
		parameters: slices.Concat(sized(slices.Concat(sized(nil), sized(data))), sized(public), sized(nil), be32(0))})
	if err != nil {
		return err
	}
	read := reader{rest: answer}
	private, created := read.sized(), read.sized()
	if read.err != nil {
		return read.err
	}
	loaded, _, err := t.send(request{code: tpmLoad, handles: []uint32{primary}, sessions: []uint32{tpmPasswordSession}, responseHandle: true,
		parameters: slices.Concat(sized(private), sized(created))})
	if err != nil {
		return err
	}
	defer t.flush(loaded)
	_, _, err = t.send(request{code: tpmEvictControl, handles: []uint32{tpmOwner, loaded}, sessions: []uint32{tpmPasswordSession}, parameters: be32(persistent)})
	return err
}

func (t tpm) unseal(object, session uint32) ([]byte, error) {
	_, answer, err := t.send(request{code: tpmUnseal, handles: []uint32{object}, sessions: []uint32{session}})
	if err != nil {
		return nil, err
	}
	read := reader{rest: answer}
	data := read.sized()
	return data, read.err
}
