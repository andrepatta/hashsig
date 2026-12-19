package shrincs

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/andrepatta/hashsig/go/state/filestate"
)

// memIO is an in-memory StateIO that records every write and can be made
// to fail.
type memIO struct {
	mu       sync.Mutex
	data     []byte
	writes   int
	failNext bool
}

func (m *memIO) Read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.data == nil {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), m.data...), nil
}

func (m *memIO) Write(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext {
		m.failNext = false
		return errors.New("memIO: write failed")
	}
	m.data = append([]byte(nil), b...)
	m.writes++
	return nil
}

func testSeed(b byte) []byte {
	s := make([]byte, SeedSize)
	for i := range s {
		s[i] = b + byte(i)
	}
	return s
}

func TestStatefulKeyLifecycle(t *testing.T) {
	io := &memIO{}
	st := Unbalanced(2)
	k, err := NewStatefulKey(testSeed(1), st, io)
	if err != nil {
		t.Fatal(err)
	}
	pk := k.PublicKey()
	msg := []byte("message")
	ctx := []byte("bitcoin-tx")

	// Three stateful slots (depth+1), each persisted before signing.
	for i := uint64(0); i < 3; i++ {
		sig, err := k.Sign(msg, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if sig[0] == FxmssHeight || len(sig) > SfSignatureSizeMax {
			t.Fatalf("signature %d is not stateful", i)
		}
		if !Verify(msg, sig, ctx, pk) {
			t.Fatalf("signature %d does not verify", i)
		}
		ctr, exhausted, err := k.Counter()
		if err != nil || ctr != i+1 || exhausted {
			t.Fatalf("after %d signatures: ctr=%d exhausted=%v err=%v", i+1, ctr, exhausted, err)
		}
	}
	// Leaves used up: stateless, counter untouched.
	writes := io.writes
	sig, err := k.Sign(msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sig[0] != FxmssHeight || len(sig) != SlSignatureSize || !Verify(msg, sig, ctx, pk) {
		t.Fatal("expected a valid stateless signature after the stateful slots")
	}
	if io.writes != writes {
		t.Fatal("stateless signing wrote state")
	}

	// Reopen from the same state.
	k2, err := OpenStatefulKey(testSeed(1), io)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k2.PublicKey(), pk) || k2.Structure() != st {
		t.Fatal("reopened key differs")
	}
}

func TestNewStatefulKeyRefusesExistingState(t *testing.T) {
	io := &memIO{}
	if _, err := NewStatefulKey(testSeed(2), Unbalanced(1), io); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStatefulKey(testSeed(2), Unbalanced(1), io); !errors.Is(err, ErrStateExists) {
		t.Fatalf("err = %v, want ErrStateExists", err)
	}
}

func TestOpenStatefulKeyRequiresState(t *testing.T) {
	if _, err := OpenStatefulKey(testSeed(3), &memIO{}); !errors.Is(err, ErrStateMissing) {
		t.Fatalf("err = %v, want ErrStateMissing", err)
	}
}

func TestOpenStatefulKeyRejectsOtherKey(t *testing.T) {
	io := &memIO{}
	if _, err := NewStatefulKey(testSeed(4), Unbalanced(1), io); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStatefulKey(testSeed(5), io); !errors.Is(err, ErrStateCorrupted) {
		t.Fatalf("err = %v, want ErrStateCorrupted", err)
	}
}

func TestSignRefusesCorruptedState(t *testing.T) {
	io := &memIO{}
	k, err := NewStatefulKey(testSeed(6), Unbalanced(1), io)
	if err != nil {
		t.Fatal(err)
	}
	io.data[len(io.data)-9] = 0x80 // unknown flag bit
	if _, err := k.Sign([]byte("m"), nil); !errors.Is(err, ErrStateCorrupted) {
		t.Fatalf("err = %v, want ErrStateCorrupted", err)
	}
	io.data = io.data[:10]
	if _, err := k.Sign([]byte("m"), nil); !errors.Is(err, ErrStateCorrupted) {
		t.Fatalf("err = %v, want ErrStateCorrupted", err)
	}
}

// A failed state write must not produce a signature (store, then sign).
func TestSignStoresBeforeSigning(t *testing.T) {
	io := &memIO{}
	k, err := NewStatefulKey(testSeed(7), Unbalanced(1), io)
	if err != nil {
		t.Fatal(err)
	}
	io.failNext = true
	if sig, err := k.Sign([]byte("m"), nil); err == nil || sig != nil {
		t.Fatal("signed although the state write failed")
	}
	if ctr, _, _ := k.Counter(); ctr != 0 {
		t.Fatalf("counter = %d after failed write", ctr)
	}
}

// At the end of the 64-bit counter range the key records exhaustion
// before using the last counter, and an exhausted key signs statelessly.
func TestExhaustion(t *testing.T) {
	if ctr, flags := advance(math.MaxUint64 - 1); ctr != math.MaxUint64 || flags != 0 {
		t.Fatalf("advance(max-1) = %d, %#x", ctr, flags)
	}
	if ctr, flags := advance(math.MaxUint64); ctr != math.MaxUint64 || flags != flagExhausted {
		t.Fatalf("advance(max) = %d, %#x", ctr, flags)
	}

	io := &memIO{}
	k, err := NewStatefulKey(testSeed(8), Balanced(1), io)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.write(0, flagExhausted); err != nil {
		t.Fatal(err)
	}
	writes := io.writes
	sig, err := k.Sign([]byte("m"), nil)
	if err != nil || sig[0] != FxmssHeight {
		t.Fatalf("exhausted key must sign statelessly, err=%v", err)
	}
	if io.writes != writes {
		t.Fatal("exhausted key wrote state")
	}
}

func TestConcurrentSigningUsesDistinctLeaves(t *testing.T) {
	io := &memIO{}
	k, err := NewStatefulKey(testSeed(9), Balanced(3), io)
	if err != nil {
		t.Fatal(err)
	}
	pk := k.PublicKey()
	var wg sync.WaitGroup
	sigs := make([][]byte, 8)
	for i := range sigs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := k.Sign([]byte{byte(i)}, nil)
			if err != nil {
				t.Error(err)
			}
			sigs[i] = s
		}(i)
	}
	wg.Wait()
	used := map[uint64]bool{}
	for i, s := range sigs {
		if !Verify([]byte{byte(i)}, s, nil, pk) {
			t.Fatalf("signature %d does not verify", i)
		}
		leaf := uint64(s[17]) // depth 3: 1-byte leaf index
		if used[leaf] {
			t.Fatalf("leaf %d used twice", leaf)
		}
		used[leaf] = true
	}
}

func TestRestoredKeySignsStatelessly(t *testing.T) {
	io := &memIO{}
	k, err := NewStatefulKey(testSeed(10), Unbalanced(4), io)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Restore(testSeed(10), Unbalanced(4))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.PublicKey(), k.PublicKey()) {
		t.Fatal("restored public key differs")
	}
	sig, err := r.Sign([]byte("m"), []byte("c"))
	if err != nil || sig[0] != FxmssHeight || !Verify([]byte("m"), sig, []byte("c"), r.PublicKey()) {
		t.Fatalf("restored key must produce a valid stateless signature, err=%v", err)
	}
}

func TestStatefulKeyWithFileState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.state")
	k, err := NewStatefulKey(testSeed(11), Unbalanced(1), filestate.New(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign([]byte("m"), nil); err != nil {
		t.Fatal(err)
	}
	k2, err := OpenStatefulKey(testSeed(11), filestate.New(path))
	if err != nil {
		t.Fatal(err)
	}
	if ctr, _, err := k2.Counter(); err != nil || ctr != 1 {
		t.Fatalf("ctr=%d err=%v", ctr, err)
	}
}

// The stored state is shared with the C++ implementation, so a state file
// written by one opens in the other. Both test suites pin the same file
// bytes: a UXMSS depth-1 key for seed testSeed(11) after one stateful
// signature, i.e. version 1, structure (0, 1), the public key, no flags,
// counter 1, and the CRC32 trailer.
func TestStateFileLayout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.state")
	k, err := NewStatefulKey(testSeed(11), Unbalanced(1), filestate.New(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign([]byte("m"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("0100012b2c2d2e2f303132333435363738393a4536ae3bec9dd1de7803b26872fe685860334f69e49020044450b50ac15832970000000000000000011bcc2d89")
	if !bytes.Equal(got, want) {
		t.Fatalf("state file %x, want %x", got, want)
	}
	if !bytes.Equal(got[3:3+PublicKeySize], k.PublicKey()) {
		t.Fatal("state file does not record the public key")
	}
}

func TestValidateSecretKeyRejectsTampering(t *testing.T) {
	sk, _, err := Keygen(testSeed(12), Unbalanced(1))
	if err != nil {
		t.Fatal(err)
	}
	// sk_prf (bytes 16..31) is copied through by key generation, so only
	// the other fields are checkable.
	for _, i := range []int{0, 40, 50, 64, 65, 70} {
		bad := append([]byte(nil), sk...)
		bad[i] ^= 1
		if ValidateSecretKey(bad) == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
}

func TestSignRejectsLongContext(t *testing.T) {
	sk, _, err := Keygen(testSeed(13), Unbalanced(1))
	if err != nil {
		t.Fatal(err)
	}
	ctr := uint64(0)
	if _, err := Sign(nil, make([]byte, 256), sk, &ctr, nil); !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("err = %v", err)
	}
}

// The two tests below run this test binary again as helper processes, each
// of which opens the same state file with its own FileStateIO and
// StatefulKey, as separate wallet processes would. HASHSIG_HELPER selects
// the helper's role; without it the helper test is skipped.
const (
	helperProcs = 4
	helperSigs  = 25
)

func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("HASHSIG_HELPER")
	if mode == "" {
		t.Skip("helper process for the cross-process tests")
	}
	path := os.Getenv("HASHSIG_HELPER_STATE")
	switch mode {
	case "sign":
		k, err := OpenStatefulKey(testSeed(21), filestate.New(path))
		if err != nil {
			os.Exit(2)
		}
		// Wait for the parent to close stdin, so every helper starts together.
		if _, err := io.ReadAll(os.Stdin); err != nil {
			os.Exit(3)
		}
		out := make([]byte, 0, helperSigs)
		for i := 0; i < helperSigs; i++ {
			sig, err := k.Sign([]byte{os.Getenv("HASHSIG_HELPER_ID")[0], byte(i)}, nil)
			if err != nil {
				os.Exit(4)
			}
			out = append(out, sig[0])
		}
		if _, err := os.Stdout.Write([]byte(hex.EncodeToString(out))); err != nil {
			os.Exit(5)
		}
		os.Exit(0)
	case "create":
		if _, err := io.ReadAll(os.Stdin); err != nil {
			os.Exit(3)
		}
		_, err := NewStatefulKey(testSeed(22), Unbalanced(8), filestate.New(path))
		switch {
		case err == nil:
			os.Exit(0)
		case errors.Is(err, ErrStateExists):
			os.Exit(10)
		default:
			os.Exit(4)
		}
	}
	os.Exit(6)
}

// startHelpers starts helperProcs helper processes in the given mode and
// releases them at the same moment. It returns each helper's stdout and
// exit code.
func startHelpers(t *testing.T, mode, path string) (outs [][]byte, codes []int) {
	t.Helper()
	type helper struct {
		cmd   *exec.Cmd
		stdin io.WriteCloser
		out   *bytes.Buffer
	}
	var hs []helper
	for p := 0; p < helperProcs; p++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "HASHSIG_HELPER="+mode, "HASHSIG_HELPER_STATE="+path,
			"HASHSIG_HELPER_ID="+string(rune('a'+p)))
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out := &bytes.Buffer{}
		cmd.Stdout = out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		hs = append(hs, helper{cmd, stdin, out})
	}
	for _, h := range hs {
		h.stdin.Close()
	}
	for _, h := range hs {
		code := 0
		if err := h.cmd.Wait(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatal(err)
			}
			code = ee.ExitCode()
		}
		outs = append(outs, h.out.Bytes())
		codes = append(codes, code)
	}
	return outs, codes
}

// Several processes sign with the same state file at the same moment. No
// counter may be handed out twice. For an unbalanced tree the first
// signature byte (the leaf height) identifies the counter.
func TestFileStateExcludesOtherProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.state")
	if _, err := NewStatefulKey(testSeed(21), Unbalanced(200), filestate.New(path)); err != nil {
		t.Fatal(err)
	}
	outs, codes := startHelpers(t, "sign", path)
	seen := map[byte]bool{}
	total := 0
	for i, out := range outs {
		if codes[i] != 0 {
			t.Errorf("helper %d exited with %d", i, codes[i])
		}
		heights, err := hex.DecodeString(string(out))
		if err != nil {
			t.Fatalf("helper %d output: %v", i, err)
		}
		for _, h := range heights {
			if h == FxmssHeight {
				t.Errorf("helper %d signed statelessly", i)
			}
			if seen[h] {
				t.Errorf("one-time leaf at height %d signed twice", h)
			}
			seen[h] = true
			total++
		}
	}
	if total != helperProcs*helperSigs {
		t.Errorf("%d signatures, want %d", total, helperProcs*helperSigs)
	}
	k, err := OpenStatefulKey(testSeed(21), filestate.New(path))
	if err != nil {
		t.Fatal(err)
	}
	ctr, _, err := k.Counter()
	if err != nil {
		t.Fatal(err)
	}
	if ctr != helperProcs*helperSigs {
		t.Errorf("counter %d, want %d", ctr, helperProcs*helperSigs)
	}
}

// Two processes creating a key over the same state file cannot both start
// at counter 0: exactly one creation succeeds.
func TestFileStateCreateIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.state")
	_, codes := startHelpers(t, "create", path)
	created, refused := 0, 0
	for _, c := range codes {
		switch c {
		case 0:
			created++
		case 10:
			refused++
		}
	}
	if created != 1 || refused != helperProcs-1 {
		t.Errorf("created %d, refused %d (exit codes %v); want 1 and %d", created, refused, codes, helperProcs-1)
	}
}
