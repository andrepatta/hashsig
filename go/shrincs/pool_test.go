package shrincs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/state/filestate"
)

// newTestPool constructs a StatefulKeyPool at the shipped paper fallback
// SPHINCS+ instance and per-index state files under t.TempDir().
func newTestPool(t *testing.T, rootSeed []byte, poolSize uint32) *StatefulKeyPool {
	t.Helper()
	dir := t.TempDir()
	factory := func(i uint32) state.StateIO {
		return filestate.New(filepath.Join(dir, "pool-"+itoa(i)+".state"))
	}
	p, err := newStatefulKeyPoolWithParams(
		context.Background(), rootSeed, poolSize, factory, fallbackSPHINCS(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// itoa is the same as strconv.Itoa(int(u)) but does not drag the
// import in; tiny helper for test-local filenames.
func itoa(u uint32) string { return fmt.Sprintf("%d", u) }

func TestPool_RejectsZeroSize(t *testing.T) {
	factory := func(uint32) state.StateIO { return nil }
	_, err := newStatefulKeyPoolWithParams(
		context.Background(), []byte("root"), 0, factory, fallbackSPHINCS(),
	)
	if err == nil {
		t.Fatal("poolSize=0 accepted")
	}
}

func TestPool_RejectsNilFactory(t *testing.T) {
	_, err := newStatefulKeyPoolWithParams(
		context.Background(), []byte("root"), 2, nil, fallbackSPHINCS(),
	)
	if err == nil {
		t.Fatal("nil ioFactory accepted")
	}
}

func TestPool_MembersHaveDistinctPKs(t *testing.T) {
	p := newTestPool(t, []byte("pool-root-seed"), 4)
	pks := p.PublicKeys()
	if len(pks) != 4 {
		t.Fatalf("PublicKeys len: got %d want 4", len(pks))
	}
	for i := 0; i < len(pks); i++ {
		for j := i + 1; j < len(pks); j++ {
			if bytes.Equal(pks[i], pks[j]) {
				t.Fatalf("members %d and %d share a public key", i, j)
			}
		}
	}
}

func TestPool_DeterministicFromRootSeed(t *testing.T) {
	rootSeed := []byte("deterministic-pool-seed")
	a := newTestPool(t, rootSeed, 3)
	b := newTestPool(t, rootSeed, 3)
	for i, pkA := range a.PublicKeys() {
		if !bytes.Equal(pkA, b.PublicKeys()[i]) {
			t.Fatalf("member %d: pk diverges across two pools with the same root", i)
		}
	}
}

func TestPool_SignRoutesToLowestAvailable(t *testing.T) {
	p := newTestPool(t, []byte("sign-pool"), 3)
	msg := []byte("msg-0")
	sig, idx, err := p.Sign(t.Context(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if idx != 0 {
		t.Fatalf("first Sign should pick member 0; got %d", idx)
	}
	if !sig.IsStateful() {
		t.Fatal("pool Sign must return a stateful sig")
	}
	// The sig must verify under the exact pubkey the pool reports for
	// the member that signed it.
	memberPK := p.MemberPublicKey(idx)
	if !verifyTest(memberPK, msg, sig) {
		t.Fatal("verify failed under member's pk")
	}
}

func TestPool_SignAdvancesMembersOnExhaustion(t *testing.T) {
	p := newTestPool(t, []byte("advance-pool"), 3)
	// Exhausting three members' UXMSS budgets by signing NumSlots
	// times each is wasteful; force exhaustion by poking each member's
	// Counter past NumSlots directly through the pool's member slice.
	// Relies on package-internal access.
	for i := uint32(0); i < 2; i++ {
		m := p.members[i]
		m.Counter = m.NumSlots() // stateful-path exhausted
		if err := m.persistState(m.Counter); err != nil {
			t.Fatalf("force-exhaust member %d: %v", i, err)
		}
	}
	_, idx, err := p.Sign(t.Context(), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if idx != 2 {
		t.Fatalf("expected Sign to skip exhausted members 0,1 and land on 2; got %d", idx)
	}
}

func TestPool_SignErrorsWhenAllExhausted(t *testing.T) {
	p := newTestPool(t, []byte("empty-pool"), 2)
	for _, m := range p.members {
		m.Counter = m.NumSlots()
		if err := m.persistState(m.Counter); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := p.Sign(t.Context(), []byte("m"))
	if !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}
}

func TestPool_GrowAppendsMembers(t *testing.T) {
	p := newTestPool(t, []byte("grow-pool"), 2)
	if p.Len() != 2 {
		t.Fatalf("initial Len: got %d want 2", p.Len())
	}
	if err := p.Grow(context.Background(), 3); err != nil {
		t.Fatal(err)
	}
	if p.Len() != 5 {
		t.Fatalf("post-Grow Len: got %d want 5", p.Len())
	}
	// Newly appended members must be distinct from the originals.
	pks := p.PublicKeys()
	for i := 0; i < 2; i++ {
		for j := 2; j < 5; j++ {
			if bytes.Equal(pks[i], pks[j]) {
				t.Fatalf("grown member %d collides with original %d", j, i)
			}
		}
	}
}

func TestPool_GrowZeroIsNoop(t *testing.T) {
	p := newTestPool(t, []byte("noop-grow"), 1)
	if err := p.Grow(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if p.Len() != 1 {
		t.Fatalf("Grow(0) changed Len: got %d want 1", p.Len())
	}
}
