package shrincs

import (
	"bytes"
	"context"
	"os"
	"sync"
	"testing"
)

// memStateIO is an in-memory StateIO implementation, used to prove the
// interface abstraction works for non-filesystem backends. Absent state
// is indicated by wrapping os.ErrNotExist.
type memStateIO struct {
	mu   sync.Mutex
	body []byte
	set  bool
}

func (m *memStateIO) Read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.set {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(m.body), nil
}

func (m *memStateIO) Write(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.body = bytes.Clone(data)
	m.set = true
	return nil
}

// TestStatefulKey_CustomStateIO signs under an in-memory StateIO,
// confirming signing isn't filesystem-coupled. Also validates that
// os.ErrNotExist wrapping works for fresh-key init.
func TestStatefulKey_CustomStateIO(t *testing.T) {
	io := &memStateIO{}
	k, err := newStatefulKeyWithParams(context.Background(), testSeed(0xCA), io, shrincsWOTSPlusC(), fallbackSPHINCS())
	if err != nil {
		t.Fatalf("newStatefulKeyWithParams: %v", err)
	}
	// State should have been written on first init.
	io.mu.Lock()
	firstBody := bytes.Clone(io.body)
	firstSet := io.set
	io.mu.Unlock()
	if !firstSet {
		t.Fatal("fresh key: StateIO.Write should have been called during loadOrInit")
	}
	if len(firstBody) != stateFileLen {
		t.Fatalf("state body size: got %d want %d", len(firstBody), stateFileLen)
	}
	// Sign and verify.
	sig, err := k.Sign(context.Background(), []byte("m"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !verifyWithParams(k.PublicKey, []byte("m"), sig, shrincsWOTSPlusC(), fallbackSPHINCS()) {
		t.Fatal("verify failed for memStateIO-backed sig")
	}
	// Counter in the state body should have advanced.
	io.mu.Lock()
	postBody := bytes.Clone(io.body)
	io.mu.Unlock()
	if bytes.Equal(firstBody, postBody) {
		t.Fatal("counter did not advance in custom StateIO after Sign")
	}
}

// TestStatefulKey_NilStateIO confirms nil StateIO means in-memory only —
// signing works but state is not persisted anywhere.
func TestStatefulKey_NilStateIO(t *testing.T) {
	k, err := newStatefulKeyWithParams(context.Background(), testSeed(0xCC), nil, shrincsWOTSPlusC(), fallbackSPHINCS())
	if err != nil {
		t.Fatalf("newStatefulKeyWithParams: %v", err)
	}
	if _, err := k.Sign(context.Background(), []byte("m")); err != nil {
		t.Fatalf("Sign with nil StateIO: %v", err)
	}
	// No panic, no crash. Counter still advances in memory.
	if k.Counter == 0 {
		t.Fatal("counter did not advance in-memory")
	}
}
