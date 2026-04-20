package shrimps

import (
	"bytes"
	"context"
	"os"
	"sync"
	"testing"
)

// memStateIO is an in-memory StateIO implementation, used to prove the
// interface abstraction works for non-filesystem backends.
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

// TestKey_CustomStateIO exercises the StateIO abstraction end-to-end.
func TestKey_CustomStateIO(t *testing.T) {
	io := &memStateIO{}
	k, err := newKeyWithParams(context.Background(), testSeed(0xCB), "", io, 4, 2,
		compactSPHINCS(), fallbackSPHINCS())
	if err != nil {
		t.Fatalf("newKeyWithParams: %v", err)
	}
	t.Cleanup(func() { _ = k.Close() })
	if _, err := k.Sign(context.Background(), []byte("x")); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	io.mu.Lock()
	defer io.mu.Unlock()
	if !io.set || len(io.body) != stateFileLen {
		t.Fatalf("SHRIMPS state via custom StateIO not persisted correctly: set=%v len=%d", io.set, len(io.body))
	}
}
