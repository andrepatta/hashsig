// Package testvectors reads committed JSON fixtures from the repo-level
// test-vectors/ directory. Sibling primitive packages use it so that every
// deterministic known-answer test flows through a single, language-neutral
// source of truth — enabling bit-identical cross-language conformance.
package testvectors

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Path returns the absolute path to test-vectors/<name>.json.
func Path(name string) string {
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
	return filepath.Join(root, "test-vectors", name+".json")
}

// Read loads the raw bytes of test-vectors/<name>.json.
func Read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(Path(name))
	if err != nil {
		t.Fatalf("read test vector %s: %v", name, err)
	}
	return data
}

// Unmarshal loads test-vectors/<name>.json and decodes into v.
func Unmarshal(t *testing.T, name string, v any) {
	t.Helper()
	if err := json.Unmarshal(Read(t, name), v); err != nil {
		t.Fatalf("decode test vector %s: %v", name, err)
	}
}

// File is the common envelope of every vector file. Cases stay raw so
// each package decodes the fields of its own case kinds.
type File struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

// Case is the discriminator shared by all cases.
type Case struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Cases loads test-vectors/<name>.json and returns its raw cases.
func Cases(t *testing.T, name string) []json.RawMessage {
	t.Helper()
	var f File
	Unmarshal(t, name, &f)
	if len(f.Cases) == 0 {
		t.Fatalf("test vector %s has no cases", name)
	}
	return f.Cases
}

// Decode unmarshals one raw case into v.
func Decode(t *testing.T, raw json.RawMessage, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode case: %v", err)
	}
}

// Hex decodes a hex string, failing the test on malformed input.
func Hex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}
