// Package testvectors reads committed JSON fixtures from the repo-level
// test-vectors/ directory. Sibling primitive packages use it so that every
// deterministic known-answer test flows through a single, language-neutral
// source of truth — enabling bit-identical cross-language conformance.
package testvectors

import (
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
