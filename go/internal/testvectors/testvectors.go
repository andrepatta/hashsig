// Package testvectors reads committed JSON fixtures from the repo-level
// test-vectors/ directory. Sibling primitive packages use it so that every
// deterministic known-answer test flows through a single, language-neutral
// source of truth — enabling bit-identical cross-language conformance.
//
// It also reads the SHRINCS BIP's own vectors: CSV files that
// `make official-vectors` generates into test-vectors/official/ from the
// third_party/shrincs-bip submodule, each checked against the SHA-256
// fingerprint committed upstream.
package testvectors

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
)

func repoRoot() string {
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
}

// Path returns the absolute path to test-vectors/<name>.json.
func Path(name string) string {
	return filepath.Join(repoRoot(), "test-vectors", name+".json")
}

// OfficialNames lists the BIP's vector files, <name> for every
// vectors/<name>.csv.fp committed in the third_party/shrincs-bip submodule.
func OfficialNames(t *testing.T) []string {
	t.Helper()
	fps, err := filepath.Glob(filepath.Join(repoRoot(), "third_party", "shrincs-bip", "vectors", "*.csv.fp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fps) == 0 {
		t.Fatal("no BIP vector fingerprints: run `git submodule update --init`")
	}
	names := make([]string, 0, len(fps))
	for _, fp := range fps {
		names = append(names, strings.TrimSuffix(filepath.Base(fp), ".csv.fp"))
	}
	sort.Strings(names)
	return names
}

// Official reads the BIP vector file <name>.csv from test-vectors/official/,
// checks its SHA-256 against the fingerprint committed upstream and its
// header against header, and returns the data rows.
func Official(t *testing.T, name string, header []string) [][]string {
	t.Helper()
	root := repoRoot()
	fp, err := os.ReadFile(filepath.Join(root, "third_party", "shrincs-bip", "vectors", name+".csv.fp"))
	if err != nil {
		t.Fatalf("read BIP fingerprint (run `git submodule update --init`): %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "test-vectors", "official", "vectors", name+".csv"))
	if err != nil {
		t.Fatalf("read BIP vectors (run `make official-vectors`): %v", err)
	}
	sum := sha256.Sum256(data)
	if got, want := hex.EncodeToString(sum[:]), string(bytes.TrimSpace(fp)); got != want {
		t.Fatalf("%s.csv has sha256 %s, BIP fingerprint %s: run `make official-vectors`", name, got, want)
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatalf("parse %s.csv: %v", name, err)
	}
	if len(rows) < 2 {
		t.Fatalf("%s.csv has no data rows", name)
	}
	if !slices.Equal(rows[0], header) {
		t.Fatalf("%s.csv header %q, want %q", name, rows[0], header)
	}
	return rows[1:]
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
