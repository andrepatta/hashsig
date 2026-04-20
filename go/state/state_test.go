package state

import (
	"bytes"
	"testing"
)

func TestAppendStripRoundTrip(t *testing.T) {
	body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	wire := AppendCRC(body)
	if len(wire) != len(body)+CRCLen {
		t.Fatalf("wire len: got %d want %d", len(wire), len(body)+CRCLen)
	}
	got, err := StripAndVerifyCRC(wire)
	if err != nil {
		t.Fatalf("strip: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body mismatch: got %x want %x", got, body)
	}
}

func TestStripRejectsShort(t *testing.T) {
	if _, err := StripAndVerifyCRC([]byte{0x01}); err != ErrCorrupted {
		t.Fatalf("expected ErrCorrupted, got %v", err)
	}
}

func TestStripRejectsCorruptedTrailer(t *testing.T) {
	body := []byte{1, 2, 3, 4}
	wire := AppendCRC(body)
	wire[len(wire)-1] ^= 0xff
	if _, err := StripAndVerifyCRC(wire); err != ErrCorrupted {
		t.Fatalf("expected ErrCorrupted, got %v", err)
	}
}

func TestStripRejectsCorruptedBody(t *testing.T) {
	body := []byte{1, 2, 3, 4}
	wire := AppendCRC(body)
	wire[0] ^= 0xff
	if _, err := StripAndVerifyCRC(wire); err != ErrCorrupted {
		t.Fatalf("expected ErrCorrupted, got %v", err)
	}
}
