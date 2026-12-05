package minisign

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	k, err := GenerateKey(rand.Reader) // a throwaway key, made for this test
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParseSecretKey(k.File())
	if err != nil || k2.ID() != k.ID() || !bytes.Equal(k2.Key, k.Key) {
		t.Fatalf("secret key does not round-trip: %v", err)
	}
	p, err := ParsePublicKey(string(k.Public().File()))
	if err != nil || p.String() != k.Public().String() {
		t.Fatalf("public key does not round-trip: %v", err)
	}
	msg := []byte(`{"v":1}`)
	sig, err := Sign(k, msg, "niko-routes manifest 1")
	if err != nil {
		t.Fatal(err)
	}
	if tc, err := Verify(p, msg, sig); err != nil || tc != "niko-routes manifest 1" {
		t.Fatalf("Verify: %q %v", tc, err)
	}
	if _, err := Verify(p, append(msg, ' '), sig); err == nil {
		t.Error("a changed file verifies")
	}
	forged := bytes.Replace(sig, []byte("manifest 1\n"), []byte("manifest 2\n"), 1)
	if _, err := Verify(p, msg, forged); err == nil {
		t.Error("a changed trusted comment verifies")
	}
	other, _ := GenerateKey(rand.Reader)
	if _, err := Verify(other.Public(), msg, sig); err == nil {
		t.Error("another key verifies")
	}
	if _, err := Sign(k, msg, "a\nb"); err == nil {
		t.Error("a trusted comment with a line break is signed")
	}
}

// The legacy form (Ed25519 over the file, algorithm "Ed") is refused even
// when it is a valid signature.
func TestLegacyRefused(t *testing.T) {
	k, _ := GenerateKey(rand.Reader)
	sig, _ := Sign(k, []byte("x"), "t")
	lines := strings.Split(string(sig), "\n")
	b := []byte(lines[1])
	// "ED" encodes to "RUQ" and "Ed" to "RWQ" in the first base64 group.
	b[1] = 'W'
	lines[1] = string(b)
	if _, err := Verify(k.Public(), []byte("x"), []byte(strings.Join(lines, "\n"))); err == nil ||
		!strings.Contains(err.Error(), "prehashed") {
		t.Fatalf("legacy algorithm: %v", err)
	}
}

func TestPasswordKeyRefused(t *testing.T) {
	k, _ := GenerateKey(rand.Reader)
	lines := strings.Split(string(k.File()), "\n")
	b, _ := base64.StdEncoding.DecodeString(lines[1])
	copy(b[2:4], "Sc") // scrypt, as minisign -G without -W writes
	lines[1] = base64.StdEncoding.EncodeToString(b)
	if _, err := ParseSecretKey([]byte(strings.Join(lines, "\n"))); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("a key with a KDF: %v", err)
	}
}
