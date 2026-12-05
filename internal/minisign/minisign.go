// Package minisign signs and verifies minisign signatures (rules-v1 §3), the
// prehashed form only: algorithm "ED", Ed25519 over the BLAKE2b-512 of the
// file, which is what the minisign CLI writes by default since 0.10 and what
// the releases of raycontrol and Niko carry. The legacy form ("Ed", Ed25519
// over the file itself) is refused: a reader of the lists accepts one form,
// so there is no second way to make a signature pass.
//
// Signing here serves the tests and the vectors, whose keys are throwaway
// and unencrypted. The release signs with the minisign CLI, which also reads
// the owner's password-protected key (docs/FORMAT.md).
package minisign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// PublicKey is a minisign public key: its 8-byte key number and the Ed25519
// key.
type PublicKey struct {
	KeyNum [8]byte
	Key    ed25519.PublicKey
}

// SecretKey is an unencrypted minisign secret key.
type SecretKey struct {
	KeyNum [8]byte
	Key    ed25519.PrivateKey
}

// ID is the key ID as minisign prints it: the key number read as a
// little-endian integer, in upper-case hex.
func (p PublicKey) ID() string { return keyID(p.KeyNum) }

// ID is the key ID of the secret key, as of its public key.
func (s SecretKey) ID() string { return keyID(s.KeyNum) }

func keyID(n [8]byte) string { return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(n[:])) }

// Public is the public half of s.
func (s SecretKey) Public() PublicKey {
	return PublicKey{KeyNum: s.KeyNum, Key: s.Key.Public().(ed25519.PublicKey)}
}

// GenerateKey makes a key from rand (crypto/rand.Reader, or a fixed stream
// in a test).
func GenerateKey(rand io.Reader) (SecretKey, error) {
	var s SecretKey
	if _, err := io.ReadFull(rand, s.KeyNum[:]); err != nil {
		return s, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return s, err
	}
	s.Key = ed25519.NewKeyFromSeed(seed)
	return s, nil
}

// String is the base64 line of the public key ("RW…"), as in
// freshness_keys and on the second line of a .pub file.
func (p PublicKey) String() string {
	b := append([]byte("Ed"), p.KeyNum[:]...)
	return base64.StdEncoding.EncodeToString(append(b, p.Key...))
}

// File is the public key as minisign -G writes it.
func (p PublicKey) File() []byte {
	return []byte("untrusted comment: minisign public key " + p.ID() + "\n" + p.String() + "\n")
}

// ParsePublicKey takes the base64 line of a public key, or a whole .pub file
// (its last non-empty line is the key).
func ParsePublicKey(s string) (PublicKey, error) {
	var p PublicKey
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")), "\n")
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1]))
	if err != nil || len(b) != 42 || string(b[:2]) != "Ed" {
		return p, errors.New("minisign: bad public key")
	}
	copy(p.KeyNum[:], b[2:10])
	p.Key = ed25519.PublicKey(bytes.Clone(b[10:]))
	return p, nil
}

// File is the secret key as minisign -G -W writes it: no password (KDF
// algorithm zero), the checksum BLAKE2b-256 over the algorithm, the key
// number and the key.
func (s SecretKey) File() []byte {
	b := []byte("Ed")
	b = append(b, 0, 0)                // KDF: none
	b = append(b, 'B', '2')            // checksum: BLAKE2b
	b = append(b, make([]byte, 48)...) // KDF salt, opslimit, memlimit: unused without a KDF
	b = append(b, s.KeyNum[:]...)
	b = append(b, s.Key...)
	b = append(b, s.checksum()...)
	return []byte("untrusted comment: minisign encrypted secret key\n" + base64.StdEncoding.EncodeToString(b) + "\n")
}

func (s SecretKey) checksum() []byte {
	h, _ := blake2b.New256(nil)
	h.Write([]byte("Ed"))
	h.Write(s.KeyNum[:])
	h.Write(s.Key)
	return h.Sum(nil)
}

// ParseSecretKey reads an unencrypted secret key file (minisign -G -W).
// A password-protected key is refused: those are the owner's, and the minisign
// CLI signs with them.
func ParseSecretKey(file []byte) (SecretKey, error) {
	var s SecretKey
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(file), "\r\n", "\n")), "\n")
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1]))
	if err != nil || len(b) != 158 || string(b[:2]) != "Ed" || string(b[4:6]) != "B2" {
		return s, errors.New("minisign: bad secret key")
	}
	if b[2] != 0 || b[3] != 0 {
		return s, errors.New("minisign: the secret key has a password; sign with the minisign CLI")
	}
	copy(s.KeyNum[:], b[54:62])
	s.Key = ed25519.PrivateKey(bytes.Clone(b[62:126]))
	if !bytes.Equal(s.checksum(), b[126:158]) {
		return s, errors.New("minisign: secret key checksum does not match")
	}
	return s, nil
}

// Sign makes a .minisig file over msg with the given trusted comment, in the
// prehashed form, byte for byte as the minisign CLI would.
func Sign(s SecretKey, msg []byte, trusted string) ([]byte, error) {
	if strings.ContainsAny(trusted, "\r\n") {
		return nil, errors.New("minisign: trusted comment has a line break")
	}
	h := blake2b.Sum512(msg)
	sig := ed25519.Sign(s.Key, h[:])
	b := append([]byte("ED"), s.KeyNum[:]...)
	b = append(b, sig...)
	global := ed25519.Sign(s.Key, append(bytes.Clone(sig), trusted...))
	return []byte("untrusted comment: signature from minisign secret key\n" +
		base64.StdEncoding.EncodeToString(b) + "\n" +
		"trusted comment: " + trusted + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n"), nil
}

// Verify checks sigFile over msg with p and returns the trusted comment. Both
// signatures must hold: over the BLAKE2b-512 of msg, and over the signature
// and the trusted comment. Only the prehashed form ("ED") is taken.
func Verify(p PublicKey, msg, sigFile []byte) (string, error) {
	lines := strings.Split(strings.ReplaceAll(string(sigFile), "\r\n", "\n"), "\n")
	if len(lines) < 4 {
		return "", errors.New("minisign: short signature file")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(b) != 74 {
		return "", errors.New("minisign: bad signature")
	}
	if string(b[:2]) != "ED" {
		return "", errors.New("minisign: not a prehashed (ED) signature")
	}
	if !bytes.Equal(b[2:10], p.KeyNum[:]) {
		return "", errors.New("minisign: signed with another key")
	}
	h := blake2b.Sum512(msg)
	if !ed25519.Verify(p.Key, h[:], b[10:]) {
		return "", errors.New("minisign: signature does not verify")
	}
	trusted, ok := strings.CutPrefix(lines[2], "trusted comment: ")
	if !ok {
		return "", errors.New("minisign: no trusted comment")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != ed25519.SignatureSize ||
		!ed25519.Verify(p.Key, append(bytes.Clone(b[10:]), trusted...), global) {
		return "", errors.New("minisign: trusted comment does not verify")
	}
	return trusted, nil
}
