package routes

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/arngory/niko-routes/internal/minisign"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors/*/expected and testdata/vectors/refuse")

// The fixed parameters of the vectors (docs/FORMAT.md §10). Epoch 0 is never a
// production epoch: no release build accepts these manifests.
const (
	vectorEpoch   = 0
	vectorVersion = 1
	vectorIssued  = 1767225600 // 2026-01-01T00:00:00Z
	vectorSigned  = 1767225600
	vectorBasic   = "../../testdata/vectors/basic"
	vectorRefuse  = "../../testdata/vectors/refuse"
)

func readKey(t *testing.T, dir, name string) minisign.SecretKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "keys", "TEST-ONLY-"+name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := minisign.ParseSecretKey(b)
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := os.ReadFile(filepath.Join(dir, "keys", "TEST-ONLY-"+name+".pub"))
	if p, err := minisign.ParsePublicKey(string(pb)); err != nil || p.String() != k.Public().String() {
		t.Fatalf("TEST-ONLY-%s.pub is not the public half of its .key", name)
	}
	return k
}

func sign(t *testing.T, k minisign.SecretKey, msg []byte, comment string) []byte {
	t.Helper()
	s, err := minisign.Sign(k, msg, comment)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// vectorFiles builds and signs a vector's input exactly as a release would,
// with the vector's TEST-ONLY keys.
func vectorFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	r, err := Load(filepath.Join(dir, "input"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(r, Options{}); err != nil {
		t.Fatal(err)
	}
	lists, fresh := readKey(t, dir, "lists"), readKey(t, dir, "freshness")
	files, err := Build(r, Params{Epoch: vectorEpoch, Version: vectorVersion, Issued: vectorIssued,
		FreshnessKeys: []string{fresh.Public().String()}})
	if err != nil {
		t.Fatal(err)
	}
	m := files["manifest.json"]
	sig := sign(t, lists, m, ManifestComment(vectorEpoch, vectorVersion))
	files[ManifestSigName(lists.ID())] = sig
	files["manifest.json.minisig"] = sig // the copy for the minisign CLI; no reader reads it
	if files["timestamp.json"], err = MakeTimestamp(m, vectorEpoch, vectorVersion, vectorSigned); err != nil {
		t.Fatal(err)
	}
	files["timestamp.json.minisig"] = sign(t, fresh, files["timestamp.json"], TimestampComment(vectorEpoch, vectorVersion, vectorSigned))
	return files
}

// compareDir requires dir to hold exactly files, byte for byte (or writes
// them with -update).
func compareDir(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	if *update {
		os.RemoveAll(dir)
		os.MkdirAll(dir, 0o755)
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, e := range ents {
		have = append(have, e.Name())
	}
	if want := slices.Sorted(mapKeys(files)); !slices.Equal(have, want) {
		t.Fatalf("%s holds %v, the build makes %v", dir, have, want)
	}
	for name, b := range files {
		if e, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(e, b) {
			t.Errorf("%s/%s differs (go test ./internal/routes -run TestVector -update)", dir, name)
		}
	}
}

func TestVectorBasic(t *testing.T) {
	files := vectorFiles(t, vectorBasic)
	exp := filepath.Join(vectorBasic, "expected")
	compareDir(t, exp, files)
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(exp, name)) }
	if _, err := CheckDir(read, vectorEpoch); err != nil {
		t.Fatal(err)
	}
	pub := readKey(t, vectorBasic, "lists").Public()
	v, err := Verify(read, []minisign.PublicKey{pub}, vectorEpoch, vectorVersion)
	if err != nil {
		t.Fatal(err)
	}
	if v.Timestamp == nil || v.Timestamp.Epoch != vectorEpoch {
		t.Fatal("timestamp not verified")
	}
	// A production reader (epoch 1) refuses a vector, whatever key it trusts.
	if _, err := Verify(read, []minisign.PublicKey{pub}, 1, 0); err == nil {
		t.Fatal("a vector verifies in epoch 1")
	}
	// Nor does the production lists key verify it.
	pb, _ := os.ReadFile("../../keys/lists.pub")
	prod, err := minisign.ParsePublicKey(string(pb))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(read, []minisign.PublicKey{prod}, vectorEpoch, 0); err == nil {
		t.Fatal("a vector verifies under keys/lists.pub")
	}
	// A reader looks for manifest.json.<key ID>.minisig only: without it,
	// manifest.json.minisig alone does not do.
	noID := func(name string) ([]byte, error) {
		if name == ManifestSigName(pub.ID()) {
			return nil, os.ErrNotExist
		}
		return read(name)
	}
	if _, err := Verify(noID, []minisign.PublicKey{pub}, vectorEpoch, 0); err == nil {
		t.Fatal("verified without manifest.json.<key ID>.minisig")
	}
	// A higher accepted version refuses it.
	if _, err := Verify(read, []minisign.PublicKey{pub}, vectorEpoch, vectorVersion+1); err == nil {
		t.Fatal("verified below the accepted version")
	}
}

// refusal is one file a reader must refuse, and why.
type refusal struct {
	name, reason string
	body         []byte
	comment      string // the trusted comment it is signed with
	legacy       bool   // sign in the legacy form
}

var reSize = regexp.MustCompile(`"size":([0-9]+)`)
var reSHA = regexp.MustCompile(`"sha256":"([0-9a-f]{64})"`)

func once(s, old, new string) []byte {
	if !strings.Contains(s, old) {
		panic("refusal case: " + old + " not found")
	}
	return []byte(strings.Replace(s, old, new, 1))
}

func refusals(manifest []byte) []refusal {
	m := string(manifest)
	mc := ManifestComment(vectorEpoch, vectorVersion)
	fk := regexp.MustCompile(`"freshness_keys":\[[^\]]*\]`).FindString(m)
	firstSize := reSize.FindString(m)
	firstSHA := reSHA.FindStringSubmatch(m)
	rs := []refusal{
		{name: "manifest-bom", reason: "a byte-order mark before the value", body: append([]byte("\xef\xbb\xbf"), manifest...)},
		{name: "manifest-invalid-utf8", reason: "invalid UTF-8 inside a string", body: once(m, `"license":"CC0-1.0"`, "\"license\":\"CC0-1.0\xff\"")},
		{name: "manifest-trailing-newline", reason: "a byte (LF) after the top-level value", body: append(bytes.Clone(manifest), '\n')},
		{name: "manifest-duplicate-key", reason: `"version" twice in one object`, body: once(m, `"version":1}`, `"version":1,"version":2}`)},
		{name: "manifest-uppercase-key", reason: `key "EPOCH" does not match [a-z][a-z0-9_]* (encoding/json would read it as epoch)`, body: once(m, `{"epoch":0,`, `{"epoch":0,"EPOCH":2,`)},
		{name: "manifest-key-grammar", reason: `key "x-y" does not match [a-z][a-z0-9_]*`, body: once(m, `{"epoch":0,`, `{"epoch":0,"x-y":1,`)},
		{name: "manifest-number-exponent", reason: "number 1e0 is not 0|[1-9][0-9]*", body: once(m, `"version":1}`, `"version":1e0}`)},
		{name: "manifest-number-fraction", reason: "number 1.0 is not 0|[1-9][0-9]*", body: once(m, `"version":1}`, `"version":1.0}`)},
		{name: "manifest-number-negative", reason: "number -1 is not 0|[1-9][0-9]*", body: once(m, `"issued":1767225600`, `"issued":-1`)},
		{name: "manifest-number-leading-zero", reason: "number 01 is not 0|[1-9][0-9]*", body: once(m, `"version":1}`, `"version":01}`)},
		{name: "manifest-number-above-2-53", reason: "number 2^53+1", body: once(m, `"issued":1767225600`, `"issued":9007199254740993`)},
		{name: "manifest-country-null", reason: "a known key (country) is null", body: once(m, `"country":"zz"`, `"country":null`)},
		{name: "manifest-size-string", reason: "a known key (size) has the wrong type", body: once(m, firstSize, strings.Replace(firstSize, ":", `:"`, 1)+`"`)},
		{name: "manifest-issued-missing", reason: "a required key (issued) is missing", body: once(m, `"issued":1767225600,`, ``)},
		{name: "manifest-v2", reason: "v is not 1", body: once(m, `"v":1,`, `"v":2,`)},
		{name: "manifest-version-0", reason: "version below 1", body: once(m, `"version":1}`, `"version":0}`), comment: ManifestComment(vectorEpoch, 0)},
		{name: "manifest-epoch-1", reason: "epoch 1, not the reader's 0", body: once(m, `{"epoch":0,`, `{"epoch":1,`), comment: ManifestComment(1, vectorVersion)},
		{name: "manifest-sha256-upper", reason: "sha256 is not 64 lower-case hex", body: once(m, firstSHA[1], strings.ToUpper(firstSHA[1]))},
		{name: "manifest-country-bad", reason: `country "zzz" is not [a-z]{2}`, body: once(m, `"country":"zz"`, `"country":"zzz"`)},
		{name: "manifest-name-bad", reason: `name "ads.srs.txt": its tag ends in .srs`, body: once(m, `"name":"ads.txt"`, `"name":"ads.srs.txt"`)},
		{name: "manifest-freshness-empty", reason: "freshness_keys is empty", body: once(m, fk, `"freshness_keys":[]`)},
		{name: "manifest-freshness-not-key", reason: "a freshness key that is not a minisign public key", body: once(m, fk, `"freshness_keys":["RWQ"]`)},
		{name: "manifest-cdn-country", reason: "kind cdn with a country", body: once(m, `"kind":"cdn",`, `"country":"zz","kind":"cdn",`)},
		{name: "manifest-legacy-signature", reason: "signed in the legacy form (Ed, Ed25519 over the file); only ED is taken", body: manifest, legacy: true},
		{name: "manifest-comment-without-epoch", reason: `trusted comment "niko-routes manifest 1", the form without the epoch`, body: manifest, comment: "niko-routes manifest 1"},
	}
	for i := range rs {
		if rs[i].comment == "" {
			rs[i].comment = mc
		}
	}
	sha := sum(manifest)
	ts := func(epoch, expires, signed, v int64) []byte {
		return fmt.Appendf(nil, `{"epoch":%d,"expires":%d,"manifest":{"sha256":"%s","version":1},"signed":%d,"v":%d}`, epoch, expires, sha, signed, v)
	}
	tc := TimestampComment(vectorEpoch, vectorVersion, vectorSigned)
	rs = append(rs,
		refusal{name: "timestamp-expires-not-14d", reason: "expires is signed + 14 days - 1 s", body: ts(0, vectorSigned+FreshnessPeriod-1, vectorSigned, 1), comment: tc},
		refusal{name: "timestamp-expires-short", reason: "expires is signed + 1 day", body: ts(0, vectorSigned+86400, vectorSigned, 1), comment: tc},
		refusal{name: "timestamp-epoch-1", reason: "epoch 1, not the reader's 0", body: ts(1, vectorSigned+FreshnessPeriod, vectorSigned, 1), comment: TimestampComment(1, vectorVersion, vectorSigned)},
		refusal{name: "timestamp-signed-0", reason: "signed below 1", body: ts(0, FreshnessPeriod, 0, 1), comment: TimestampComment(vectorEpoch, vectorVersion, 0)},
		refusal{name: "timestamp-v2", reason: "v is not 1", body: ts(0, vectorSigned+FreshnessPeriod, vectorSigned, 2), comment: tc},
		refusal{name: "timestamp-comment-without-epoch", reason: `trusted comment "niko-routes timestamp 1767225600", the form without the epoch`, body: ts(0, vectorSigned+FreshnessPeriod, vectorSigned, 1), comment: "niko-routes timestamp 1767225600"},
		refusal{name: "timestamp-trailing-newline", reason: "a byte (LF) after the top-level value", body: append(ts(0, vectorSigned+FreshnessPeriod, vectorSigned, 1), '\n'), comment: tc},
	)
	return rs
}

// signLegacy signs in the legacy minisign form, which readers refuse.
func signLegacy(k minisign.SecretKey, msg []byte, comment string) []byte {
	sig := ed25519.Sign(k.Key, msg)
	b := append([]byte("Ed"), k.KeyNum[:]...)
	b = append(b, sig...)
	global := ed25519.Sign(k.Key, append(bytes.Clone(sig), comment...))
	return []byte("untrusted comment: signature from minisign secret key\n" + base64.StdEncoding.EncodeToString(b) +
		"\ntrusted comment: " + comment + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

func TestVectorRefuse(t *testing.T) {
	lists, fresh := readKey(t, vectorBasic, "lists"), readKey(t, vectorBasic, "freshness")
	mb, err := os.ReadFile(filepath.Join(vectorBasic, "expected", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(mb, vectorEpoch)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	readme := []string{
		"# Files a reader must refuse (docs/FORMAT.md §4, §10). TEST VECTORS: epoch 0, signed with the TEST-ONLY keys of",
		"# ../basic/keys. Each <name>.json is a manifest.json (manifest-*) or a timestamp.json naming",
		"# ../basic/expected/manifest.json (timestamp-*); <name>.json.minisig is its signature, valid (except",
		"# manifest-legacy-signature),",
		"# so the refusal is by the rule, not by the signature. Generated by go test ./internal/routes -run TestVectorRefuse.",
		"",
	}
	for _, r := range refusals(mb) {
		key := lists
		if strings.HasPrefix(r.name, "timestamp-") {
			key = fresh
		}
		sig := sign(t, key, r.body, r.comment)
		if r.legacy {
			sig = signLegacy(key, r.body, r.comment)
		}
		files[r.name+".json"], files[r.name+".json.minisig"] = r.body, sig
		readme = append(readme, r.name+".json: "+r.reason)
	}
	files["README"] = []byte(strings.Join(readme, "\n") + "\n")
	compareDir(t, vectorRefuse, files)

	for _, r := range refusals(mb) {
		t.Run(r.name, func(t *testing.T) {
			sig := files[r.name+".json.minisig"]
			if strings.HasPrefix(r.name, "timestamp-") {
				if _, err := minisign.Verify(fresh.Public(), r.body, sig); err != nil {
					t.Fatalf("the signature itself fails: %v", err)
				}
				if _, err := VerifyTimestamp(r.body, sig, m, mb, vectorEpoch); err == nil {
					t.Fatal("taken")
				}
				return
			}
			_, sigErr := minisign.Verify(lists.Public(), r.body, sig)
			if r.legacy != (sigErr != nil) {
				t.Fatalf("signature: %v", sigErr)
			}
			read := func(name string) ([]byte, error) {
				if name == ManifestSigName(lists.ID()) {
					return sig, nil
				}
				return nil, os.ErrNotExist
			}
			if _, err := VerifyManifest(r.body, read, []minisign.PublicKey{lists.Public()}, vectorEpoch, 0); err == nil {
				t.Fatal("taken")
			}
		})
	}
}
