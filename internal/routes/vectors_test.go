package routes

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/arngory/niko-routes/internal/minisign"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors/*/expected")

// The fixed parameters of the vectors (docs/FORMAT.md). Epoch 0 is never a
// production epoch: no release build accepts these manifests.
const (
	vectorEpoch   = 0
	vectorVersion = 1
	vectorIssued  = 1767225600 // 2026-01-01T00:00:00Z
	vectorSigned  = 1767225600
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
	if files["manifest.json.minisig"], err = minisign.Sign(lists, m, ManifestComment(vectorVersion)); err != nil {
		t.Fatal(err)
	}
	if files["timestamp.json"], err = MakeTimestamp(m, vectorVersion, vectorSigned); err != nil {
		t.Fatal(err)
	}
	if files["timestamp.json.minisig"], err = minisign.Sign(fresh, files["timestamp.json"], TimestampComment(vectorSigned)); err != nil {
		t.Fatal(err)
	}
	return files
}

func TestVectors(t *testing.T) {
	dirs, _ := filepath.Glob("../../testdata/vectors/*")
	if len(dirs) == 0 {
		t.Fatal("no vectors")
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			files := vectorFiles(t, dir)
			exp := filepath.Join(dir, "expected")
			if *update {
				os.RemoveAll(exp)
				os.MkdirAll(exp, 0o755)
				for name, b := range files {
					if err := os.WriteFile(filepath.Join(exp, name), b, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			ents, err := os.ReadDir(exp)
			if err != nil {
				t.Fatal(err)
			}
			var have []string
			for _, e := range ents {
				have = append(have, e.Name())
			}
			want := slices.Sorted(mapKeys(files))
			if !slices.Equal(have, want) {
				t.Fatalf("expected/ holds %v, the build makes %v", have, want)
			}
			for name, b := range files {
				e, _ := os.ReadFile(filepath.Join(exp, name))
				if !bytes.Equal(e, b) {
					t.Errorf("%s differs from expected/ (go test ./internal/routes -run TestVectors -update)", name)
				}
			}
			read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(exp, name)) }
			if _, err := CheckDir(read); err != nil {
				t.Fatal(err)
			}
			pub := readKey(t, dir, "lists").Public()
			v, err := Verify(read, []minisign.PublicKey{pub}, vectorEpoch, vectorVersion)
			if err != nil {
				t.Fatal(err)
			}
			if v.Timestamp == nil {
				t.Fatal("timestamp not verified")
			}
			// A production reader (epoch 1) refuses a vector, whatever key
			// it trusts.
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
		})
	}
}
