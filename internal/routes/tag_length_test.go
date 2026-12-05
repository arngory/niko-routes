package routes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The longest tag a record or a CDN can have passes (zz.<61 bytes>,
// cdn-<60 bytes>); the builder makes no longer one.
func TestTagLengthBuilder(t *testing.T) {
	r := repo()
	r.Records[1].ID = strings.Repeat("n", MaxTag-3)
	r.CDNs[0].ID = strings.Repeat("c", MaxTag-4)
	r.Records[0].CDN = []string{r.CDNs[0].ID}
	if err := Validate(r, Options{}); err != nil {
		t.Fatalf("tags of %d bytes: %v", MaxTag, err)
	}
}

// A reader leaves out a file whose tag is longer than MaxReadTag; the
// manifest stays valid and the rest is read (FORMAT §4, §6).
func TestTagLengthReader(t *testing.T) {
	mb, err := os.ReadFile(filepath.Join(vectorBasic, "expected", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	base, err := ParseManifest(mb, vectorEpoch)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{MaxReadTag, MaxReadTag + 1} {
		long := strings.Repeat("a", n)
		b := []byte(strings.Replace(string(mb), `"name":"ads.srs"`, `"name":"`+long+`.srs"`, 1))
		m, err := ParseManifest(b, vectorEpoch)
		if err != nil {
			t.Fatalf("a tag of %d bytes: %v", n, err)
		}
		kept := false
		for _, f := range m.Files {
			kept = kept || f.Name == long+".srs"
		}
		want := len(base.Files)
		if !kept {
			want--
		}
		if kept != (n <= MaxReadTag) || len(m.Files) != want {
			t.Errorf("a tag of %d bytes: kept %v, %d files of %d", n, kept, len(m.Files), len(base.Files))
		}
	}
}
