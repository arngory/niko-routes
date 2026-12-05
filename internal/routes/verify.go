package routes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"

	"github.com/arngory/niko-routes/internal/minisign"
)

// Verified is what Verify accepted.
type Verified struct {
	Manifest  Manifest
	Timestamp *Timestamp // nil when none was given
}

// Verify checks a version as a reader does (rules-v1 §3.5, steps 2–5; docs/FORMAT.md):
// the manifest under any of the lists keys, its trusted comment, its epoch
// and version; then the timestamp, if read gives one, under the freshness
// keys the manifest lists, and that it names this manifest; then every file
// the manifest lists that read gives (a reader fetches only the files it
// needs). Freshness against a clock is the reader's (§3.5 step 7) and is not
// checked here, beyond expires − signed ≤ 14 days.
//
// read returns a file's bytes, or an error wrapping fs.ErrNotExist.
func Verify(read func(name string) ([]byte, error), listsKeys []minisign.PublicKey, epoch, minVersion uint64) (*Verified, error) {
	mb, err := readMax(read, "manifest.json", MaxManifest)
	if err != nil {
		return nil, err
	}
	// Any one signature by a trusted key: manifest.json.minisig, or
	// manifest.json.<key id>.minisig when there are several (§3.4).
	var trusted string
	var sigErr error
	for _, k := range listsKeys {
		for _, name := range []string{"manifest.json." + k.ID() + ".minisig", "manifest.json.minisig"} {
			sig, err := readMax(read, name, 4096)
			if err != nil {
				sigErr = errors.Join(sigErr, err)
				continue
			}
			if trusted, err = minisign.Verify(k, mb, sig); err == nil {
				break
			}
			sigErr = errors.Join(sigErr, fmt.Errorf("%s: %w", name, err))
		}
		if trusted != "" {
			break
		}
	}
	if trusted == "" {
		return nil, fmt.Errorf("manifest.json: no signature of a lists key verifies: %w", sigErr)
	}
	var m Manifest
	if err := strictJSON(mb, &m); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	if trusted != ManifestComment(m.Version) {
		return nil, fmt.Errorf("manifest.json: trusted comment %q, want %q", trusted, ManifestComment(m.Version))
	}
	if m.V != 1 {
		return nil, fmt.Errorf("manifest.json: v %d", m.V)
	}
	if m.Epoch != epoch {
		return nil, fmt.Errorf("manifest.json: epoch %d, this reader's is %d", m.Epoch, epoch)
	}
	if m.Version > MaxVersion || m.Version < minVersion {
		return nil, fmt.Errorf("manifest.json: version %d below the accepted %d or above 2^53", m.Version, minVersion)
	}
	for _, f := range m.Files {
		if f.Kind == KindCDN && (f.Form != FormText || f.Country != "") {
			return nil, fmt.Errorf("manifest.json: %s: kind cdn is text only, without country (§3.1)", f.Name)
		}
	}
	v := &Verified{Manifest: m}

	tb, err := readMax(read, "timestamp.json", MaxTimestamp)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		tsig, err := readMax(read, "timestamp.json.minisig", 4096)
		if err != nil {
			return nil, err
		}
		var tt string
		for _, s := range m.FreshnessKeys {
			k, err := minisign.ParsePublicKey(s)
			if err != nil {
				continue
			}
			if tt, err = minisign.Verify(k, tb, tsig); err == nil {
				break
			}
		}
		if tt == "" {
			return nil, errors.New("timestamp.json: no freshness key of the manifest verifies it")
		}
		var t Timestamp
		if err := strictJSON(tb, &t); err != nil {
			return nil, fmt.Errorf("timestamp.json: %w", err)
		}
		if tt != TimestampComment(t.Signed) {
			return nil, fmt.Errorf("timestamp.json: trusted comment %q, want %q", tt, TimestampComment(t.Signed))
		}
		if t.V != 1 || t.Manifest.Version != m.Version || t.Manifest.SHA256 != sum(mb) {
			return nil, errors.New("timestamp.json: does not name this manifest")
		}
		if t.Expires-t.Signed > FreshnessPeriod {
			return nil, errors.New("timestamp.json: expires more than 14 days after signed")
		}
		v.Timestamp = &t
	}

	for _, f := range m.Files {
		if f.Size > MaxFile {
			return nil, fmt.Errorf("%s: size %d above the limit", f.Name, f.Size)
		}
		b, err := readMax(read, f.Name, f.Size)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if int64(len(b)) != f.Size || sum(b) != f.SHA256 {
			return nil, fmt.Errorf("%s: size or SHA-256 differs from the manifest", f.Name)
		}
	}
	return v, nil
}

// readMax reads a file and refuses one longer than limit.
func readMax(read func(string) ([]byte, error), name string, limit int64) ([]byte, error) {
	b, err := read(name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: longer than %d bytes", name, limit)
	}
	return b, nil
}

// strictJSON decodes one JSON value. Unknown fields are skipped, as §3.1 asks
// of readers.
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}
