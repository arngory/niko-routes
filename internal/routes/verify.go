package routes

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"

	"github.com/arngory/niko-routes/internal/minisign"
	"github.com/arngory/niko-routes/internal/strictjson"
)

// This file is the reader of docs/FORMAT.md: the strict decoding of §4 and
// the checks of §9 that need no clock. strictjson does the grammar; the
// field rules are here.

var (
	reHex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCountryVal = reCountry
)

// Verified is what Verify accepted.
type Verified struct {
	Manifest  Manifest
	Timestamp *Timestamp // nil when none was given
}

// ManifestSigName is the name of a manifest's signature by one lists key
// (FORMAT.md §2): the only name a reader looks for.
func ManifestSigName(keyID string) string { return "manifest.json." + keyID + ".minisig" }

type fields struct {
	o   strictjson.Object
	err error
	at  string
}

func (f *fields) fail(format string, a ...any) {
	if f.err == nil {
		f.err = fmt.Errorf("%s: %s", f.at, fmt.Sprintf(format, a...))
	}
}

// num reads a required number.
func (f *fields) num(k string) uint64 {
	v, ok := f.o[k]
	if !ok {
		f.fail("%s missing", k)
		return 0
	}
	n, ok := v.(uint64)
	if !ok {
		f.fail("%s is not a number", k)
	}
	return n
}

// str reads a string; required or not, a present key must be a string.
func (f *fields) str(k string, required bool) (string, bool) {
	v, ok := f.o[k]
	if !ok {
		if required {
			f.fail("%s missing", k)
		}
		return "", false
	}
	s, ok := v.(string)
	if !ok {
		f.fail("%s is not a string", k)
	}
	return s, true
}

func (f *fields) obj(k string) strictjson.Object {
	v, ok := f.o[k]
	if !ok {
		f.fail("%s missing", k)
		return nil
	}
	o, ok := v.(strictjson.Object)
	if !ok {
		f.fail("%s is not an object", k)
	}
	return o
}

func (f *fields) arr(k string) []any {
	v, ok := f.o[k]
	if !ok {
		f.fail("%s missing", k)
		return nil
	}
	a, ok := v.([]any)
	if !ok {
		f.fail("%s is not an array", k)
	}
	return a
}

// ParseManifest decodes manifest.json under FORMAT.md §4 for a reader of
// the given epoch. Files of an unknown kind or form are left out of the
// result; everything else wrong refuses the whole manifest.
func ParseManifest(b []byte, epoch uint64) (*Manifest, error) {
	v, err := strictjson.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	top, ok := v.(strictjson.Object)
	if !ok {
		return nil, errors.New("manifest.json: not an object")
	}
	f := &fields{o: top, at: "manifest.json"}
	m := &Manifest{Epoch: f.num("epoch"), Issued: int64(f.num("issued")), V: int(f.num("v")), Version: f.num("version"),
		Files: []ManifestFile{}}
	files, keys := f.arr("files"), f.arr("freshness_keys")
	if f.err != nil {
		return nil, f.err
	}
	switch {
	case m.V != 1:
		return nil, fmt.Errorf("manifest.json: v %d, want 1", m.V)
	case m.Epoch != epoch:
		return nil, fmt.Errorf("manifest.json: epoch %d, this reader's is %d", m.Epoch, epoch)
	case m.Version < 1:
		return nil, errors.New("manifest.json: version below 1")
	case len(keys) == 0:
		return nil, errors.New("manifest.json: freshness_keys is empty")
	}
	for _, k := range keys {
		s, ok := k.(string)
		if !ok {
			return nil, errors.New("manifest.json: a freshness key is not a string")
		}
		if _, err := minisign.ParsePublicKey(s); err != nil || s != mustKeyString(s) {
			return nil, fmt.Errorf("manifest.json: freshness key %q is not a minisign public key", s)
		}
		m.FreshnessKeys = append(m.FreshnessKeys, s)
	}
	names := map[string]bool{}
	for i, x := range files {
		o, ok := x.(strictjson.Object)
		if !ok {
			return nil, fmt.Errorf("manifest.json: files[%d] is not an object", i)
		}
		ff := &fields{o: o, at: fmt.Sprintf("manifest.json: files[%d]", i)}
		var mf ManifestFile
		mf.Name, _ = ff.str("name", true)
		mf.SHA256, _ = ff.str("sha256", true)
		size := ff.num("size")
		mf.Kind, _ = ff.str("kind", true)
		mf.Form, _ = ff.str("form", true)
		mf.License, _ = ff.str("license", true)
		country, hasCountry := ff.str("country", false)
		mf.Country = country
		_, hasSRS := o["srs_version"]
		var srsVersion uint64
		if hasSRS {
			srsVersion = ff.num("srs_version")
		}
		if ff.err != nil {
			return nil, ff.err
		}
		switch {
		case !validFileName(mf.Name):
			return nil, fmt.Errorf("%s: name %q is not <tag>.srs, <tag>.txt or <tag>.entries.json", ff.at, mf.Name)
		case knownForm(mf.Form) && !hasFormSuffix(mf.Name, mf.Form):
			return nil, fmt.Errorf("%s: name %q is not <tag> and the suffix of form %s", ff.at, mf.Name, mf.Form)
		case names[mf.Name]:
			return nil, fmt.Errorf("%s: name %q twice", ff.at, mf.Name)
		case !reHex64.MatchString(mf.SHA256):
			return nil, fmt.Errorf("%s: sha256 is not 64 lower-case hex", ff.at)
		case hasCountry && !reCountryVal.MatchString(country):
			return nil, fmt.Errorf("%s: country %q is not [a-z]{2}", ff.at, country)
		case size > MaxFile:
			return nil, fmt.Errorf("%s: size %d above %d", ff.at, size, MaxFile)
		case mf.Kind == KindCDN && (mf.Form != FormText || hasCountry):
			return nil, fmt.Errorf("%s: kind cdn is text only, without country", ff.at)
		case mf.Form == FormSRS && (!hasSRS || srsVersion < 1 || srsVersion > 255):
			return nil, fmt.Errorf("%s: form srs without a valid srs_version", ff.at)
		case mf.Form != FormSRS && hasSRS:
			return nil, fmt.Errorf("%s: srs_version on a form other than srs", ff.at)
		}
		names[mf.Name] = true
		mf.Size, mf.SRSVersion = int64(size), uint8(srsVersion)
		if !knownKind(mf.Kind) || !knownForm(mf.Form) {
			continue // a newer reader's: skipped, the manifest stays valid
		}
		if tag, _ := splitName(mf.Name); len(tag) > MaxReadTag {
			continue // a tag readers do not take (§6): skipped, the manifest stays valid
		}
		m.Files = append(m.Files, mf)
	}
	return m, nil
}

// ParseTimestamp decodes timestamp.json under FORMAT.md §4, §5.
func ParseTimestamp(b []byte, epoch uint64) (*Timestamp, error) {
	v, err := strictjson.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("timestamp.json: %w", err)
	}
	top, ok := v.(strictjson.Object)
	if !ok {
		return nil, errors.New("timestamp.json: not an object")
	}
	f := &fields{o: top, at: "timestamp.json"}
	t := &Timestamp{Epoch: f.num("epoch"), Expires: int64(f.num("expires")), Signed: int64(f.num("signed")), V: int(f.num("v"))}
	mo := f.obj("manifest")
	if f.err != nil {
		return nil, f.err
	}
	mf := &fields{o: mo, at: "timestamp.json: manifest"}
	t.Manifest.SHA256, _ = mf.str("sha256", true)
	t.Manifest.Version = mf.num("version")
	if mf.err != nil {
		return nil, mf.err
	}
	switch {
	case t.V != 1:
		return nil, fmt.Errorf("timestamp.json: v %d, want 1", t.V)
	case t.Epoch != epoch:
		return nil, fmt.Errorf("timestamp.json: epoch %d, this reader's is %d", t.Epoch, epoch)
	case t.Signed < 1:
		return nil, errors.New("timestamp.json: signed below 1")
	case t.Expires != t.Signed+FreshnessPeriod:
		return nil, fmt.Errorf("timestamp.json: expires is not signed + %d", FreshnessPeriod)
	case t.Manifest.Version < 1:
		return nil, errors.New("timestamp.json: manifest.version below 1")
	case !reHex64.MatchString(t.Manifest.SHA256):
		return nil, errors.New("timestamp.json: manifest.sha256 is not 64 lower-case hex")
	}
	// expires ≤ 2^53 holds: strictjson takes no number above it.
	return t, nil
}

func mustKeyString(s string) string {
	k, err := minisign.ParsePublicKey(s)
	if err != nil {
		return ""
	}
	return k.String()
}

// hasFormSuffix: a file's name ends in its form's suffix (§4, §6).
func hasFormSuffix(name, form string) bool {
	_, ext := splitName(name)
	switch form {
	case FormSRS:
		return ext == ExtSRS
	case FormText:
		return ext == ExtText
	case FormEntries:
		return ext == ExtEntries
	}
	return false
}

// splitName is a file name's tag and suffix (§6).
func splitName(name string) (tag, ext string) {
	for _, ext := range []string{ExtSRS, ExtText, ExtEntries} {
		if tag, ok := cutSuffix(name, ext); ok {
			return tag, ext
		}
	}
	return name, ""
}

func validFileName(name string) bool {
	for _, ext := range []string{ExtSRS, ExtText, ExtEntries} {
		if tag, ok := cutSuffix(name, ext); ok && ValidTag(tag) {
			return true
		}
	}
	return false
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) > len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)], true
	}
	return "", false
}

func knownKind(k string) bool {
	switch k {
	case KindInsideOnly, KindBlocked, KindAds, KindCountry, KindCDN:
		return true
	}
	return false
}

func knownForm(f string) bool { return f == FormSRS || f == FormText || f == FormEntries }

// VerifyManifest checks manifest bytes under the trusted lists keys (FORMAT.md
// §9 step 2): the signature named by each key's ID, its trusted comment, and
// the strict decoding with the reader's epoch and accepted version.
func VerifyManifest(mb []byte, sig func(name string) ([]byte, error), listsKeys []minisign.PublicKey, epoch, minVersion uint64) (*Manifest, error) {
	if len(mb) > MaxManifest {
		return nil, fmt.Errorf("manifest.json: longer than %d bytes", MaxManifest)
	}
	var trusted string
	var sigErr error
	for _, k := range listsKeys {
		name := ManifestSigName(k.ID())
		s, err := readMax(sig, name, MaxSig)
		if err != nil {
			sigErr = errors.Join(sigErr, err)
			continue
		}
		if trusted, err = minisign.Verify(k, mb, s); err == nil {
			break
		}
		sigErr = errors.Join(sigErr, fmt.Errorf("%s: %w", name, err))
	}
	if trusted == "" {
		return nil, fmt.Errorf("manifest.json: no signature of a trusted lists key verifies: %w", sigErr)
	}
	m, err := ParseManifest(mb, epoch)
	if err != nil {
		return nil, err
	}
	if trusted != ManifestComment(m.Epoch, m.Version) {
		return nil, fmt.Errorf("manifest.json: trusted comment %q, want %q", trusted, ManifestComment(m.Epoch, m.Version))
	}
	if m.Version < minVersion {
		return nil, fmt.Errorf("manifest.json: version %d below the accepted %d", m.Version, minVersion)
	}
	return m, nil
}

// VerifyTimestamp checks timestamp bytes against the manifest they must name
// (FORMAT.md §9 steps 3 and 4): a freshness key of that manifest, the trusted
// comment, the strict decoding, the manifest's SHA-256 and version.
func VerifyTimestamp(tb, sig []byte, m *Manifest, mb []byte, epoch uint64) (*Timestamp, error) {
	if len(tb) > MaxTimestamp || len(sig) > MaxSig {
		return nil, errors.New("timestamp.json: longer than the limit")
	}
	var trusted string
	for _, s := range m.FreshnessKeys {
		k, err := minisign.ParsePublicKey(s)
		if err != nil {
			continue
		}
		if trusted, err = minisign.Verify(k, tb, sig); err == nil {
			break
		}
	}
	if trusted == "" {
		return nil, errors.New("timestamp.json: no freshness key of the manifest verifies it")
	}
	t, err := ParseTimestamp(tb, epoch)
	if err != nil {
		return nil, err
	}
	if want := TimestampComment(t.Epoch, t.Manifest.Version, t.Signed); trusted != want {
		return nil, fmt.Errorf("timestamp.json: trusted comment %q, want %q", trusted, want)
	}
	if t.Manifest.Version != m.Version || t.Manifest.SHA256 != sum(mb) {
		return nil, errors.New("timestamp.json: does not name this manifest")
	}
	return t, nil
}

// Verify checks a version in a directory as a reader does (FORMAT.md §9,
// steps 2–5): the manifest; the timestamp if there is one; every file the
// manifest lists that read gives (a reader fetches only what it needs).
// Freshness against a clock (step 7) is the reader's.
//
// read returns a file's bytes, or an error wrapping fs.ErrNotExist.
func Verify(read func(name string) ([]byte, error), listsKeys []minisign.PublicKey, epoch, minVersion uint64) (*Verified, error) {
	mb, err := readMax(read, "manifest.json", MaxManifest)
	if err != nil {
		return nil, err
	}
	m, err := VerifyManifest(mb, read, listsKeys, epoch, minVersion)
	if err != nil {
		return nil, err
	}
	v := &Verified{Manifest: *m}
	tb, err := readMax(read, "timestamp.json", MaxTimestamp)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		tsig, err := readMax(read, "timestamp.json.minisig", MaxSig)
		if err != nil {
			return nil, err
		}
		if v.Timestamp, err = VerifyTimestamp(tb, tsig, m, mb, epoch); err != nil {
			return nil, err
		}
	}
	for _, f := range m.Files {
		b, err := readMax(read, f.Name, f.Size)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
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
