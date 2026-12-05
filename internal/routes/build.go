package routes

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Forms of a file in the manifest (rules-v1 §3.1).
const (
	FormSRS     = "srs"
	FormText    = "text"
	FormEntries = "entries"
)

// File name suffixes of the three forms.
const (
	ExtSRS     = ".srs"
	ExtText    = ".txt"
	ExtEntries = ".entries.json"
)

// Limits (§3.1, §3.2).
const (
	MaxManifest  = 1 << 20
	MaxFile      = 32 << 20
	MaxTimestamp = 4 << 10
	MaxSig       = 4 << 10
	MaxVersion   = 1 << 53
	// MaxTag is the longest tag the builder makes (FORMAT §6); a reader
	// leaves out a file whose tag is longer than MaxReadTag.
	MaxTag     = 64
	MaxReadTag = 128
	// The builder's bounds on a record (FORMAT §6); readers check none of
	// them beyond the file's size.
	MaxName     = 128 // bytes of a display name
	MaxPackage  = 255 // bytes of an Android package name
	MaxCerts    = 16  // certificates of a package
	MaxPackages = 64  // Android packages of a record
	MaxPrograms = 64  // Windows programs of a record
	MaxProgram  = 255 // bytes of a Windows program's file name
	// FreshnessPeriod is how long a timestamp holds at most (§3.2).
	FreshnessPeriod = 14 * 24 * 3600
)

// Licences the build gives files from other sources (§2.5).
const (
	LicenseRouteViews = "CC-BY-4.0"    // subnets expanded from AS numbers
	LicenseCountry    = "CC-BY-SA-4.0" // IPinfo Lite
)

var reTag = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*$`)

// ValidTag reports whether tag is a set's tag: [a-z0-9-] with dots inside,
// not ending in .entries, .srs or .txt (§3.1).
func ValidTag(tag string) bool {
	return reTag.MatchString(tag) && !strings.HasSuffix(tag, ".entries") &&
		!strings.HasSuffix(tag, ".srs") && !strings.HasSuffix(tag, ".txt")
}

// Params are what a build takes besides the tree.
type Params struct {
	Epoch   uint64
	Version uint64
	Issued  int64
	// FreshnessKeys are the base64 lines of the freshness public keys.
	FreshnessKeys []string
}

// ManifestFile is one entry of files[] (§3.1). Country and SRSVersion are
// left out when empty.
type ManifestFile struct {
	Country    string `json:"country,omitempty"`
	Form       string `json:"form"`
	Kind       string `json:"kind"`
	License    string `json:"license"`
	Name       string `json:"name"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	SRSVersion uint8  `json:"srs_version,omitempty"`
}

// Manifest is manifest.json. Fields are declared in bytewise key order, so
// encoding/json writes them canonically.
type Manifest struct {
	Epoch         uint64         `json:"epoch"`
	Files         []ManifestFile `json:"files"`
	FreshnessKeys []string       `json:"freshness_keys"`
	Issued        int64          `json:"issued"`
	V             int            `json:"v"`
	Version       uint64         `json:"version"`
}

// TimestampManifest is timestamp.json's manifest field.
type TimestampManifest struct {
	SHA256  string `json:"sha256"`
	Version uint64 `json:"version"`
}

// Timestamp is timestamp.json (§3.2).
type Timestamp struct {
	Epoch    uint64            `json:"epoch"`
	Expires  int64             `json:"expires"`
	Manifest TimestampManifest `json:"manifest"`
	Signed   int64             `json:"signed"`
	V        int               `json:"v"`
}

// Entry is one record in <tag>.entries.json.
type Entry struct {
	Android  []EntryAndroid `json:"android"`
	CDN      []string       `json:"cdn"`
	CIDR     []string       `json:"cidr"`
	CNAME    []string       `json:"cname"`
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Suffixes []string       `json:"suffixes"`
	Windows  []string       `json:"windows"`
}

// EntryAndroid is a package and its certificates.
type EntryAndroid struct {
	CertSHA256 []string `json:"cert_sha256"`
	Package    string   `json:"package"`
}

// Canonical encodes v as the canonical JSON of docs/FORMAT.md: object keys in
// bytewise order (the struct fields are declared so), no whitespace, integers
// in decimal, strings as UTF-8 with only ", \ and control characters escaped,
// no final newline. The types here hold no floats and no maps.
func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// set is what one tag holds before it is written.
type set struct {
	tag, kind, country, license string
	forms                       []string
	entries                     []*Record
	suffixes                    []string
	prefixes                    []netip.Prefix
}

// Build makes every file of a version: the sets and manifest.json, by name.
// The repository must have passed Validate.
func Build(r *Repo, p Params) (map[string][]byte, error) {
	if p.Version == 0 || p.Version > MaxVersion {
		return nil, fmt.Errorf("version %d: want 1..2^53", p.Version)
	}
	if len(p.FreshnessKeys) == 0 {
		return nil, errors.New("no freshness keys")
	}
	sets := map[string]*set{}
	get := func(tag, kind, country string, forms ...string) *set {
		s := sets[tag]
		if s == nil {
			s = &set{tag: tag, kind: kind, country: country, forms: forms, license: r.Config.RecordsLicense}
			sets[tag] = s
		}
		return s
	}
	for _, rec := range r.Records {
		kindTag, appTag := rec.Kind, Global+"."+rec.ID
		if rec.Country != "" {
			kindTag, appTag = rec.Country+"-"+rec.Kind, rec.Country+"."+rec.ID
		}
		for _, s := range []*set{
			get(kindTag, rec.Kind, rec.Country, FormSRS, FormText, FormEntries),
			get(appTag, rec.Kind, rec.Country, FormSRS, FormText, FormEntries),
		} {
			s.entries = append(s.entries, rec)
			s.suffixes = append(s.suffixes, rec.Domains...)
			s.prefixes = append(s.prefixes, r.prefixes(rec)...)
			if len(rec.ASN) > 0 {
				s.license = LicenseRouteViews
			}
		}
	}
	for cc, cidrs := range r.Countries {
		s := get("country-"+cc, KindCountry, cc, FormSRS, FormText)
		s.license = LicenseCountry
		for _, c := range cidrs {
			s.prefixes = append(s.prefixes, netip.MustParsePrefix(c))
		}
	}
	for _, c := range r.CDNs {
		s := get("cdn-"+c.ID, KindCDN, "", FormText)
		s.license = c.License
		for _, x := range c.CIDR {
			s.prefixes = append(s.prefixes, netip.MustParsePrefix(x))
		}
	}

	out := map[string][]byte{}
	m := Manifest{Epoch: p.Epoch, Files: []ManifestFile{}, FreshnessKeys: sorted(p.FreshnessKeys),
		Issued: p.Issued, V: 1, Version: p.Version}
	for _, tag := range slices.Sorted(mapKeys(sets)) {
		s := sets[tag]
		if !ValidTag(tag) {
			return nil, fmt.Errorf("tag %q is not a valid tag", tag)
		}
		if len(tag) > MaxTag {
			return nil, fmt.Errorf("tag %q: longer than %d bytes", tag, MaxTag)
		}
		suffixes := sorted(s.suffixes)
		cidrs := collapse(s.prefixes)
		for _, form := range s.forms {
			var name string
			var b []byte
			var err error
			switch form {
			case FormText:
				name, b = tag+ExtText, FormatText(suffixes, cidrs)
			case FormSRS:
				name = tag + ExtSRS
				b, err = WriteSRS(suffixes, cidrs)
			case FormEntries:
				name = tag + ExtEntries
				b, err = Canonical(r.entries(s.entries))
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			if len(b) > MaxFile {
				return nil, fmt.Errorf("%s: %d bytes, more than %d", name, len(b), MaxFile)
			}
			out[name] = b
			f := ManifestFile{Country: s.country, Form: form, Kind: s.kind, License: s.license, Name: name,
				SHA256: sum(b), Size: int64(len(b))}
			if form == FormSRS {
				f.SRSVersion = SRSVersion
			}
			m.Files = append(m.Files, f)
		}
	}
	slices.SortFunc(m.Files, func(a, b ManifestFile) int { return strings.Compare(a.Name, b.Name) })
	b, err := Canonical(m)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxManifest {
		return nil, fmt.Errorf("manifest.json: %d bytes, more than %d", len(b), MaxManifest)
	}
	out["manifest.json"] = b
	return out, nil
}

// prefixes are a record's subnets: its own and those of its AS numbers.
func (r *Repo) prefixes(rec *Record) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range rec.CIDR {
		out = append(out, netip.MustParsePrefix(c))
	}
	for _, a := range rec.ASN {
		for _, c := range r.ASN[a] {
			out = append(out, netip.MustParsePrefix(c))
		}
	}
	return out
}

func (r *Repo) entries(recs []*Record) []Entry {
	out := make([]Entry, 0, len(recs))
	for _, rec := range recs {
		e := Entry{Android: []EntryAndroid{}, CDN: sorted(rec.CDN), CIDR: collapse(r.prefixes(rec)), CNAME: sorted(rec.CNAME),
			ID: rec.ID, Name: rec.Name, Suffixes: sorted(rec.Domains), Windows: sorted(rec.Windows)}
		for _, a := range rec.Android {
			e.Android = append(e.Android, EntryAndroid{CertSHA256: sorted(a.CertSHA256), Package: a.Package})
		}
		slices.SortFunc(e.Android, func(a, b EntryAndroid) int { return strings.Compare(a.Package, b.Package) })
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// MakeTimestamp is timestamp.json for a manifest's bytes, signed at signed.
func MakeTimestamp(manifest []byte, epoch, version uint64, signed int64) ([]byte, error) {
	return Canonical(Timestamp{Epoch: epoch, Expires: signed + FreshnessPeriod,
		Manifest: TimestampManifest{SHA256: sum(manifest), Version: version}, Signed: signed, V: 1})
}

// TagName is the tag of a version, m<epoch>.<version> (FORMAT.md §1).
func TagName(epoch, version uint64) string { return fmt.Sprintf("m%d.%d", epoch, version) }

// ManifestComment is the trusted comment of a manifest's signature: it names
// the epoch too, so a signature of one epoch's version never passes for
// another's (FORMAT.md §2).
func ManifestComment(epoch, version uint64) string {
	return "niko-routes manifest " + TagName(epoch, version)
}

// TimestampComment is the trusted comment of a timestamp's signature.
func TimestampComment(epoch, version uint64, signed int64) string {
	return fmt.Sprintf("niko-routes timestamp %s %d", TagName(epoch, version), signed)
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// sorted is s sorted bytewise without repeats, never nil: an empty array
// is written [], not null.
func sorted(s []string) []string {
	out := append([]string{}, s...)
	slices.Sort(out)
	return slices.Compact(out)
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
