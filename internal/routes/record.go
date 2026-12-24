// Package routes reads the records of niko-routes (rules-v1 §2.1), checks
// them (§2.2) and builds the signed sets (§2.3, §3.1). docs/FORMAT.md is the
// schema readers code against.
package routes

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Kinds of the records' sets; country and cdn files come from elsewhere.
const (
	KindInsideOnly = "inside-only"
	KindBlocked    = "blocked"
	KindAds        = "ads"
	KindCountry    = "country"
	KindCDN        = "cdn"
)

// Global is the directory of records bound to no country (apps/global/), for
// ads and trackers that are the same everywhere. Their records have no
// country field.
const Global = "global"

// Record is one app or service, apps/<country>/<id>.yaml.
type Record struct {
	Name     string    `yaml:"name"`
	Country  string    `yaml:"country"`
	Kind     string    `yaml:"kind"`
	Android  []Android `yaml:"android"`
	Windows  []string  `yaml:"windows"`
	Domains  []string  `yaml:"domains"`
	ASN      []uint32  `yaml:"asn"`
	CIDR     []string  `yaml:"cidr"`
	CDN      []string  `yaml:"cdn"`
	CNAME    []string  `yaml:"cname"`
	Superapp bool      `yaml:"superapp"`
	Evidence []string  `yaml:"evidence"`

	// ID is the file name without .yaml; Dir its directory under apps/
	// (the country, or Global); Path the file, for messages.
	ID   string `yaml:"-"`
	Dir  string `yaml:"-"`
	Path string `yaml:"-"`
}

// Android is a package and the SHA-256 of its signing certificates.
type Android struct {
	Package    string   `yaml:"package"`
	CertSHA256 []string `yaml:"cert_sha256"`
}

// CDN is a provider from the closed list, cdn/<id>.yaml: its published ranges
// (a snapshot taken by a reviewed pull request), where they come from and
// their licence.
type CDN struct {
	Name     string   `yaml:"name"`
	CIDR     []string `yaml:"cidr"`
	Evidence []string `yaml:"evidence"`
	License  string   `yaml:"license"`

	ID   string `yaml:"-"`
	Path string `yaml:"-"`
}

// Config is routes.yaml at the root.
type Config struct {
	// RecordsLicense is the SPDX id of the records' own data (§2.5: the
	// repository's choice).
	RecordsLicense string `yaml:"records_license"`
	// Reserved are ranges no set may hold: private, special-purpose
	// (RFC 6890) and bogon ranges (rules-v1 §2.4). Records and country
	// inputs that touch them are refused.
	Reserved []string `yaml:"reserved"`
	// CountryExcludeASN are the AS numbers of CDNs, clouds and DDoS guards,
	// whose addresses serve many sites, foreign ones too: no country set
	// takes them (§2.4), beside the ranges of cdn/.
	CountryExcludeASN []uint32 `yaml:"country_exclude_asn"`
}

// Repo is everything the build reads.
type Repo struct {
	Config  Config
	Records []*Record
	CDNs    []*CDN
	// ASN maps an AS number to its prefixes, from data/asn-prefixes.txt.
	ASN map[uint32][]string
	// Countries maps a country to the cidr lines of
	// data/countries/<cc>.txt.
	Countries map[string][]string
}

var (
	reID      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	reCountry = regexp.MustCompile(`^[a-z]{2}$`)
)

// decodeStrict decodes one YAML document, refusing unknown fields and a
// second document.
func decodeStrict(b []byte, v any) error {
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err == nil {
		return errors.New("more than one YAML document")
	}
	return nil
}

// Load reads the repository at root: routes.yaml, apps/, cdn/ and data/.
func Load(root string) (*Repo, error) {
	r := &Repo{ASN: map[uint32][]string{}, Countries: map[string][]string{}}
	b, err := os.ReadFile(filepath.Join(root, "routes.yaml"))
	if err != nil {
		return nil, err
	}
	if err := decodeStrict(b, &r.Config); err != nil {
		return nil, fmt.Errorf("routes.yaml: %w", err)
	}
	if r.Config.RecordsLicense == "" {
		return nil, errors.New("routes.yaml: records_license is empty")
	}
	err = walkYAML(filepath.Join(root, "apps"), 2, func(rel string, b []byte) error {
		rec := &Record{Path: path.Join("apps", rel)}
		if err := decodeStrict(b, rec); err != nil {
			return fmt.Errorf("%s: %w", rec.Path, err)
		}
		rec.Dir, rec.ID = path.Split(rel)
		rec.Dir = strings.TrimSuffix(rec.Dir, "/")
		rec.ID = strings.TrimSuffix(rec.ID, ".yaml")
		r.Records = append(r.Records, rec)
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = walkYAML(filepath.Join(root, "cdn"), 1, func(rel string, b []byte) error {
		c := &CDN{Path: path.Join("cdn", rel), ID: strings.TrimSuffix(rel, ".yaml")}
		if err := decodeStrict(b, c); err != nil {
			return fmt.Errorf("%s: %w", c.Path, err)
		}
		r.CDNs = append(r.CDNs, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := r.loadASN(filepath.Join(root, "data", "asn-prefixes.txt")); err != nil {
		return nil, err
	}
	if err := r.loadCountries(filepath.Join(root, "data", "countries")); err != nil {
		return nil, err
	}
	slices.SortFunc(r.Records, func(a, b *Record) int { return strings.Compare(a.Path, b.Path) })
	slices.SortFunc(r.CDNs, func(a, b *CDN) int { return strings.Compare(a.ID, b.ID) })
	return r, nil
}

// walkYAML calls fn for every file under dir at the given depth, by its path
// relative to dir. Anything else there (another depth, another extension, a
// link) is an error: a file the build would skip must not sit there unseen.
func walkYAML(dir string, depth int, fn func(rel string, b []byte) error) error {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		n := strings.Count(rel, "/") + 1
		switch {
		case d.IsDir():
			if rel != "." && n >= depth {
				return fmt.Errorf("%s: a directory where records are", p)
			}
			return nil
		case !d.Type().IsRegular() || n != depth || !strings.HasSuffix(rel, ".yaml"):
			return fmt.Errorf("%s: not a record (want %d level(s) of <name>.yaml)", p, depth)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return fn(rel, b)
	})
}

// loadASN reads data/asn-prefixes.txt: lines "<AS number> <prefix>". The file
// is a snapshot built from RouteViews (§2.5); until that job exists it is
// absent, and a record with asn does not build (Validate).
func (r *Repo) loadASN(p string) error {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var asn uint32
		var prefix string
		if _, err := fmt.Sscanf(line, "%d %s", &asn, &prefix); err != nil || fmt.Sprintf("%d %s", asn, prefix) != line {
			return fmt.Errorf("%s:%d: want \"<AS number> <prefix>\"", p, i+1)
		}
		if _, err := canonPrefix(prefix); err != nil {
			return fmt.Errorf("%s:%d: %w", p, i+1, err)
		}
		r.ASN[asn] = append(r.ASN[asn], prefix)
	}
	return nil
}

// loadCountries reads data/countries/<cc>.txt, each in the text form with
// cidr lines only (§2.4): RIR ∩ IPinfo Lite, written by MakeCountries
// (routes-build countries); the build collapses them and signs them.
func (r *Repo) loadCountries(dir string) error {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range ents {
		cc, ok := strings.CutSuffix(e.Name(), ".txt")
		if !ok || !reCountry.MatchString(cc) || !e.Type().IsRegular() {
			return fmt.Errorf("%s/%s: want <cc>.txt", dir, e.Name())
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		suffixes, cidrs, err := ParseText(b)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", dir, e.Name(), err)
		}
		if len(suffixes) > 0 {
			return fmt.Errorf("%s/%s: a country set holds cidr lines only", dir, e.Name())
		}
		r.Countries[cc] = cidrs
	}
	return nil
}
