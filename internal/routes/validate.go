package routes

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"go4.org/netipx"
	"golang.org/x/net/publicsuffix"
)

var (
	reSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	rePackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	reExe     = regexp.MustCompile(`^[^\\/:*?"<>|\x00-\x1f]+\.exe$`)
	reSPDX    = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)
)

// Widest subnets a record may hold (§2.2).
const (
	maxBits4 = 16
	maxBits6 = 32
)

// Options are the checks that depend on the pull request, not on the tree.
type Options struct {
	// Changed are the record paths (apps/…) the pull request adds or
	// changes; nil means none.
	Changed []string
	// SuperappReviewed is true when the pull request carries the review
	// label for superapps (§2.2).
	SuperappReviewed bool
}

// Validate runs the checks of rules-v1 §2.2 that need no network, and
// returns every problem found, one per line.
func Validate(r *Repo, opt Options) error {
	var errs []error
	add := func(path, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", path, fmt.Sprintf(format, a...)))
	}

	cdns := map[string]*CDN{}
	var cdnSet netipx.IPSetBuilder
	for _, c := range r.CDNs {
		cdns[c.ID] = c
		if !reID.MatchString(c.ID) {
			add(c.Path, "file name: want [a-z0-9-]")
		}
		if c.Name == "" {
			add(c.Path, "name is empty")
		}
		if len(c.Evidence) == 0 {
			add(c.Path, "no evidence")
		}
		if !reSPDX.MatchString(c.License) {
			add(c.Path, "license: want an SPDX id")
		}
		if len(c.CIDR) == 0 {
			add(c.Path, "no cidr")
		}
		for _, p := range c.CIDR {
			x, err := canonPrefix(p)
			if err != nil {
				add(c.Path, "%v", err)
				continue
			}
			cdnSet.AddPrefix(x)
		}
	}
	cdnRanges, _ := cdnSet.IPSet()

	changed := map[string]bool{}
	for _, p := range opt.Changed {
		changed[p] = true
	}
	type owner struct {
		rec  *Record
		what string
	}
	var names []owner // every suffix, for conflicts across records
	var nets []struct {
		rec *Record
		p   netip.Prefix
	}
	for _, rec := range r.Records {
		p := rec.Path
		if !reID.MatchString(rec.ID) {
			add(p, "file name: want [a-z0-9-]")
		}
		if rec.Name == "" || strings.ContainsFunc(rec.Name, func(c rune) bool { return c < 0x20 || c == 0x7f || c == 0x2028 || c == 0x2029 }) {
			add(p, "name is empty or holds a control character")
		}
		switch {
		case rec.Dir == Global:
			if rec.Country != "" {
				add(p, "a record under apps/%s/ has no country", Global)
			}
			if rec.Kind == KindInsideOnly || rec.Kind == KindBlocked {
				add(p, "kind %s needs a country", rec.Kind)
			}
		case !reCountry.MatchString(rec.Dir):
			add(p, "directory: want apps/<country>/ (two lower-case letters) or apps/%s/", Global)
		case rec.Country != rec.Dir:
			add(p, "country %q is not its directory %q", rec.Country, rec.Dir)
		}
		switch rec.Kind {
		case KindInsideOnly, KindBlocked, KindAds:
		default:
			add(p, "kind %q: want inside-only, blocked or ads", rec.Kind)
		}
		if len(rec.Evidence) == 0 {
			add(p, "no evidence")
		}
		for _, e := range rec.Evidence {
			if strings.TrimSpace(e) == "" {
				add(p, "an empty evidence")
			}
		}
		if len(rec.Domains)+len(rec.CIDR)+len(rec.ASN)+len(rec.Android)+len(rec.Windows) == 0 {
			add(p, "matches nothing")
		}
		pkgs := map[string]bool{}
		for _, a := range rec.Android {
			if !rePackage.MatchString(a.Package) {
				add(p, "android package %q: not a package name", a.Package)
			}
			if pkgs[a.Package] {
				add(p, "android package %q twice", a.Package)
			}
			pkgs[a.Package] = true
			if len(a.CertSHA256) == 0 {
				add(p, "android package %q: no cert_sha256 (§2.1: the signature is required)", a.Package)
			}
			if hasDup(a.CertSHA256) {
				add(p, "android package %q: a cert_sha256 twice", a.Package)
			}
			for _, c := range a.CertSHA256 {
				if !reSHA256.MatchString(c) {
					add(p, "android package %q: cert_sha256 %q: want 64 lower-case hex", a.Package, c)
				}
			}
		}
		if hasDup(rec.Windows) {
			add(p, "a windows program twice")
		}
		for _, w := range rec.Windows {
			if !reExe.MatchString(w) {
				add(p, "windows %q: want a file name ending in .exe", w)
			}
		}
		if hasDup(rec.Domains) {
			add(p, "a domain twice")
		}
		for _, d := range rec.Domains {
			if err := canonDomain(d); err != nil {
				add(p, "%v", err)
				continue
			}
			if suffix, icann := publicsuffix.PublicSuffix(d); suffix == d {
				// A public suffix ("com", "github.io") hands its
				// subdomains to anyone: §2.2 refuses it.
				add(p, "domain %q is a public suffix (icann=%v): name the service's own names", d, icann)
			}
			names = append(names, owner{rec, d})
		}
		for _, n := range rec.CNAME {
			if err := canonDomain(n); err != nil {
				add(p, "cname: %v", err)
			}
		}
		if hasDup(rec.CNAME) {
			add(p, "a cname twice")
		}
		if hasDup(rec.CDN) {
			add(p, "a cdn twice")
		}
		for _, c := range rec.CDN {
			if cdns[c] == nil {
				add(p, "cdn %q is not in cdn/ (the closed list, §2.2)", c)
			}
		}
		if len(rec.CDN) > 0 && len(rec.CNAME) == 0 {
			add(p, "cdn without cname: name the exact CNAME targets (§2.2)")
		}
		if hasDup(rec.ASN) {
			add(p, "an asn twice")
		}
		for _, a := range rec.ASN {
			if len(r.ASN[a]) == 0 {
				add(p, "asn %d has no prefixes in data/asn-prefixes.txt (the RouteViews snapshot, §2.5)", a)
			}
		}
		if hasDup(rec.CIDR) {
			add(p, "a cidr twice")
		}
		for _, c := range rec.CIDR {
			x, err := canonPrefix(c)
			if err != nil {
				add(p, "%v", err)
				continue
			}
			if x.Addr().Is4() && x.Bits() < maxBits4 || x.Addr().Is6() && x.Bits() < maxBits6 {
				add(p, "cidr %s: wider than /%d for IPv4 or /%d for IPv6 (§2.2)", c, maxBits4, maxBits6)
			}
			if cdnRanges.OverlapsPrefix(x) {
				add(p, "cidr %s: overlaps a CDN or cloud of cdn/ (§2.2: those are matched by name only)", c)
			}
			nets = append(nets, struct {
				rec *Record
				p   netip.Prefix
			}{rec, x})
		}
		if rec.Superapp && rec.Kind == KindInsideOnly && changed[p] && !opt.SuperappReviewed {
			add(p, "superapp in inside-only: needs the review label (§2.2)")
		}
	}

	// One name belongs to one record: equal or nested suffixes of two records
	// (or twice in one) would make "the record whose suffix the name is under"
	// ambiguous for the relay, and put one name under two kinds (§2.2).
	slices.SortFunc(names, func(a, b owner) int { return strings.Compare(reverse(a.what), reverse(b.what)) })
	for i := range names {
		for j := i + 1; j < len(names); j++ {
			a, b := names[i], names[j]
			if !underOrEqual(b.what, a.what) {
				break
			}
			add(b.rec.Path, "domain %q is %s %q of %s", b.what, map[bool]string{true: "the same as", false: "under"}[a.what == b.what], a.what, a.rec.Path)
		}
	}
	for i := range nets {
		for j := i + 1; j < len(nets); j++ {
			a, b := nets[i], nets[j]
			if a.p.Overlaps(b.p) {
				add(b.rec.Path, "cidr %s overlaps %s of %s", b.p, a.p, a.rec.Path)
			}
		}
	}
	return errors.Join(errs...)
}

// reverse orders names so that a suffix sorts right before the names under it.
func reverse(d string) string {
	l := strings.Split(d, ".")
	slices.Reverse(l)
	return strings.Join(l, ".") + "."
}

// underOrEqual reports whether name is suffix or under it, on a label boundary.
func underOrEqual(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

func hasDup[T comparable](s []T) bool {
	seen := map[T]bool{}
	for _, v := range s {
		if seen[v] {
			return true
		}
		seen[v] = true
	}
	return false
}
