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
		if tag := "cdn-" + c.ID; len(tag) > MaxTag {
			add(c.Path, "tag %s: longer than %d bytes (FORMAT §6): a shorter file name", tag, MaxTag)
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
	var resSet netipx.IPSetBuilder
	for _, p := range r.Config.Reserved {
		x, err := canonPrefix(p)
		if err != nil {
			add("routes.yaml", "reserved: %v", err)
			continue
		}
		resSet.AddPrefix(x)
	}
	reserved, _ := resSet.IPSet()

	// Country inputs are computed elsewhere (§2.4) and must already have the
	// CDN, cloud and reserved ranges taken out: checked here, not trusted.
	var given netipx.IPSetBuilder // to the countries before
	for _, cc := range slices.Sorted(mapKeys(r.Countries)) {
		before, _ := given.IPSet()
		for _, c := range r.Countries[cc] {
			x := netip.MustParsePrefix(c)
			if before.OverlapsPrefix(x) {
				add("data/countries/"+cc+".txt", "cidr %s is also in another country's set (§2.4)", c)
			}
			given.AddPrefix(x)
			if cdnRanges.OverlapsPrefix(x) {
				add("data/countries/"+cc+".txt", "cidr %s overlaps a CDN or cloud of cdn/ (§2.4: taken out of country sets)", c)
			}
			if reserved.OverlapsPrefix(x) {
				add("data/countries/"+cc+".txt", "cidr %s overlaps a reserved range of routes.yaml (§2.4)", c)
			}
		}
	}

	// A record that a superapp in inside-only is built from: its own file,
	// and everything under data/ and cdn/, which feed its subnets and CDN
	// ranges (§2.2: such a record needs the review label). The whole of
	// data/ and cdn/ counts, not only the lines of its AS numbers or the
	// providers it names: a narrower rule is one more place to slip past.
	feedsSuperapp := false
	for _, c := range opt.Changed {
		if strings.HasPrefix(c, "data/") || strings.HasPrefix(c, "cdn/") {
			feedsSuperapp = true
		}
	}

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
		rec  *Record
		what string
		p    netip.Prefix
	}
	packages, programs := map[string]*Record{}, map[string]*Record{}
	for _, rec := range r.Records {
		p := rec.Path
		if !reID.MatchString(rec.ID) {
			add(p, "file name: want [a-z0-9-]")
		}
		// The record's own set is <cc>.<id> or global.<id> (FORMAT §6).
		if tag := rec.Dir + "." + rec.ID; len(tag) > MaxTag {
			add(p, "tag %s: longer than %d bytes (FORMAT §6): a shorter file name", tag, MaxTag)
		}
		if rec.Name == "" || strings.ContainsFunc(rec.Name, func(c rune) bool { return c < 0x20 || c == 0x7f || c == 0x2028 || c == 0x2029 }) {
			add(p, "name is empty or holds a control character")
		}
		if len(rec.Name) > MaxName {
			add(p, "name: longer than %d bytes", MaxName)
		}
		if len(rec.Android) > MaxPackages {
			add(p, "more than %d android packages", MaxPackages)
		}
		if len(rec.Windows) > MaxPrograms {
			add(p, "more than %d windows programs", MaxPrograms)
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
			if !rePackage.MatchString(a.Package) || len(a.Package) > MaxPackage {
				add(p, "android package %q: not a package name of at most %d bytes", a.Package, MaxPackage)
			}
			if len(a.CertSHA256) > MaxCerts {
				add(p, "android package %q: more than %d cert_sha256", a.Package, MaxCerts)
			}
			if pkgs[a.Package] {
				add(p, "android package %q twice", a.Package)
			} else if o := packages[a.Package]; o != nil {
				// One app, one record: the client tags it with one set.
				add(p, "android package %q is also in %s", a.Package, o.Path)
			}
			pkgs[a.Package] = true
			packages[a.Package] = rec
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
			if !reExe.MatchString(w) || len(w) > MaxProgram {
				add(p, "windows %q: want a file name ending in .exe", w)
			}
			// Windows file names are case-insensitive.
			if o := programs[strings.ToLower(w)]; o != nil && o != rec {
				add(p, "windows %q is also in %s", w, o.Path)
			}
			programs[strings.ToLower(w)] = rec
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
				continue
			}
			// The relay matches cname on label boundaries like a suffix
			// (relay-entry-v1 §9.2), so a zone would admit every name in
			// it: a public suffix or a registrable domain is refused,
			// only names below one are exact targets (§2.2).
			if reg, err := publicsuffix.EffectiveTLDPlusOne(n); err != nil || reg == n {
				add(p, "cname %q is a provider's whole zone or a public suffix: name the exact target", n)
			}
			for _, d := range rec.Domains {
				if underOrEqual(n, d) {
					add(p, "cname %q is under its own domains (%s): cname lists targets outside them", n, d)
				}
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
		if hasDup(rec.CIDR) {
			add(p, "a cidr twice")
		}
		// Every subnet the record brings into a set, its own cidr and the
		// prefixes of its AS numbers alike, meets the same gates (§2.2).
		type src struct {
			what string
			p    string
		}
		var srcs []src
		for _, c := range rec.CIDR {
			srcs = append(srcs, src{"cidr " + c, c})
		}
		for _, a := range rec.ASN {
			if len(r.ASN[a]) == 0 {
				add(p, "asn %d has no prefixes in data/asn-prefixes.txt (the RouteViews snapshot, §2.5)", a)
			}
			for _, c := range r.ASN[a] {
				srcs = append(srcs, src{fmt.Sprintf("asn %d prefix %s", a, c), c})
			}
		}
		for _, s := range srcs {
			x, err := canonPrefix(s.p)
			if err != nil {
				add(p, "%v", err)
				continue
			}
			if x.Addr().Is4() && x.Bits() < maxBits4 || x.Addr().Is6() && x.Bits() < maxBits6 {
				add(p, "%s: wider than /%d for IPv4 or /%d for IPv6 (§2.2)", s.what, maxBits4, maxBits6)
			}
			if cdnRanges.OverlapsPrefix(x) {
				add(p, "%s: overlaps a CDN or cloud of cdn/ (§2.2: those are matched by name only)", s.what)
			}
			if reserved.OverlapsPrefix(x) {
				add(p, "%s: overlaps a reserved range of routes.yaml", s.what)
			}
			nets = append(nets, struct {
				rec  *Record
				what string
				p    netip.Prefix
			}{rec, s.what, x})
		}
		if rec.Superapp && rec.Kind == KindInsideOnly && (changed[p] || feedsSuperapp) && !opt.SuperappReviewed {
			add(p, "superapp in inside-only: the pull request changes it or what it is built from (data/, cdn/); needs the review label (§2.2)")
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
	// Subnets of two records must not overlap; within one record they may
	// (an AS announces a prefix and a part of it), the build collapses them.
	for i := range nets {
		for j := i + 1; j < len(nets); j++ {
			a, b := nets[i], nets[j]
			if a.rec != b.rec && a.p.Overlaps(b.p) {
				add(b.rec.Path, "%s overlaps %s of %s", b.what, a.what, a.rec.Path)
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
