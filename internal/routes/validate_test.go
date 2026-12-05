package routes

import (
	"fmt"
	"strings"
	"testing"
)

// repo is a small valid repository; each case changes one thing.
func repo() *Repo {
	return &Repo{
		Config: Config{RecordsLicense: "CC0-1.0", Reserved: []string{"10.0.0.0/8"}},
		Records: []*Record{
			{Name: "Bank", Country: "zz", Kind: KindInsideOnly, Dir: "zz", ID: "bank", Path: "apps/zz/bank.yaml",
				Android: []Android{{Package: "example.bank", CertSHA256: []string{strings.Repeat("1", 64)}}},
				Domains: []string{"bank.example"}, ASN: []uint32{64500}, CIDR: []string{"192.0.2.0/25"},
				CDN: []string{"cdn"}, CNAME: []string{"bank.cdn.example"}, Superapp: true, Evidence: []string{"e"}},
			{Name: "News", Country: "zz", Kind: KindBlocked, Dir: "zz", ID: "news", Path: "apps/zz/news.yaml",
				Domains: []string{"news.example"}, Evidence: []string{"e"}},
		},
		CDNs:      []*CDN{{Name: "CDN", ID: "cdn", Path: "cdn/cdn.yaml", CIDR: []string{"198.51.100.0/24"}, Evidence: []string{"e"}, License: "CC0-1.0"}},
		ASN:       map[uint32][]string{64500: {"203.0.113.0/24"}},
		Countries: map[string][]string{"zz": {"192.0.2.0/24"}},
	}
}

func TestValidate(t *testing.T) {
	if err := Validate(repo(), Options{}); err != nil {
		t.Fatalf("the base repository fails: %v", err)
	}
	cases := []struct {
		name, want string
		change     func(r *Repo, o *Options)
	}{
		{"no evidence", "no evidence", func(r *Repo, _ *Options) { r.Records[1].Evidence = nil }},
		{"no cert", "no cert_sha256", func(r *Repo, _ *Options) { r.Records[0].Android[0].CertSHA256 = nil }},
		{"upper-case cert", "64 lower-case hex", func(r *Repo, _ *Options) {
			r.Records[0].Android[0].CertSHA256 = []string{strings.Repeat("A", 64)}
		}},
		{"wide v4", "wider than", func(r *Repo, _ *Options) { r.Records[1].CIDR = []string{"100.64.0.0/15"} }},
		{"wide v6", "wider than", func(r *Repo, _ *Options) { r.Records[1].CIDR = []string{"2001:db8::/31"} }},
		{"non-canonical cidr", "not canonical", func(r *Repo, _ *Options) { r.Records[1].CIDR = []string{"192.0.2.1/24"} }},
		{"cidr in a CDN", "CDN", func(r *Repo, _ *Options) { r.Records[1].CIDR = []string{"198.51.100.0/25"} }},
		{"cidr reserved", "reserved", func(r *Repo, _ *Options) { r.Records[1].CIDR = []string{"10.1.0.0/16"} }},
		// Prefixes an AS number brings meet the same gates as cidr.
		{"asn wide", "wider than", func(r *Repo, _ *Options) { r.ASN[64500] = []string{"100.64.0.0/10"} }},
		{"asn in a CDN", "CDN", func(r *Repo, _ *Options) { r.ASN[64500] = []string{"198.51.100.128/25"} }},
		{"asn reserved", "reserved", func(r *Repo, _ *Options) { r.ASN[64500] = []string{"10.0.0.0/16"} }},
		{"asn overlaps another record", "overlaps", func(r *Repo, _ *Options) {
			r.Records[1].CIDR = []string{"203.0.113.0/26"}
		}},
		{"asn not in the snapshot", "no prefixes", func(r *Repo, _ *Options) { r.Records[0].ASN = []uint32{64501} }},
		{"cidr of two records", "overlaps", func(r *Repo, _ *Options) { r.Records[1].CIDR = []string{"192.0.2.0/26"} }},
		{"same suffix twice", "the same as", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"bank.example"} }},
		{"nested suffix", "under", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"a.bank.example"} }},
		{"public suffix", "public suffix", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"github.io"} }},
		{"upper case", "lower case", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"News.example"} }},
		{"unicode", "lower case", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"пример.example"} }},
		{"trailing dot", "bad label", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"news.example."} }},
		{"bad a-label", "IDNA", func(r *Repo, _ *Options) { r.Records[1].Domains = []string{"xn--zz.example"} }},
		{"cdn not listed", "not in cdn/", func(r *Repo, _ *Options) { r.Records[0].CDN = []string{"other"} }},
		{"cdn without cname", "without cname", func(r *Repo, _ *Options) { r.Records[0].CNAME = nil }},
		// cname is an exact target, never a provider's whole zone.
		{"cname a whole zone", "whole zone", func(r *Repo, _ *Options) { r.Records[0].CNAME = []string{"cdn.example"} }},
		{"cname a public suffix", "whole zone", func(r *Repo, _ *Options) { r.Records[0].CNAME = []string{"github.io"} }},
		{"cname under own domains", "under its own domains", func(r *Repo, _ *Options) {
			r.Records[0].CNAME = []string{"x.bank.example"}
		}},
		{"package of two records", "android package", func(r *Repo, _ *Options) {
			r.Records[1].Android = []Android{{Package: "example.bank", CertSHA256: []string{strings.Repeat("2", 64)}}}
		}},
		{"program of two records", "windows", func(r *Repo, _ *Options) {
			r.Records[0].Windows = []string{"Bank.exe"}
			r.Records[1].Windows = []string{"bank.exe"}
		}},
		{"kind", "kind", func(r *Repo, _ *Options) { r.Records[1].Kind = "other" }},
		// A record's own tag zz.<id> and a CDN's cdn-<id>: at most MaxTag bytes (FORMAT §6).
		{"tag too long", "longer than 64 bytes", func(r *Repo, _ *Options) { r.Records[1].ID = strings.Repeat("n", MaxTag-2) }},
		// The builder's bounds on a record (FORMAT §6).
		{"name too long", "name: longer than 128 bytes", func(r *Repo, _ *Options) { r.Records[1].Name = strings.Repeat("N", MaxName+1) }},
		{"package too long", "at most 255 bytes", func(r *Repo, _ *Options) {
			r.Records[0].Android[0].Package = "example." + strings.Repeat("b", MaxPackage-7)
		}},
		{"too many certs", "more than 16 cert_sha256", func(r *Repo, _ *Options) {
			for i := range MaxCerts {
				r.Records[0].Android[0].CertSHA256 = append(r.Records[0].Android[0].CertSHA256, fmt.Sprintf("%064x", i+2))
			}
		}},
		{"too many packages", "more than 64 android packages", func(r *Repo, _ *Options) {
			for i := range MaxPackages {
				r.Records[0].Android = append(r.Records[0].Android, Android{Package: fmt.Sprintf("example.p%d", i), CertSHA256: []string{strings.Repeat("1", 64)}})
			}
		}},
		{"too many programs", "more than 64 windows programs", func(r *Repo, _ *Options) {
			for i := range MaxPrograms + 1 {
				r.Records[1].Windows = append(r.Records[1].Windows, fmt.Sprintf("p%d.exe", i))
			}
		}},
		{"program too long", "ending in .exe", func(r *Repo, _ *Options) { r.Records[1].Windows = []string{strings.Repeat("p", MaxProgram) + ".exe"} }},
		{"cdn tag too long", "longer than 64 bytes", func(r *Repo, _ *Options) {
			r.CDNs[0].ID = strings.Repeat("c", MaxTag-3)
			r.Records[0].CDN = []string{r.CDNs[0].ID}
		}},
		{"country not its directory", "not its directory", func(r *Repo, _ *Options) { r.Records[1].Country = "ru" }},
		{"global with country", "has no country", func(r *Repo, _ *Options) {
			r.Records[1].Dir, r.Records[1].Kind = Global, KindAds
		}},
		{"country set in a CDN", "CDN", func(r *Repo, _ *Options) { r.Countries["zz"] = []string{"198.51.100.0/24"} }},
		{"country set reserved", "reserved", func(r *Repo, _ *Options) { r.Countries["zz"] = []string{"10.0.0.0/8"} }},
		// The superapp label: the record itself, or anything that feeds it.
		{"superapp record changed", "review label", func(_ *Repo, o *Options) { o.Changed = []string{"apps/zz/bank.yaml"} }},
		{"superapp asn data changed", "review label", func(_ *Repo, o *Options) { o.Changed = []string{"data/asn-prefixes.txt"} }},
		{"superapp cdn changed", "review label", func(_ *Repo, o *Options) { o.Changed = []string{"cdn/cdn.yaml"} }},
		{"superapp other data changed", "review label", func(_ *Repo, o *Options) { o.Changed = []string{"data/countries/zz.txt"} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, o := repo(), Options{}
			c.change(r, &o)
			err := Validate(r, o)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want an error with %q, have %v", c.want, err)
			}
		})
	}
	// With the label, or when only another record changes, no superapp error.
	if err := Validate(repo(), Options{Changed: []string{"apps/zz/bank.yaml", "cdn/cdn.yaml"}, SuperappReviewed: true}); err != nil {
		t.Fatal(err)
	}
	if err := Validate(repo(), Options{Changed: []string{"apps/zz/news.yaml"}}); err != nil {
		t.Fatal(err)
	}
}
