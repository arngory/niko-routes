package routes

import (
	"strings"
	"testing"
)

const nroTest = `2|nro|20261223|9|0|20261223|+0000
nro|*|ipv4|*|9|summary
ripencc|ZZ|ipv4|198.18.0.0|768|20200101|allocated|a|e-stats
ripencc|ZZ|ipv4|1.0.0.0|768|20200101|allocated|a|e-stats
ripencc|ZZ|ipv4|1.1.0.0|256|20200101|reserved|a|e-stats
ripencc|YY|ipv4|1.2.0.0|256|20200101|assigned|a|e-stats
ripencc|ZZ|ipv6|2a00:1::|32|20200101|allocated|a|e-stats
ripencc|ZZ|asn|64500|1|20200101|allocated|a|e-stats
`

const liteTest = `network,country,country_code,continent,continent_code,asn,as_name,as_domain
1.0.0.0/23,Z,ZZ,X,X,AS1,"A, Inc.",a.example
1.0.2.0/25,Z,ZZ,X,X,AS1,A,a.example
1.0.2.200,Z,ZZ,X,X,AS1,A,a.example
1.0.2.128/26,Y,YY,X,X,AS1,A,a.example
1.1.0.0/24,Z,ZZ,X,X,AS1,A,a.example
1.2.0.0/24,Z,ZZ,X,X,AS1,A,a.example
1.0.2.224/27,Z,ZZ,X,X,AS13335,"C, Inc.",c.example
198.18.0.0/24,Z,ZZ,X,X,AS1,A,a.example
2a00:1::/33,Z,ZZ,X,X,AS1,A,a.example
`

// The intersection alone (§2.4): what the RIRs give another country, do not
// give out, or IPinfo sees elsewhere stays out, and so do the reserved
// ranges, those of cdn/ and the networks of country_exclude_asn.
func TestMakeCountries(t *testing.T) {
	defer func(n int) { minSourceLines = n }(minSourceLines)
	minSourceLines = 4
	r := &Repo{Config: Config{Reserved: []string{"198.18.0.0/15"}, CountryExcludeASN: []uint32{13335}}, CDNs: []*CDN{{Path: "cdn/x.yaml", CIDR: []string{"1.0.1.0/24"}}}}
	got, err := r.MakeCountries(strings.NewReader(nroTest), strings.NewReader(liteTest), []string{"zz"})
	if err != nil {
		t.Fatal(err)
	}
	want := "cidr:1.0.0.0/24\ncidr:1.0.2.0/25\ncidr:1.0.2.200/32\ncidr:2a00:1::/33\n"
	if string(got["zz"]) != want {
		t.Fatalf("got\n%s", got["zz"])
	}
	if _, err := r.MakeCountries(strings.NewReader(nroTest), strings.NewReader(liteTest), []string{"yy"}); err == nil || !strings.Contains(err.Error(), "no address") {
		t.Fatalf("an empty country: %v", err)
	}
	minSourceLines = 100
	if _, err := r.MakeCountries(strings.NewReader(nroTest), strings.NewReader(liteTest), []string{"zz"}); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Fatalf("a short source: %v", err)
	}
	for _, bad := range []string{"ZZ", "../a", ""} {
		if _, err := r.MakeCountries(strings.NewReader(nroTest), strings.NewReader(liteTest), []string{bad}); err == nil {
			t.Errorf("country %q taken", bad)
		}
	}
}

// The change of a set: what went and what came, over what was, by family.
func TestCountryChange(t *testing.T) {
	old := "cidr:1.0.0.0/24\ncidr:2a00:1::/32\n"
	for in, want := range map[string]float64{
		old:                                   0,
		"cidr:1.0.0.0/25\ncidr:2a00:1::/32\n": 0.5,
		"cidr:1.0.0.0/25\ncidr:1.0.1.0/25\ncidr:2a00:1::/32\n":  1,
		"cidr:1.0.0.0/24\ncidr:2a00:1::/33\n":                   0.5,
		"cidr:1.0.0.0/24\ncidr:1.0.1.0/30\ncidr:2a00:1::/32\n":  4.0 / 256,
		"cidr:1.0.0.0/24\ncidr:2a00:1::/32\ncidr:2a00:2::/32\n": 1,
	} {
		if got, err := CountryChange([]byte(old), []byte(in)); err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
}
