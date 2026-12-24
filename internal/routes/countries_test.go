package routes

import (
	"strings"
	"testing"
)

const nroTest = `2|nro|20261223|9|0|20261223|+0000
nro|*|ipv4|*|4|summary
nro|*|ipv6|*|1|summary
nro|*|asn|*|3|summary
ripencc|ZZ|ipv4|198.18.0.0|768|20200101|allocated|a|e-stats
ripencc|ZZ|ipv4|1.0.0.0|768|20200101|allocated|a|e-stats
ripencc|ZZ|ipv4|1.1.0.0|256|20200101|reserved|a|e-stats
ripencc|YY|ipv4|1.2.0.0|256|20200101|assigned|a|e-stats
ripencc|ZZ|ipv6|2a00:1::|32|20200101|allocated|a|e-stats
ripencc|ZZ|asn|1|2|20200101|allocated|a|e-stats
ripencc|ZZ|asn|13335|1|20200101|allocated|a|e-stats
ripencc|YY|asn|3|1|20200101|allocated|a|e-stats
`

const liteTest = `network,country,country_code,continent,continent_code,asn,as_name,as_domain
1.0.0.0/23,Z,ZZ,X,X,AS2,"A, Inc.",a.example
1.0.2.208/28,Z,ZZ,X,X,AS3,Abroad,b.example
1.0.2.192/30,Z,ZZ,X,X,,,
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
	want := "cidr:1.0.0.0/24\ncidr:1.0.2.0/25\ncidr:1.0.2.192/30\ncidr:1.0.2.200/32\ncidr:2a00:1::/33\n"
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
	minSourceLines = 4
	for name, c := range map[string][3]string{
		"cut statistics":        {strings.Replace(nroTest, "ripencc|YY|ipv4|1.2.0.0|256|20200101|assigned|a|e-stats\n", "", 1), liteTest, "3 lines of ipv4"},
		"no summary":            {strings.Replace(nroTest, "nro|*|asn|*|3|summary\n", "", 1), liteTest, "summary says 0"},
		"another form of an AS": {nroTest, strings.ReplaceAll(liteTest, "AS13335", "13335"), "want AS and a number"},
	} {
		if _, err := r.MakeCountries(strings.NewReader(c[0]), strings.NewReader(c[1]), []string{"zz"}); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%s: %v", name, err)
		}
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

// A set that jumps or is gone needs a person's word, for that country alone.
func TestCheckCountryChanges(t *testing.T) {
	a, b := []byte("cidr:1.0.0.0/24\n"), []byte("cidr:1.0.0.0/25\n")
	before := map[string][]byte{"yy": a, "zz": a}
	for name, c := range map[string]struct {
		after  map[string][]byte
		looked string
		want   string
	}{
		"same":            {map[string][]byte{"yy": a, "zz": a, "xx": b}, "", ""},
		"a jump":          {map[string][]byte{"yy": a, "zz": b}, "", "country zz: 50.0 %"},
		"looked at":       {map[string][]byte{"yy": a, "zz": b}, "zz", ""},
		"the other's":     {map[string][]byte{"yy": b, "zz": b}, "zz", "country yy: 50.0 %"},
		"gone":            {map[string][]byte{"yy": a}, "", "country zz: its set is gone"},
		"gone, looked at": {map[string][]byte{"yy": a}, "zz", ""},
	} {
		_, err := CheckCountryChanges(before, c.after, func(cc string) bool { return cc == c.looked })
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestValidateCountriesApart(t *testing.T) {
	r := &Repo{Countries: map[string][]string{"yy": {"1.0.0.0/24"}, "zz": {"1.0.0.128/25"}}}
	if err := Validate(r, Options{}); err == nil || !strings.Contains(err.Error(), "also in another country") {
		t.Fatal(err)
	}
	r.Countries["zz"] = []string{"1.0.1.0/24"}
	if err := Validate(r, Options{}); err != nil && strings.Contains(err.Error(), "also in another country") {
		t.Fatal(err)
	}
}
