package routes

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseTextStrict(t *testing.T) {
	good := "cidr:192.0.2.0/24\nsuffix:a.example\nsuffix:b.example\n"
	if _, _, err := ParseText([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"no final LF":   "suffix:a.example",
		"empty line":    "suffix:a.example\n\nsuffix:b.example\n",
		"unsorted":      "suffix:b.example\nsuffix:a.example\n",
		"repeated":      "suffix:a.example\nsuffix:a.example\n",
		"unknown":       "domain:a.example\n",
		"comment":       "# x\n",
		"host bits":     "cidr:192.0.2.1/24\n",
		"upper case":    "suffix:A.example\n",
		"trailing dot":  "suffix:a.example.\n",
		"non-ASCII":     "suffix:пример.example\n",
		"CRLF":          "suffix:a.example\r\n",
		"IPv4 in IPv6":  "cidr:::ffff:192.0.2.0/120\n",
		"leading space": " suffix:a.example\n",
	} {
		if _, _, err := ParseText([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// The read-back check catches a .srs that holds another set than its text.
func TestCheckSRSDrift(t *testing.T) {
	text := FormatText([]string{"a.example"}, []string{"192.0.2.0/24"})
	s, err := WriteSRS([]string{"a.example"}, []string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSRS(s, text); err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]func() ([]byte, error){
		"suffix missing": func() ([]byte, error) { return WriteSRS(nil, []string{"192.0.2.0/24"}) },
		"suffix extra":   func() ([]byte, error) { return WriteSRS([]string{"a.example", "b.example"}, []string{"192.0.2.0/24"}) },
		"subnet differs": func() ([]byte, error) { return WriteSRS([]string{"a.example"}, []string{"192.0.2.0/25"}) },
		"empty":          func() ([]byte, error) { return WriteSRS(nil, nil) },
	} {
		b, err := other()
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckSRS(b, text); err == nil {
			t.Errorf("%s: read back as equal", name)
		}
	}
	// Another format version is refused.
	v := bytes.Clone(s)
	v[3] = 4
	if err := CheckSRS(v, text); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("version 4: %v", err)
	}
}

// Same input, same bytes: two builds are equal byte for byte.
func TestBuildDeterministic(t *testing.T) {
	p := Params{Epoch: 1, Version: 7, Issued: 1, FreshnessKeys: []string{"RWQ0SnHSRWorBsIT6VTgSFEq3Hw9uTibv2o6tImCKkVihJRuQIL4AvDR"}}
	a, err := Build(repo(), p)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		b, err := Build(repo(), p)
		if err != nil {
			t.Fatal(err)
		}
		if len(a) != len(b) {
			t.Fatal("another set of files")
		}
		for name := range a {
			if !bytes.Equal(a[name], b[name]) {
				t.Fatalf("%s differs between two builds", name)
			}
		}
	}
	if _, err := Build(repo(), Params{Epoch: 1, Version: MaxVersion + 1, FreshnessKeys: p.FreshnessKeys}); err == nil {
		t.Error("version above 2^53 built")
	}
}

func TestValidTag(t *testing.T) {
	for _, tag := range []string{"ru-blocked", "ads", "ru.signal", "global.tracker", "country-ru", "cdn-x"} {
		if !ValidTag(tag) {
			t.Errorf("%s refused", tag)
		}
	}
	for _, tag := range []string{"a.srs", "a.txt", "a.entries", ".a", "a.", "A", "a_b", ""} {
		if ValidTag(tag) {
			t.Errorf("%s taken", tag)
		}
	}
}
