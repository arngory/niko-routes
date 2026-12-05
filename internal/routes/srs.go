package routes

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	"github.com/arngory/niko-routes/internal/strictjson"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// SRSVersion is the rule-set format the client's core reads: the Niko fork of
// sing-box 1.14, RuleSetVersionCurrent = 5 (rules-v1 §2.3). Named, not taken
// from RuleSetVersionCurrent, so a newer fork does not raise it unseen: the
// manifest says it, and a client does not load a file newer than its core.
const SRSVersion uint8 = C.RuleSetVersion5

// WriteSRS writes a set as a sing-box rule set with the fork's own writer:
// one rule matching any of the domain suffixes or subnets, or no rule for an
// empty set. Package names are not in it on purpose: the client tags an app
// only when its signing certificate matches (§2.1, entries.json), and a
// package_name rule would match the name alone.
func WriteSRS(suffixes, cidrs []string) ([]byte, error) {
	rs := option.PlainRuleSet{}
	if len(suffixes)+len(cidrs) > 0 {
		rs.Rules = []option.HeadlessRule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{
			DomainSuffix: badoption.Listable[string](suffixes),
			IPCIDR:       badoption.Listable[string](cidrs),
		}}}
	}
	var b bytes.Buffer
	if err := srs.Write(&b, rs, SRSVersion); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// CheckSRS reads a .srs back with the same package and requires it to hold
// exactly the text form's set: the same suffixes, the same subnets, nothing
// else, at version SRSVersion. It also asks the decoded matcher about each
// suffix on label boundaries, so the two forms cannot drift apart.
func CheckSRS(srsFile, text []byte) error {
	suffixes, cidrs, err := ParseText(text)
	if err != nil {
		return err
	}
	if len(srsFile) < 4 || srsFile[3] != SRSVersion {
		return fmt.Errorf("srs: want version %d", SRSVersion)
	}
	rs, err := srs.Read(bytes.NewReader(srsFile), true)
	if err != nil {
		return fmt.Errorf("srs: %w", err)
	}
	if len(suffixes)+len(cidrs) == 0 {
		if len(rs.Options.Rules) != 0 {
			return errors.New("srs: rules in an empty set")
		}
		return nil
	}
	if len(rs.Options.Rules) != 1 || rs.Options.Rules[0].Type != C.RuleTypeDefault {
		return fmt.Errorf("srs: want one default rule, have %d", len(rs.Options.Rules))
	}
	r := rs.Options.Rules[0].DefaultOptions
	if len(r.Domain) != 0 {
		return fmt.Errorf("srs: full domains %v, the text has suffixes only", r.Domain)
	}
	gotSuffixes := slices.Sorted(slices.Values(r.DomainSuffix))
	if !slices.Equal(gotSuffixes, nonNil(suffixes)) && !(len(gotSuffixes) == 0 && len(suffixes) == 0) {
		return fmt.Errorf("srs: suffixes %v, text %v", gotSuffixes, suffixes)
	}
	gotCIDR := slices.Sorted(slices.Values(r.IPCIDR))
	if !slices.Equal(gotCIDR, cidrs) && !(len(gotCIDR) == 0 && len(cidrs) == 0) {
		return fmt.Errorf("srs: subnets %v, text %v", gotCIDR, cidrs)
	}
	for _, s := range suffixes {
		m := r.DomainMatcher
		if m == nil || !m.Match(s) || !m.Match("a."+s) || m.Match("a"+s) {
			return fmt.Errorf("srs: suffix %s does not match on label boundaries", s)
		}
	}
	for _, c := range cidrs {
		p := netip.MustParsePrefix(c)
		if r.IPSet == nil || !r.IPSet.ContainsPrefix(p) {
			return fmt.Errorf("srs: subnet %s is not in the set", c)
		}
	}
	// Nothing else: clear what was compared and require the rest empty.
	r.Domain, r.DomainSuffix, r.DomainMatcher, r.IPCIDR, r.IPSet = nil, nil, nil, nil, nil
	if !reflect.ValueOf(r).IsZero() {
		return fmt.Errorf("srs: the rule holds more than suffixes and subnets: %+v", r)
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// CheckDir checks a built version without keys: every file the manifest
// names has its size and hash, every text file parses strictly, and every
// .srs holds exactly its text form's set (CheckSRS).
// It returns how many .srs it read back.
func CheckDir(read func(name string) ([]byte, error), epoch uint64) (int, error) {
	mb, err := read("manifest.json")
	if err != nil {
		return 0, err
	}
	pm, err := ParseManifest(mb, epoch)
	if err != nil {
		return 0, err
	}
	m := *pm
	if c, err := Canonical(m); err != nil || !bytes.Equal(c, mb) {
		return 0, errors.New("manifest.json: not canonical")
	}
	byName := map[string]ManifestFile{}
	for _, f := range m.Files {
		b, err := read(f.Name)
		if err != nil {
			return 0, err
		}
		if int64(len(b)) != f.Size || sum(b) != f.SHA256 {
			return 0, fmt.Errorf("%s: size or SHA-256 differs from the manifest", f.Name)
		}
		byName[f.Name] = f
		if f.Form == FormEntries {
			if _, err := strictjson.Parse(b); err != nil {
				return 0, fmt.Errorf("%s: %w", f.Name, err)
			}
		}
		if f.Form == FormText {
			if _, _, err := ParseText(b); err != nil {
				return 0, fmt.Errorf("%s: %w", f.Name, err)
			}
		}
	}
	n := 0
	for _, f := range m.Files {
		if f.Form != FormSRS {
			continue
		}
		tag := f.Name[:len(f.Name)-len(ExtSRS)]
		if _, ok := byName[tag+ExtText]; !ok {
			return 0, fmt.Errorf("%s: no %s beside it", f.Name, tag+ExtText)
		}
		if f.SRSVersion != SRSVersion {
			return 0, fmt.Errorf("%s: srs_version %d, want %d", f.Name, f.SRSVersion, SRSVersion)
		}
		s, _ := read(f.Name)
		t, _ := read(tag + ExtText)
		if err := CheckSRS(s, t); err != nil {
			return 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		n++
	}
	return n, nil
}
