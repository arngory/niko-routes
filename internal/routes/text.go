package routes

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"
	"golang.org/x/net/idna"
)

// The text form of a set (rules-v1 §2.3): "suffix:<domain>" and
// "cidr:<prefix>" lines, sorted bytewise, no duplicates, each ending in LF,
// no empty lines, no comments.
const (
	prefixSuffix = "suffix:"
	prefixCIDR   = "cidr:"
)

// canonDomain checks that d is a name of a set as it must already be written
// in a record: lower-case ASCII, A-labels for IDNs, at least two labels, no
// trailing dot, no empty label, at most 253 bytes.
func canonDomain(d string) error {
	if d == "" || len(d) > 253 {
		return fmt.Errorf("domain %q: empty or longer than 253", d)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain %q: one label", d)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("domain %q: bad label %q", d, l)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("domain %q: only a-z, 0-9 and - (lower case, IDNs as A-labels)", d)
			}
		}
	}
	// An A-label must decode, and encode back to itself.
	if a, err := idna.Lookup.ToASCII(d); err != nil || a != d {
		return fmt.Errorf("domain %q: not a valid IDNA name", d)
	}
	return nil
}

// canonPrefix parses p and requires its canonical form: host bits zero, as
// netip.Prefix.Masked writes it.
func canonPrefix(p string) (netip.Prefix, error) {
	x, err := netip.ParsePrefix(p)
	if err != nil {
		return x, fmt.Errorf("prefix %q: %w", p, err)
	}
	if x.Addr().Zone() != "" || x.Addr().Is4In6() || x.Masked().String() != p {
		return x, fmt.Errorf("prefix %q: not canonical (want %s)", p, x.Masked())
	}
	return x, nil
}

// collapse merges prefixes into the fewest that cover the same addresses, as
// the .srs keeps them (netipx.IPSet), and returns them sorted bytewise as
// strings.
func collapse(prefixes []netip.Prefix) []string {
	var b netipx.IPSetBuilder
	for _, p := range prefixes {
		b.AddPrefix(p)
	}
	s, _ := b.IPSet()
	out := []string{}
	for _, p := range s.Prefixes() {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}

// FormatText writes the text form. suffixes and cidrs must already be
// canonical; they are sorted and deduplicated here.
func FormatText(suffixes, cidrs []string) []byte {
	lines := make([]string, 0, len(suffixes)+len(cidrs))
	for _, s := range suffixes {
		lines = append(lines, prefixSuffix+s)
	}
	for _, c := range cidrs {
		lines = append(lines, prefixCIDR+c)
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	var b bytes.Buffer
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// ParseText reads the text form strictly, as the node and the relay must: an
// unknown line prefix, an empty line, a non-canonical name or prefix, a line
// out of order or repeated, a missing final LF — the whole file is refused.
func ParseText(b []byte) (suffixes, cidrs []string, err error) {
	if len(b) == 0 {
		return nil, nil, nil
	}
	if b[len(b)-1] != '\n' {
		return nil, nil, errors.New("text: no LF at the end")
	}
	prev := ""
	for i, line := range strings.Split(string(b[:len(b)-1]), "\n") {
		if i > 0 && line <= prev {
			return nil, nil, fmt.Errorf("text line %d: out of order or repeated", i+1)
		}
		prev = line
		switch {
		case strings.HasPrefix(line, prefixSuffix):
			d := line[len(prefixSuffix):]
			if err := canonDomain(d); err != nil {
				return nil, nil, fmt.Errorf("text line %d: %w", i+1, err)
			}
			suffixes = append(suffixes, d)
		case strings.HasPrefix(line, prefixCIDR):
			p := line[len(prefixCIDR):]
			if _, err := canonPrefix(p); err != nil {
				return nil, nil, fmt.Errorf("text line %d: %w", i+1, err)
			}
			cidrs = append(cidrs, p)
		default:
			return nil, nil, fmt.Errorf("text line %d: unknown line", i+1)
		}
	}
	return suffixes, cidrs, nil
}
