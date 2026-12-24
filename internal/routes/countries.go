package routes

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"go4.org/netipx"
)

// MakeCountries computes data/countries/<cc>.txt for each of ccs (rules-v1
// §2.4): the addresses that both nro, the RIRs' joint delegated statistics
// (nro-delegated-stats), and lite, IPinfo Lite's CSV, give to the country.
// The ranges of cdn/, the networks of country_exclude_asn and the reserved
// ranges of routes.yaml are taken out.
// Only the intersection: a foreign address taken for the country's own would
// open a relay abroad, one left out only sends a connection by the node.
func (r *Repo) MakeCountries(nro, lite io.Reader, ccs []string) (map[string][]byte, error) {
	for _, cc := range ccs {
		if !reCountry.MatchString(cc) {
			return nil, fmt.Errorf("country %q: want two lower-case letters", cc)
		}
	}
	rir, err := nroRanges(nro, ccs)
	if err != nil {
		return nil, fmt.Errorf("the delegated statistics: %w", err)
	}
	seen, err := liteRanges(lite, ccs, r.Config.CountryExcludeASN)
	if err != nil {
		return nil, fmt.Errorf("IPinfo Lite: %w", err)
	}
	var out netipx.IPSetBuilder
	for _, c := range r.CDNs {
		for _, p := range c.CIDR {
			x, err := canonPrefix(p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Path, err)
			}
			out.AddPrefix(x)
		}
	}
	for _, p := range r.Config.Reserved {
		x, err := canonPrefix(p)
		if err != nil {
			return nil, fmt.Errorf("routes.yaml: reserved: %w", err)
		}
		out.AddPrefix(x)
	}
	taken, err := out.IPSet()
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, cc := range ccs {
		a, err := rir[cc].IPSet()
		if err != nil {
			return nil, err
		}
		b := *seen[cc]
		b.Intersect(a)
		b.RemoveSet(taken)
		s, err := b.IPSet()
		if err != nil {
			return nil, err
		}
		if len(s.Prefixes()) == 0 {
			return nil, fmt.Errorf("country %s: no address both sources give it", cc)
		}
		files[cc] = FormatText(nil, collapse(s.Prefixes()))
	}
	return files, nil
}

// nroRanges reads lines registry|cc|type|start|value|date|status|…: value is
// a count of addresses for ipv4, a prefix length for ipv6.
func nroRanges(f io.Reader, ccs []string) (map[string]*netipx.IPSetBuilder, error) {
	out := builders(ccs)
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		p := strings.Split(sc.Text(), "|")
		if len(p) < 7 || p[2] != "ipv4" && p[2] != "ipv6" || p[6] != "allocated" && p[6] != "assigned" {
			continue
		}
		n++
		b := out[strings.ToLower(p[1])]
		if b == nil {
			continue
		}
		start, err := netip.ParseAddr(p[3])
		if err != nil || start.Is4() != (p[2] == "ipv4") {
			return nil, fmt.Errorf("line %q: not an address of its type", sc.Text())
		}
		v, err := strconv.ParseUint(p[4], 10, 32)
		if err != nil || v == 0 {
			return nil, fmt.Errorf("line %q: a bad value", sc.Text())
		}
		if p[2] == "ipv6" {
			x, err := start.Prefix(int(v))
			if err != nil || x.Addr() != start {
				return nil, fmt.Errorf("line %q: not a prefix", sc.Text())
			}
			b.AddPrefix(x)
			continue
		}
		s4 := start.As4()
		first := uint64(s4[0])<<24 | uint64(s4[1])<<16 | uint64(s4[2])<<8 | uint64(s4[3])
		last := first + v - 1
		if last > 1<<32-1 {
			return nil, fmt.Errorf("line %q: past the last address", sc.Text())
		}
		b.AddRange(netipx.IPRangeFrom(start, netip.AddrFrom4([4]byte{byte(last >> 24), byte(last >> 16), byte(last >> 8), byte(last)})))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if n < minSourceLines {
		return nil, fmt.Errorf("%d delegations only: cut short?", n)
	}
	return out, nil
}

// minSourceLines is far below what either source holds (hundreds of
// thousands): fewer is a download cut short, not a world with fewer networks.
var minSourceLines = 100_000

// liteRanges reads ipinfo_lite.csv: network, an address or a prefix,
// country_code and asn by the header. The networks of the AS numbers in
// exclude are left out.
func liteRanges(f io.Reader, ccs []string, exclude []uint32) (map[string]*netipx.IPSetBuilder, error) {
	out := builders(ccs)
	c := csv.NewReader(f)
	c.ReuseRecord = true
	head, err := c.Read()
	if err != nil {
		return nil, err
	}
	net, code, asn := slices.Index(head, "network"), slices.Index(head, "country_code"), slices.Index(head, "asn")
	if net < 0 || code < 0 || asn < 0 {
		return nil, errors.New("no network, country_code or asn column")
	}
	skip := map[string]bool{}
	for _, a := range exclude {
		skip[fmt.Sprintf("AS%d", a)] = true
	}
	n := 0
	for {
		row, err := c.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		n++
		b := out[strings.ToLower(row[code])]
		if b == nil || skip[row[asn]] {
			continue
		}
		if a, err := netip.ParseAddr(row[net]); err == nil {
			b.Add(a)
			continue
		}
		p, err := netip.ParsePrefix(row[net])
		if err != nil {
			return nil, fmt.Errorf("network %q: %w", row[net], err)
		}
		b.AddPrefix(p.Masked())
	}
	if n < minSourceLines {
		return nil, fmt.Errorf("%d networks only: cut short?", n)
	}
	return out, nil
}

func builders(ccs []string) map[string]*netipx.IPSetBuilder {
	out := map[string]*netipx.IPSetBuilder{}
	for _, cc := range ccs {
		out[cc] = &netipx.IPSetBuilder{}
	}
	return out
}

// CountryChange compares a country's text of before with the new one: the
// share of the old set's addresses, IPv4 and IPv6 apart, that came
// or went, the larger of the two. Above MaxCountryChange a person says why
// (rules-v1 §2.4).
func CountryChange(before, after []byte) (float64, error) {
	var sets [2]*netipx.IPSet
	for i, b := range [][]byte{before, after} {
		_, cidrs, err := ParseText(b)
		if err != nil {
			return 0, err
		}
		var sb netipx.IPSetBuilder
		for _, c := range cidrs {
			sb.AddPrefix(netip.MustParsePrefix(c))
		}
		if sets[i], err = sb.IPSet(); err != nil {
			return 0, err
		}
	}
	var diff netipx.IPSetBuilder
	diff.AddSet(sets[0])
	diff.RemoveSet(sets[1])
	var came netipx.IPSetBuilder
	came.AddSet(sets[1])
	came.RemoveSet(sets[0])
	gone, err := diff.IPSet()
	if err != nil {
		return 0, err
	}
	fresh, err := came.IPSet()
	if err != nil {
		return 0, err
	}
	share := 0.0
	for _, v4 := range []bool{true, false} {
		old := count(sets[0], v4)
		moved := new(big.Int).Add(count(gone, v4), count(fresh, v4))
		if old.Sign() == 0 {
			if moved.Sign() != 0 {
				share = 1
			}
			continue
		}
		x, _ := new(big.Rat).SetFrac(moved, old).Float64()
		share = max(share, x)
	}
	return share, nil
}

// MaxCountryChange is the change of a country set that needs a person's word.
const MaxCountryChange = 0.05

// count is the addresses of one family in s.
func count(s *netipx.IPSet, v4 bool) *big.Int {
	n := new(big.Int)
	for _, p := range s.Prefixes() {
		if p.Addr().Is4() == v4 {
			n.Add(n, new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
		}
	}
	return n
}
