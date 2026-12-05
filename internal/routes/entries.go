package routes

import (
	"errors"
	"fmt"

	"github.com/arngory/niko-routes/internal/strictjson"
)

// ParseEntries checks <tag>.entries.json under FORMAT.md §4: strict JSON,
// an array of objects; in each, every array of §6's table present (they
// are "always"), id, name and package strings with id and package not
// empty, cert_sha256 a non-empty array of 64 lower-case hex. Unknown keys
// of valid grammar are ignored, as everywhere. It bounds no count or
// length beyond the file's 32 MiB: those are the builder's (§6).
func ParseEntries(b []byte) error {
	v, err := strictjson.Parse(b)
	if err != nil {
		return err
	}
	recs, ok := v.([]any)
	if !ok {
		return errors.New("not an array")
	}
	strs := func(f *fields, k string) []string {
		var out []string
		for i, x := range f.arr(k) {
			s, ok := x.(string)
			if !ok {
				f.fail("%s[%d] is not a string", k, i)
				return nil
			}
			out = append(out, s)
		}
		return out
	}
	for i, x := range recs {
		o, ok := x.(strictjson.Object)
		if !ok {
			return fmt.Errorf("[%d] is not an object", i)
		}
		f := &fields{o: o, at: fmt.Sprintf("[%d]", i)}
		id, _ := f.str("id", true)
		f.str("name", true)
		for _, k := range []string{"cdn", "cidr", "cname", "suffixes", "windows"} {
			strs(f, k)
		}
		android := f.arr("android")
		if f.err != nil {
			return f.err
		}
		if id == "" {
			return fmt.Errorf("%s: id is empty", f.at)
		}
		for j, y := range android {
			ao, ok := y.(strictjson.Object)
			if !ok {
				return fmt.Errorf("%s: android[%d] is not an object", f.at, j)
			}
			af := &fields{o: ao, at: fmt.Sprintf("%s: android[%d]", f.at, j)}
			pkg, _ := af.str("package", true)
			certs := strs(af, "cert_sha256")
			if af.err != nil {
				return af.err
			}
			if pkg == "" {
				return fmt.Errorf("%s: package is empty", af.at)
			}
			if len(certs) == 0 {
				return fmt.Errorf("%s: cert_sha256 is empty", af.at)
			}
			for _, c := range certs {
				if !reHex64.MatchString(c) {
					return fmt.Errorf("%s: cert_sha256 %q is not 64 lower-case hex", af.at, c)
				}
			}
		}
	}
	return nil
}
