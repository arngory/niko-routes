// Command routes-build checks the records of niko-routes and builds a version
// of the lists from them (rules-v1 §2.2, §2.3, §3.1; docs/FORMAT.md).
//
//	routes-build check    [-root .] [-changed FILE] [-superapp-reviewed]
//	routes-build build    [-root .] -out DIR -epoch E -version N -issued UNIX [-freshness FILE,…]
//	routes-build readback -dir DIR
//	routes-build countries [-root .] -nro FILE -ipinfo FILE.csv.gz -cc CC,CC… [-reviewed]
//	routes-build verify   -dir DIR -epoch E [-min-version N] -lists-pub FILE[,FILE…]
//
// build writes nothing outside DIR, needs DIR absent or empty, reads every
// .srs back and checks the result like a reader before it returns. Signing
// is not here: the release signs manifest.json with the minisign CLI
// (.github/workflows/release.yml), then runs verify.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/arngory/niko-routes/internal/minisign"
	"github.com/arngory/niko-routes/internal/routes"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "check":
		err = check(os.Args[2:])
	case "build":
		err = build(os.Args[2:])
	case "readback":
		err = readback(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "countries":
		err = countries(os.Args[2:])
	case "country-change":
		err = countryChange(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "routes-build:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: routes-build check|build|readback|verify|countries|country-change [flags]")
	os.Exit(2)
}

// countries writes data/countries/<cc>.txt anew from the two sources
// (rules-v1 §2.4), downloaded by hand: the RIRs'
// https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats
// and IPinfo Lite's CSV, which needs an account's token. A set that changed
// by more than 5 % of its addresses is refused without -reviewed; the pull
// request says why it did.
func countries(args []string) error {
	fs := flag.NewFlagSet("countries", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	nro := fs.String("nro", "", "nro-delegated-stats")
	lite := fs.String("ipinfo", "", "ipinfo_lite.csv.gz")
	ccs := fs.String("cc", "", "countries, comma-separated")
	reviewed := fs.String("reviewed", "", "countries a person looked at, comma-separated: a change above 5 % is taken")
	fs.Parse(args)
	if *nro == "" || *lite == "" || *ccs == "" {
		return errors.New("countries needs -nro, -ipinfo and -cc")
	}
	r, err := routes.Load(*root)
	if err != nil {
		return err
	}
	nf, err := os.Open(*nro)
	if err != nil {
		return err
	}
	defer nf.Close()
	lf, err := os.Open(*lite)
	if err != nil {
		return err
	}
	defer lf.Close()
	z, err := gzip.NewReader(lf)
	if err != nil {
		return err
	}
	files, err := r.MakeCountries(nf, z, strings.Split(*ccs, ","))
	if err != nil {
		return err
	}
	dir := filepath.Join(*root, "data", "countries")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// All are compared before one is written.
	before := map[string][]byte{}
	for cc := range files {
		b, err := os.ReadFile(filepath.Join(dir, cc+".txt"))
		if err == nil {
			before[cc] = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	looked := strings.Split(*reviewed, ",")
	notes, err := routes.CheckCountryChanges(before, files, func(cc string) bool { return slices.Contains(looked, cc) })
	if err != nil {
		return fmt.Errorf("nothing written:\n%w", err)
	}
	for _, cc := range slices.Sorted(maps.Keys(files)) {
		p := filepath.Join(dir, cc+".txt")
		if err := os.WriteFile(p+".new", files[cc], 0o644); err != nil {
			return err
		}
		if err := os.Rename(p+".new", p); err != nil {
			return err
		}
		fmt.Printf("%s: %d prefixes, %d bytes\n", p, bytes.Count(files[cc], []byte("\n")), len(files[cc]))
	}
	fmt.Println(strings.Join(notes, "\n"))
	return nil
}

// countryChange is CI's half of rules-v1 §2.4: the sets of a pull request
// against those of its base.
func countryChange(args []string) error {
	fs := flag.NewFlagSet("country-change", flag.ExitOnError)
	before := fs.String("before", "", "data/countries of the base")
	after := fs.String("after", "data/countries", "data/countries now")
	reviewed := fs.Bool("reviewed", false, "the pull request carries the countries review label")
	fs.Parse(args)
	var sets [2]map[string][]byte
	for i, dir := range []string{*before, *after} {
		sets[i] = map[string][]byte{}
		files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
		if err != nil || dir == "" {
			return errors.New("country-change needs -before and -after")
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			sets[i][strings.TrimSuffix(filepath.Base(f), ".txt")] = b
		}
	}
	notes, err := routes.CheckCountryChanges(sets[0], sets[1], func(string) bool { return *reviewed })
	fmt.Println(strings.Join(notes, "\n"))
	return err
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	changed := fs.String("changed", "", "file listing the paths a pull request changes, one per line")
	reviewed := fs.Bool("superapp-reviewed", false, "the pull request carries the superapp review label")
	fs.Parse(args)
	r, err := routes.Load(*root)
	if err != nil {
		return err
	}
	opt := routes.Options{SuperappReviewed: *reviewed}
	if *changed != "" {
		b, err := os.ReadFile(*changed)
		if err != nil {
			return err
		}
		opt.Changed = strings.Fields(string(b))
	}
	if err := routes.Validate(r, opt); err != nil {
		return fmt.Errorf("check failed:\n%w", err)
	}
	fmt.Printf("%d records, %d CDN providers: ok\n", len(r.Records), len(r.CDNs))
	return nil
}

func build(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	root := fs.String("root", ".", "repository root")
	out := fs.String("out", "", "output directory (absent or empty)")
	epoch := fs.Uint64("epoch", 1, "epoch of the lists keys, at least 1 (epoch 0 is the test vectors')")
	version := fs.Uint64("version", 0, "manifest version, 1..2^53")
	issued := fs.Int64("issued", -1, "build time, unix seconds (the commit's time, for a reproducible build)")
	fresh := fs.String("freshness", "keys/freshness.pub", "freshness public key files, comma-separated, relative to -root")
	fs.Parse(args)
	if *out == "" || *issued < 0 {
		return errors.New("build: -out and -issued are required")
	}
	if *epoch == 0 {
		// Epoch 0 is the test vectors' (docs/FORMAT.md §8): no reader
		// trusts it, and no release is built in it.
		return errors.New("build: epoch 0 is for the test vectors only")
	}
	r, err := routes.Load(*root)
	if err != nil {
		return err
	}
	if err := routes.Validate(r, routes.Options{}); err != nil {
		return fmt.Errorf("check failed:\n%w", err)
	}
	var keys []string
	for _, f := range strings.Split(*fresh, ",") {
		b, err := os.ReadFile(filepath.Join(*root, f))
		if err != nil {
			return err
		}
		k, err := minisign.ParsePublicKey(string(b))
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		keys = append(keys, k.String())
	}
	files, err := routes.Build(r, routes.Params{Epoch: *epoch, Version: *version, Issued: *issued, FreshnessKeys: keys})
	if err != nil {
		return err
	}
	if ents, err := os.ReadDir(*out); err == nil && len(ents) > 0 {
		return fmt.Errorf("build: %s is not empty", *out)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		if err := os.WriteFile(filepath.Join(*out, name), files[name], 0o644); err != nil {
			return err
		}
	}
	if err := readback([]string{"-dir", *out, "-epoch", fmt.Sprint(*epoch)}); err != nil {
		return err
	}
	fmt.Printf("%d files in %s\n", len(files), *out)
	return nil
}

func readback(args []string) error {
	fs := flag.NewFlagSet("readback", flag.ExitOnError)
	dir := fs.String("dir", "", "a built version")
	epoch := fs.Uint64("epoch", 1, "the version's epoch")
	fs.Parse(args)
	n, err := routes.CheckDir(func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(*dir, name)) }, *epoch)
	if err != nil {
		return err
	}
	fmt.Printf("read back %d .srs against their text form: equal\n", n)
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := fs.String("dir", "", "a signed version")
	epoch := fs.Uint64("epoch", 1, "this reader's epoch")
	minVersion := fs.Uint64("min-version", 0, "the version accepted before")
	pubs := fs.String("lists-pub", "keys/lists.pub", "lists public key files, comma-separated")
	fs.Parse(args)
	var keys []minisign.PublicKey
	for _, f := range strings.Split(*pubs, ",") {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		k, err := minisign.ParsePublicKey(string(b))
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		keys = append(keys, k)
	}
	v, err := routes.Verify(func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(*dir, name)) }, keys, *epoch, *minVersion)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	fmt.Fprintf(w, "manifest epoch %d version %d: %d files verified\n", v.Manifest.Epoch, v.Manifest.Version, len(v.Manifest.Files))
	if v.Timestamp != nil {
		fmt.Fprintf(w, "timestamp signed %d expires %d: verified\n", v.Timestamp.Signed, v.Timestamp.Expires)
	}
	return w.Flush()
}
