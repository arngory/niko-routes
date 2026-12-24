# Format of the signed lists (rules-v1)

The schema the readers code against: the Niko client, the raycontrol node and its relays. It follows raycontrol's
`docs/spec/rules-v1.md` (§2.3, §2.6, §3), which is still a draft; where the two differ, this file says what the
builder does, and the spec is being brought in line. The vectors in [`testdata/vectors/`](../testdata/vectors) are
built and signed exactly as written here; a reader's tests should pass on `basic` and refuse every file of `refuse`.

## 1. Where the files are

| What | Where |
|---|---|
| a version | the commit of the tag `m<epoch>.<version>` (`m1.1042`); at the root of that commit: `manifest.json`, its signatures and every file the manifest lists, under its `name` |
| a file of a version | `https://raw.githubusercontent.com/arngory/niko-routes/<commit SHA>/<name>` |
| the current timestamp | branch `timestamp-e<epoch>`, one per epoch, root: `https://raw.githubusercontent.com/arngory/niko-routes/timestamp-e1/timestamp.json` and `timestamp.json.minisig` |
| the list of versions | `refs/tags/m*` over git smart-HTTP: `https://github.com/arngory/niko-routes/info/refs?service=git-upload-pack`, or protocol v2 `ls-refs` with `ref-prefix refs/tags/m<epoch>.` |

- Read only `refs/tags/m<E>.<N>`, never a branch of that name. For an annotated tag take the commit from the peeled
  `^{}` line. Fetch by the commit SHA, never by the tag name.
- `E` and `N` are decimal without leading zeros, each at most 2^53. The tag name must equal
  `"m" + manifest.epoch + "." + manifest.version` byte for byte; otherwise the tag is false.
- Look only at tags of your own epoch. Read at most 2 MiB of the ref advertisement; a longer one means the tag check
  did not complete.
- Per check, fetch the manifests of at most the **4 highest tags above your accepted version**, and **always** the
  manifest of the version the timestamp names. Versions need not be consecutive.
- A tag of your epoch above the version the timestamp names whose manifest verifies is an alarm (the CI that signs
  freshness keeps an old version alive) and is installed (§9 step 6). A false tag (no manifest that verifies, or a name
  that is not its manifest's) is an alarm too, but never hides a real version.
- The alarm is the result of the **last completed** check. A false tag stops counting once a real version above its
  number is accepted, or once the owner deletes it.
- The release signs and pushes a timestamp for a new version in the same run, right after its tag, so the newest
  version is always the one the timestamp names.

## 2. Signatures: minisign, prehashed only

Signatures are [minisign](https://jedisct1.github.io/minisign/) signatures in the **prehashed** form only: signature
algorithm `ED`, Ed25519 over the BLAKE2b-512 of the file. That is what the minisign CLI writes by default (0.10 and
later) and what the releases of raycontrol and Niko carry. **A reader refuses the legacy form** (`Ed`, Ed25519 over
the file itself), so there is one way to make a signature, not two.

A `.minisig` file is four lines, each ending in LF:

```
untrusted comment: <anything; ignored>
base64( "ED" ‖ key number (8 bytes) ‖ Ed25519 signature of BLAKE2b-512(file) (64 bytes) )
trusted comment: <trusted comment>
base64( Ed25519 signature of ( the 64-byte signature above ‖ trusted comment bytes ) )
```

A signature holds when: the algorithm is `ED`; the key number equals the public key's; the first signature verifies
over BLAKE2b-512 of the **exact bytes of the file as fetched** (nothing re-serialised, nothing trimmed); the global
signature verifies over the signature bytes followed by the trusted comment (the text after `trusted comment: `, up
to the LF, without it); and the trusted comment is exactly the one below.

| File | Signature file | Signed by | Trusted comment, exactly |
|---|---|---|---|
| `manifest.json` | `manifest.json.<key ID>.minisig`, one per lists key | the lists key(s) | `niko-routes manifest m<epoch>.<version>` (the tag name) |
| `timestamp.json` | `timestamp.json.minisig` | a freshness key of that manifest's `freshness_keys` | `niko-routes timestamp m<epoch>.<version> <signed>` |

- `<epoch>`, `<version>` and `<signed>` are the decimal values of the file's own `epoch`, `version` (in
  `timestamp.json`: `manifest.version`) and `signed`, without leading zeros.
- The key ID is the key number read as a little-endian 64-bit integer, in 16 upper-case hex digits, as minisign
  prints it (`352369B3BF839B6E`). A reader looks for `manifest.json.<key ID>.minisig` for each key ID it trusts, and
  for nothing else; the manifest is accepted if any one verifies. This holds from version 1, so a second lists key
  later adds a file and breaks no reader.
- `manifest.json.minisig` is also published, a byte copy of the first key's signature, for a person checking by hand
  with the minisign CLI. **No reader depends on it.**
- **A second signature, ML-DSA-65** (hybrid-sig-v1, step 1): `manifest.json.<ML-DSA key ID>.mldsa65`, over the same
  bytes and the same trusted comment. The ID is 16 lower-case hex digits, the first 8 bytes of the SHA-256 of the raw
  public key (`keys/lists.mldsa65.pub`, base64; epoch 1: `78357a365ef136d1`). A reader that pins no such key does not look for the file. One that
  does refuses a file that does not hold, and in step 1 still takes a version without the file: those before it have
  none. `timestamp.json` has no second signature. The vectors below do not carry one: hybrid-sig-v1 has its own.
- A public key is `base64("Ed" ‖ key number ‖ Ed25519 public key)` (42 bytes, 56 characters, starting `RW`), the
  second line of a `.pub` file. Keys of epoch 1 (`keys/`): lists `352369B3BF839B6E`, freshness `062B6A45D2714A34`. The
  lists keys are built into the readers; the freshness keys a reader takes only from the signed manifest.

## 3. Canonical JSON (how the builder writes)

Every JSON file the builder writes (`manifest.json`, `timestamp.json`, `<tag>.entries.json`) is canonical:

- object keys sorted bytewise, as in the tables below;
- no whitespace anywhere, and **no newline at the end**;
- integers in decimal, no sign, no leading zeros, no fraction, no exponent; no floats anywhere;
- strings in UTF-8; only `"`, `\` and control characters are escaped (`\"`, `\\`, `\n`, `\u00XX`); record names may
  not hold control characters, U+2028 or U+2029;
- string arrays sorted bytewise, without repeats; arrays of objects sorted by the key named below;
- an empty array is `[]`, never `null` and never left out (where the tables say "always").

**Readers never re-serialise to check anything**: signatures and hashes are over the bytes as fetched. Canonical form
makes the build reproducible; what a reader enforces is §4.

## 4. What a reader must refuse

So that two readers never take different values from the same signed bytes. `internal/strictjson/strictjson.go` does
the first group, depends on the standard library only, and may be copied verbatim; `internal/routes/verify.go`
(`ParseManifest`, `ParseTimestamp`) and `internal/routes/entries.go` (`ParseEntries`) do the rest. Every case below
has a file in `testdata/vectors/refuse` (§10).

A reader refuses a file if any of these holds. Which one it reports, and in which order it checks them (the epoch
before the trusted comment or after), is its own: this format fixes none.

**Any JSON file of a version** (`manifest.json`, `timestamp.json`, `<tag>.entries.json`): the whole file is refused on

- invalid UTF-8; a byte-order mark; **any byte after the top-level value** (a final newline included);
- a duplicate key in any object;
- a key, after unescaping, not matching `[a-z][a-z0-9_]*`;
- a number not matching `0|[1-9][0-9]*` (no sign, fraction or exponent), or above 2^53;
- a `\u` escape that is a lone surrogate; nesting deeper than 32 arrays and objects;
- anything that is not JSON (RFC 8259). JSON's whitespace between tokens and before the value is taken.

**`manifest.json` and `timestamp.json`**: the whole file is refused on

- a known key that is `null` or of the wrong type, or a required key missing (the tables in §5 say which);
- `v` ≠ 1; `epoch` ≠ the reader's built-in epoch;
- in `manifest.json`: `version` < 1; empty `freshness_keys`, or an entry that is not a minisign public key (§2);
  a file whose `sha256` is not 64 lower-case hex, whose `country` is not `[a-z]{2}`, whose `name` is not
  `<tag>` + one of the three suffixes (§6), whose `name` does not end in **its own form's** suffix (`ads.txt` with
  `form: srs`), whose `size` is above 32 MiB, or whose `name` repeats another's; a file of `kind: cdn` with a `form`
  other than `text` or with a `country`; a file of `form: srs` without `srs_version` or with one outside 1…255, or
  another form with one;
- in `timestamp.json`: `manifest.version` < 1, `manifest.sha256` not 64 lower-case hex, `signed` < 1,
  `expires` ≠ `signed` + 1209600 (exactly 14 days), `expires` > 2^53;
- a trusted comment other than §2's.

**`<tag>.entries.json`** (§6's table): the whole file is refused on

- a top-level value that is not an array, or an element that is not an object;
- any array the table marks "always" missing, `null` or not an array; an element of `cdn`, `cidr`, `cname`,
  `suffixes`, `windows` or `cert_sha256` that is not a string;
- `id` or `name` missing or not a string; `id` empty;
- in `android`: an element that is not an object; `package` missing, not a string or empty; `cert_sha256` missing,
  empty, or with an element that is not 64 lower-case hex.

A reader bounds no count or length in it beyond the file's 32 MiB (§7); the builder's bounds are in §6.

Unknown keys of valid grammar are ignored, at every level. A file entry with an unknown `kind` or `form`, or whose
tag is longer than 128 bytes (§6), with valid known keys, is skipped; the manifest stays valid.

## 5. `manifest.json` and `timestamp.json`

```json
{"epoch":1,"files":[{"country":"ru","form":"srs","kind":"inside-only","license":"CC0-1.0","name":"ru-inside-only.srs","sha256":"…","size":41234,"srs_version":5}],"freshness_keys":["RWQ0SnHSRWorBsIT6VTgSFEq3Hw9uTibv2o6tImCKkVihJRuQIL4AvDR"],"issued":1767225600,"v":1,"version":1042}
```

| `manifest.json` key | Type | Meaning |
|---|---|---|
| `epoch` | number, required | epoch of the lists keys; must equal the reader's. **Production epochs are ≥ 1. Epoch 0 is the test vectors'** |
| `files` | array of objects, required, sorted by `name` | the files of this version |
| `freshness_keys` | array of strings, required, non-empty | minisign public keys (`RW…`) that may sign `timestamp.json` for this version |
| `issued` | number, required | build time, unix seconds (the commit time of the build); for display only |
| `v` | number, required | 1 |
| `version` | number, required, 1 … 2^53 | grows by release within an epoch |

| `files[]` key | Type | Meaning |
|---|---|---|
| `country` | string, optional | `[a-z]{2}`, ISO 3166-1 alpha-2; absent: the set is bound to no country. Never with `kind: cdn` |
| `form` | string, required | `srs` (client) \| `text` (node, relay) \| `entries` (records) |
| `kind` | string, required | `inside-only` \| `blocked` \| `ads` \| `country` \| `cdn` |
| `license` | string, required | SPDX id of the file's data |
| `name` | string, required | `<tag>.srs`, `<tag>.txt` or `<tag>.entries.json` (§6) |
| `sha256` | string, required | SHA-256 of the file, 64 lower-case hex |
| `size` | number, required | bytes, at most 32 MiB |
| `srs_version` | number, required with `form: srs`, absent otherwise | sing-box rule-set format version (5). A client does not load a file newer than its core |

No set, nftables rule or client rule is built from `kind: cdn` files; only the relay's check of its own resolution
reads them (rules-v1 §2.3).

```json
{"epoch":1,"expires":1768435200,"manifest":{"sha256":"…","version":1042},"signed":1767225600,"v":1}
```

| `timestamp.json` key | Type | Meaning |
|---|---|---|
| `epoch` | number, required | must equal the reader's |
| `expires` | number, required | exactly `signed` + 1209600 (14 days) |
| `manifest` | object, required | `sha256` (string, 64 lower-case hex, of the manifest's bytes) and `version` (number, ≥ 1), both required |
| `signed` | number, required, ≥ 1 | signing time, unix seconds |
| `v` | number, required | 1 |

It has no number of its own: freshness is ordered by the manifest's version, and of signatures of one manifest the
one with the later `signed` counts (equally the greater `expires`: the two differ by a constant). It is signed daily by a scheduled job, and by the release right after a new
tag.

## 6. Tags and the three forms

A tag is `[a-z0-9-]` with dots inside, never ending in `.entries`, `.srs` or `.txt`; a file name is a tag plus
exactly one of `.srs`, `.txt`, `.entries.json`. The builder makes no tag longer than **64 bytes** (`routes-build
check` refuses a record or a CDN provider whose tag would be: `<cc>.<id>`, `global.<id>`, `cdn-<id>`); a reader takes
tags of up to **128 bytes** and skips a file with a longer one, as one of an unknown kind (§4). Niko reads a tag in
the subscription's `rules` field up to 128 bytes too, and leaves out an element with a longer one. A file's name is
its tag and its form's suffix, so a name is at most 64 + 13 bytes from the builder (`.entries.json` is the longest
suffix) and at most 128 + 13 for a reader.

| Tag | What | Forms | Licence |
|---|---|---|---|
| `<cc>-<kind>` (`ru-blocked`) | every record of a country and kind | srs, text, entries | the records' (`routes.yaml`), `CC-BY-4.0` if a record's subnets come from RouteViews |
| `<kind>` (`ads`) | the records of `apps/global/`, bound to no country | srs, text, entries | as above |
| `<cc>.<id>` (`ru.signal`) | one record, `apps/<cc>/<id>.yaml` | srs, text, entries | as above |
| `global.<id>` | one record of `apps/global/` | srs, text, entries | as above |
| `country-<cc>` | the country's addresses (rules-v1 §2.4) | srs, text | `CC-BY-SA-4.0` (IPinfo Lite) |
| `cdn-<provider>` | a CDN provider's ranges | text only | the provider record's |

**Text, `<tag>.txt`**: lines `suffix:<domain>` and `cidr:<prefix>`, sorted bytewise (so `cidr:` lines come first),
no repeats, UTF-8, each line ending in LF (the last too), no empty lines, no comments; an empty set is an empty
file. Domains are lower-case ASCII, IDNs as A-labels (`xn--…`), at least two labels, no trailing dot, at most 253
bytes. Prefixes are canonical (host bits zero, `netip.Prefix.Masked`) and **collapsed**: the fewest prefixes that
cover the set, as the `.srs` keeps them. Parsing is strict: an unknown line, an empty line, a non-canonical name or
prefix, lines out of order or repeated, no final LF — the whole file is refused. A suffix matches the name itself and
every name under it on a label boundary (`suffix:bank.example` matches `bank.example` and `a.bank.example`, not
`evilbank.example`); strip one trailing dot from the name before matching; a non-ASCII name matches nothing.

**`.srs`**: a sing-box rule set, format version 5, written by `common/srs` of the Niko fork of sing-box. It holds
**exactly one headless rule** of the default type, with `domain_suffix` = the text's suffixes and `ip_cidr` = its
prefixes (no rule for an empty set), and nothing else: **no `package_name`**, since the client tags an app only when
its signing certificate matches `entries.json`. A reader may refuse a `.srs` that holds anything else (two rules, a
logical rule, other matchers): a rule of subnets alone beside a rule of names would, in a client's DNS rule, take
every name. CI reads every `.srs` back with the same package and requires exactly the text's set in one such rule
(`CheckSRS`).

`srs_version` in the manifest is the file's rule-set format version, 1…255 (the builder writes 5). A reader whose core
cannot load that version skips the set: it is not available to that reader, as a set of an unknown form is not; the
manifest stays valid.

**Records, `<tag>.entries.json`**: an array of objects sorted by `id`, one per record of the set:

| Key | Type | Meaning |
|---|---|---|
| `android` | array of `{"cert_sha256": [hex64…], "package": string}`, sorted by `package`, always | the packages; `cert_sha256` lists the signing certificates' SHA-256 (the lineage after rotation), sorted, non-empty |
| `cdn` | array of strings, always | the CDN providers the record names; their ranges are `cdn-<provider>.txt` |
| `cidr` | array of strings, always | the record's subnets with its AS numbers expanded, canonical, collapsed |
| `cname` | array of strings, always | exact CNAME targets outside `suffixes` the record's names may point at; empty: none allowed (relay-entry-v1 §9.2) |
| `id` | string | the record's file name without `.yaml` |
| `name` | string | display name |
| `suffixes` | array of strings, always | domain suffixes, as in the text form |
| `windows` | array of strings, always | program file names (`ExampleBank.exe`); no signature check exists for them |

What a reader refuses in it is in §4. The builder's bounds, checked by `routes-build check`, so that no reader needs
its own: `id` is the record's file name, `[a-z0-9-]`, its tag at most 64 bytes; `name` at most 128 bytes, no control
characters; at most 64 `android` packages, each name at most 255 bytes with at most 16 `cert_sha256`; at most 64
`windows` programs, each at most 255 bytes; every suffix at most 253 bytes (the text form's).

## 7. Limits

`manifest.json` ≤ 1 MiB; any file ≤ 32 MiB; `timestamp.json` ≤ 4 KiB; a `.minisig` ≤ 4 KiB; the ref advertisement
≤ 2 MiB (§1). Read no further than the limit (or than the manifest's `size`) and refuse what is longer.

## 8. Versions and epochs

- The accepted version only grows, and it is kept **per epoch**. A manifest or timestamp whose `epoch` is not the
  reader's built-in epoch is refused; a reader built for a new epoch starts again from zero and reads the branch
  `timestamp-e<its epoch>`.
- A manifest with the accepted `version` but another SHA-256 is refused and is an event: one version, one manifest.
- **Epoch 0 belongs to the test vectors.** Production builds of the readers use an epoch ≥ 1 (now 1) and refuse every
  other; the builder refuses to build a release with epoch 0. A vector therefore cannot verify in a release build,
  even if its throwaway key leaked into one.

## 9. Verification order (rules-v1 §3.5)

1. Read `timestamp.json` without trust, to learn which manifest it names.
2. Fetch that manifest. Verify `manifest.json.<key ID>.minisig` under a built-in lists key (§2), decode it under §4,
   check the trusted comment, `epoch` = built-in, `version` not below the version accepted in this epoch.
3. Verify `timestamp.json.minisig` under a key of **this manifest's** `freshness_keys`, decode it under §4, check the
   trusted comment.
4. `timestamp.manifest.sha256` = SHA-256 of the manifest's bytes; `timestamp.manifest.version` = its `version`.
5. Every file used: SHA-256 and size as in the manifest, before anything parses it.
6. Install the manifest (version not below the accepted one), whatever the clock says. A reader moves to a version's
   files all together, never to some files of one version and some of another.
7. Freshness, apart from the manifest, from the timestamp's signatures: `signed` more than 2 days ahead of the
   reader's reference time leaves it unconfirmed; a confirmed signature of an older manifest never extends a newer
   one's freshness; of one manifest's confirmed signatures the one with the later `signed` counts (equally the greater
   `expires`: the two differ by a constant). The reference
   time and the pending state are the reader's (rules-v1 §3.5 step 7, §7.3).

A check against GitHub counts as done only when, in one cycle, the timestamp verified and the tag list was read whole
(§1); anything less is a failed check.

## 10. Test vectors

`testdata/vectors/basic/`:

| Path | What |
|---|---|
| `input/` | a repository tree: `routes.yaml`, `apps/<cc>/<id>.yaml`, `apps/global/<id>.yaml`, `cdn/<provider>.yaml`, `data/asn-prefixes.txt`, `data/countries/<cc>.txt`; documentation names and addresses only |
| `keys/TEST-ONLY-lists.key`, `.pub` | the throwaway lists key (minisign, no password), key ID `2B1864395E91D0CF`. **Test only**: never in `keys/`, never trusted by a build |
| `keys/TEST-ONLY-freshness.key`, `.pub` | the throwaway freshness key, key ID `E673646E3FEB25B0`; its public key is the manifest's `freshness_keys` |
| `expected/` | every file of the version: the sets, `manifest.json`, `manifest.json.2B1864395E91D0CF.minisig` and its copy `manifest.json.minisig`, `timestamp.json` and `timestamp.json.minisig` |

Fixed parameters: `epoch` 0, `version` 1 (tag `m0.1`), `issued` 1767225600, `signed` 1767225600, `expires`
1768435200. A reader's test: trust `keys/TEST-ONLY-lists.pub` in epoch 0, verify `expected/` in the order of §9 (step
7 with a reference time between `signed` and `expires`), and check that epoch 1, or the production key
`keys/lists.pub`, makes it fail.

`testdata/vectors/refuse/`: files a reader must refuse, one or more for each rule of §4, each with a one-line reason
in `README`. `manifest-*` are manifests signed with the TEST-ONLY lists key; `timestamp-*` are timestamps signed with
the TEST-ONLY freshness key that name `basic/expected/manifest.json`; each has its signature `<name>.json.minisig`.
Every signature is valid except that of `manifest-legacy-signature`, which is in the legacy form, so each refusal is
by its rule. `entries-*` are `<tag>.entries.json` files, unsigned (a reader takes one by the hash its manifest
names). The test holds this repository's reader to the reason of each.

`go test ./internal/routes -run TestVector` rebuilds both and compares byte for byte; `-update` rewrites them.

## 11. Attribution

Subnets expanded from AS numbers carry RouteViews data, CC BY 4.0: "This product utilizes data provided by
RouteViews (www.routeviews.org)". Country sets carry IPinfo Lite data, CC BY-SA 4.0: "IP address data is powered by
IPinfo", modified (intersected with the RIR delegations, ranges removed). A product that ships these files shows the
attribution (rules-v1 §2.5).
