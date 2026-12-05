# Format of the signed lists (rules-v1)

The schema the readers code against: the Niko client, the raycontrol node and its relays. It follows raycontrol's
`docs/spec/rules-v1.md` (§2.3, §2.6, §3), which is still a draft; where the two differ, this file says what the
builder does, and the spec is being brought in line. The vectors in [`testdata/vectors/`](../testdata/vectors) are
built and signed exactly as written here; a reader's tests should pass on them.

## 1. Where the files are

| What | Where |
|---|---|
| a version | the commit of the tag `m<epoch>.<version>` (`m1.1042`); at the root of that commit: `manifest.json`, its signature(s) and every file the manifest lists, under its `name` |
| a file of a version | `https://raw.githubusercontent.com/arngory/niko-routes/<commit SHA>/<name>` |
| the current timestamp | branch `timestamp`, root: `https://raw.githubusercontent.com/arngory/niko-routes/timestamp/timestamp.json` and `timestamp.json.minisig` |
| the list of versions | `refs/tags/m*` over git smart-HTTP: `https://github.com/arngory/niko-routes/info/refs?service=git-upload-pack` |

- Read only `refs/tags/m<E>.<N>`, never a branch of that name. For an annotated tag take the commit from the peeled
  `^{}` line. Fetch by the commit SHA, never by the tag name.
- `E` and `N` are decimal without leading zeros, each at most 2^53. The tag name must equal
  `"m" + manifest.epoch + "." + manifest.version` byte for byte; otherwise the tag is false (an alarm, not a version).
- Look only at tags of your own epoch, at or above the version you accepted. The newest version is the largest `N`
  whose manifest verifies; a false tag with a larger `N` raises an alarm but does not hide the real one.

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

| File | Signed by | Trusted comment, exactly |
|---|---|---|
| `manifest.json` | the lists key: `manifest.json.minisig`; with several lists keys, one `manifest.json.<key ID>.minisig` per key | `niko-routes manifest <version>` |
| `timestamp.json` | a freshness key listed in that manifest's `freshness_keys`: `timestamp.json.minisig` | `niko-routes timestamp <signed>` |

`<version>` and `<signed>` are the decimal values of the file's own `version` and `signed` fields, without leading
zeros. A public key is `base64("Ed" ‖ key number ‖ Ed25519 public key)` (42 bytes, 56 characters, starting `RW`),
the second line of a `.pub` file. The key ID is the key number read as a little-endian 64-bit integer and written in
16 upper-case hex digits, as minisign prints it (`352369B3BF839B6E`). With one lists key a reader looks for
`manifest.json.minisig`; with several, for `manifest.json.<key ID>.minisig` of each key it trusts, and accepts the
manifest if any one verifies.

Keys of epoch 1 (`keys/`): lists `352369B3BF839B6E`, freshness `062B6A45D2714A34`. The lists keys are built into
the readers; the freshness keys a reader takes only from the signed manifest.

## 3. Canonical JSON

Every JSON file the builder writes (`manifest.json`, `timestamp.json`, `<tag>.entries.json`) is canonical:

- object keys sorted bytewise (all keys are ASCII), each object's keys as in the tables below;
- no whitespace anywhere, and **no newline at the end**;
- integers in decimal, no sign, no leading zeros, no fraction, no exponent; no floats anywhere;
- strings in UTF-8; only `"`, `\` and control characters are escaped (`\"`, `\\`, `\n`, `\u00XX`); no other
  `\u` escapes; record names may not hold control characters, U+2028 or U+2029;
- string arrays sorted bytewise, without repeats; arrays of objects sorted by the key named below;
- an empty array is `[]`, never `null` and never left out (where the tables say "always").

This is a subset of RFC 8785 (JCS). **Readers never re-serialise to check anything**: signatures and hashes are
over the bytes as fetched. Canonical form is what makes a build reproducible, not what a reader verifies.

## 4. `manifest.json`

```json
{"epoch":1,"files":[{"country":"ru","form":"srs","kind":"inside-only","license":"CC0-1.0","name":"ru-inside-only.srs","sha256":"…","size":41234,"srs_version":5}],"freshness_keys":["RWQ0SnHSRWorBsIT6VTgSFEq3Hw9uTibv2o6tImCKkVihJRuQIL4AvDR"],"issued":1767225600,"v":1,"version":1042}
```

| Key | Type | Meaning |
|---|---|---|
| `epoch` | integer | epoch of the lists keys; must equal the reader's built-in epoch. **Production epochs are ≥ 1. Epoch 0 is the test vectors' and no production reader accepts it** |
| `files` | array of objects, sorted by `name`, always | the files of this version |
| `freshness_keys` | array of strings, always, non-empty | minisign public keys (`RW…`) that may sign `timestamp.json` for this version |
| `issued` | integer | build time, unix seconds (the commit time of the build, for reproducibility); for display only |
| `v` | integer | schema version, 1. Another value: refuse the manifest |
| `version` | integer, 1 … 2^53 | grows by release within an epoch |

`files[]`:

| Key | Type | Meaning |
|---|---|---|
| `country` | string, optional | ISO 3166-1 alpha-2, lower case; absent: the set is bound to no country. Never present for `kind: cdn` |
| `form` | string | `srs` (client) \| `text` (node, relay) \| `entries` (records) |
| `kind` | string | `inside-only` \| `blocked` \| `ads` \| `country` \| `cdn` |
| `license` | string | SPDX id of the file's data |
| `name` | string | `<tag>.srs`, `<tag>.txt` or `<tag>.entries.json` (§6) |
| `sha256` | string | SHA-256 of the file, 64 lower-case hex |
| `size` | integer | bytes |
| `srs_version` | integer, only with `form: srs` | sing-box rule-set format version (5). A client does not load a file newer than its core |

- Unknown keys are ignored, at every level. A file with an unknown `kind` or `form` is skipped; the manifest stays
  valid.
- A file with `kind: cdn` and `form` other than `text`, or with `country`, makes the **whole manifest** invalid.
  No set, nftables rule or client rule is built from `kind: cdn` files; only the relay's check of its own resolution
  reads them (rules-v1 §2.3).

## 5. `timestamp.json`

```json
{"expires":1768435200,"manifest":{"sha256":"…","version":1042},"signed":1767225600,"v":1}
```

| Key | Type | Meaning |
|---|---|---|
| `expires` | integer | unix seconds; the builder writes `signed` + 14 days. More than 14 days after `signed`: the signature is void |
| `manifest.sha256` | string | SHA-256 of the manifest's bytes, 64 lower-case hex |
| `manifest.version` | integer | that manifest's `version` |
| `signed` | integer | signing time, unix seconds |
| `v` | integer | 1 |

It has no number of its own: freshness is ordered by the manifest's version, and of two verified signatures for one
manifest the later `signed` wins. It is signed once a day by a scheduled job, even when the lists did not change.

## 6. Tags and the three forms

A tag is `[a-z0-9-]` with dots inside, never ending in `.entries`, `.srs` or `.txt`; a file name is a tag plus
exactly one of `.srs`, `.txt`, `.entries.json`.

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

**`.srs`**: a sing-box rule set, format version 5, written by `common/srs` of the Niko fork of sing-box. It holds one
rule with `domain_suffix` = the text's suffixes and `ip_cidr` = its prefixes (no rule for an empty set) and nothing
else: **no `package_name`**, since the client tags an app only when its signing certificate matches
`entries.json`. CI reads every `.srs` back with the same package and requires exactly the text's set.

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

## 7. Limits

`manifest.json` ≤ 1 MiB; any file ≤ 32 MiB; `timestamp.json` ≤ 4 KiB; a `.minisig` ≤ 4 KiB. Read no further than the
limit (or than the manifest's `size`) and refuse what is longer.

## 8. Versions and epochs

- The accepted version only grows, and it is kept **per epoch**. A manifest whose `epoch` is not the reader's
  built-in epoch is refused; a reader built for a new epoch starts again from zero.
- A manifest with the accepted `version` but another SHA-256 is refused and is an event: one version, one manifest.
- **Epoch 0 belongs to the test vectors.** Production builds of the readers use an epoch ≥ 1 (now 1) and refuse every
  other; the builder refuses to release with epoch 0. A vector therefore cannot verify in a release build, even if
  its throwaway key leaked into one.

## 9. Verification order (rules-v1 §3.5)

1. Read `timestamp.json` without trust, to learn which manifest it names.
2. Fetch that manifest. Verify a signature under a built-in lists key (§2), the trusted comment, `epoch` = built-in,
   `version` ≤ 2^53 and not below the version accepted in this epoch.
3. Verify `timestamp.json.minisig` under a key of **this manifest's** `freshness_keys`, and its trusted comment.
4. `timestamp.manifest.sha256` = SHA-256 of the manifest's bytes; `timestamp.manifest.version` = its `version`.
5. Every file used: SHA-256 and size as in the manifest, before anything parses it.
6. Install the manifest (version not below the accepted one), whatever the clock says.
7. Freshness, apart from the manifest, from the timestamp's signatures: `expires − signed` > 14 days voids it;
   `signed` more than 2 days ahead of the reader's reference time leaves it unconfirmed; a confirmed signature of an
   older manifest never extends a newer one's freshness; of one manifest's confirmed signatures the later counts.
   The reference time and the pending state are the reader's (rules-v1 §3.5 step 7, §7.3).

Separately, at least weekly, find the newest tag of your epoch (§1), verify its manifest, and raise an alarm if it is
newer than what `timestamp.json` names: that catches a freshness key that keeps an old version alive.

## 10. Test vectors

`testdata/vectors/<name>/`:

| Path | What |
|---|---|
| `input/` | a repository tree: `routes.yaml`, `apps/<cc>/<id>.yaml`, `apps/global/<id>.yaml`, `cdn/<provider>.yaml`, `data/asn-prefixes.txt`, `data/countries/<cc>.txt`; documentation names and addresses only |
| `keys/TEST-ONLY-lists.key`, `.pub` | the throwaway lists key (minisign, no password). **Test only**: never in `keys/`, never trusted by a build |
| `keys/TEST-ONLY-freshness.key`, `.pub` | the throwaway freshness key; its public key is the manifest's `freshness_keys` |
| `expected/` | the build's every file, `manifest.json` and `manifest.json.minisig`, `timestamp.json` and `timestamp.json.minisig`: the bytes a reader fetches |

Fixed parameters: `epoch` 0, `version` 1, `issued` 1767225600, `signed` 1767225600 (so `expires` 1768435200).
A reader's test: trust `keys/TEST-ONLY-lists.pub` in epoch 0, verify `expected/` in the order of §9 (step 7 with a
reference time between `signed` and `expires`), and check that each tampered byte, epoch 1, or the production key
`keys/lists.pub` makes it fail. `go test ./internal/routes -run TestVectors` rebuilds the vectors and compares byte for
byte; `-update` rewrites `expected/`.

## 11. Attribution

Subnets expanded from AS numbers carry RouteViews data, CC BY 4.0: "This product utilizes data provided by
RouteViews (www.routeviews.org)". Country sets carry IPinfo Lite data, CC BY-SA 4.0: "IP address data is powered by
IPinfo", modified (intersected with the RIR delegations, ranges removed). A product that ships these files shows the
attribution (rules-v1 §2.5).
