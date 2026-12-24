# niko-routes

English | [Русский](README.ru.md)

Per-app routing lists for [Niko](https://github.com/arngory/niko): each entry is an app or a service with its
packages, programs, domains and subnets, built into signed sing-box rule sets (`.srs`).

**Status: draft.** The format and the signing model below are a proposal under review with the Niko client and
the raycontrol node. Nothing here is consumed yet. The design and its reasoning live in the Niko repository,
[`docs/research/routing-apps.md`](https://github.com/arngory/niko/blob/main/docs/research/routing-apps.md).

## Why apps, not domains

Routing one service by its domains splits it: its own names, CDNs, analytics and address checks never fit one
list, so part of it goes one way and part another, and the service sees two addresses. The unit of routing here
is the app as a whole (by Android package or Windows program). Domains and subnets cover the same service when
another app, such as a browser, reaches it.

## An entry

One file per app or service, `apps/<country>/<id>.yaml`:

```yaml
name: <display name>
country: <ISO 3166-1 alpha-2, lower case>
kind: inside-only        # inside-only | blocked | ads
android:
  - package: <package name>
    cert_sha256: [<SHA-256 of a signing certificate>]   # APK v3 key rotation: list the lineage
windows: [<program file name>]
domains: [<domain suffix>]
asn: [<AS number of the service owner itself>]
cidr: [<subnet, when the owner has no AS of its own>]
cdn: [<CDN provider the service relies on, by name>]
cname: [<allowed CNAME targets of the entry's names>]
evidence: [<link or traffic capture showing the names and addresses>]
```

- `inside-only` — works only from inside the country (it checks the address's country);
- `blocked` — blocked inside the country;
- `ads` — ads and trackers.

## What CI will check

- the schema; conflicts (one name or subnet under two `kind`s) and names shared by many apps;
- AS numbers expanded into subnets from RouteViews (CC BY 4.0, with attribution);
- no subnets of CDNs and shared clouds: an address there serves many sites, so those parts of a service are
  matched by name only;
- no subnet wider than /16 for IPv4 or /32 for IPv6, no entry without `evidence`;
- `cname` lists the CNAME targets an entry's names may point at outside its own `domains`. When a relay resolves
  an entry's name itself, every target in the CNAME chain must be under the entry's `domains` or match `cname`,
  or it refuses; an empty `cname` allows no CNAME outside the entry's own domains. CI keeps `cname` narrow (exact
  targets, not a provider's whole zone where anyone can claim a name) and rejects targets that resolve nowhere or
  point at a resource anyone could claim;
- names are matched on label boundaries, lower case, ASCII only (IDNs as A-labels), without a trailing dot. Sets
  hold no other form. sing-box matches a `domain_suffix` without a leading dot on label boundaries and lowercases
  the host, but does not strip a trailing dot, so the Niko client strips one at the single place its rules read a
  name, whatever its source (sniffing, a SOCKS or HTTP inbound);
- a set's tag never ends in `.entries`, `.srs` or `.txt`;
- no suffix whose subdomains third parties control by DNS (shared hosting, cloud zones), and a search for dangling
  CNAMEs pointing at resources anyone could claim: a relay resolves `inside-only` names itself;
- an entry that relies on a CDN names it (`cdn:`), from a closed list of providers kept by CI, with `evidence` and
  review. CI builds those providers' ranges into files of their own (`cdn-<provider>`, `kind: cdn`, no
  `country`), listed in the signed manifest, so a node cannot swap them. Only the relay's check of its own
  resolution reads them; sets, the node's nftables and client rules skip them, and the manifest schema enforces
  it. This does not lift the ban on CDN subnets in sets: a relay lets a resolved address out into a named CDN only
  when it resolved that entry's own name itself;
- every Android package carries its signing certificates (`cert_sha256`). A confirmed client tags a connection with
  its set only when the installed package's signature matches, since a relay lets a confirmed inside-only app out
  to any address: an app with a borrowed package name must not get the tag.

## Build and signing

CI builds one `.srs` per app and per `kind` and country, and `manifest.json` with an `epoch`, a version that only
grows within it (at most 2^53) and, per file, `name`, `sha256`, `size`, `kind`, `country` and `form`. The epoch must
equal the one built into the reader; a release that retires a leaked lists key raises it, and the version starts
again in the new epoch. A release is tagged `m<epoch>.<version>`, both decimal without leading zeros; a tag whose
name is not byte for byte that of its manifest is false. The tags are protected from deletion and rewriting, and a
reader checking GitHub for the newest release looks only at its own epoch's tags.

- `kind`: `inside-only` | `blocked` | `ads` | `country` | `cdn`;
- `form`: `srs` (read by the client) | `text` (read by the server).

**Server form of the sets.** Next to each `.srs`, CI builds `<tag>.txt` from the same YAML entries:

- lines `suffix:<domain>` and `cidr:<subnet>`;
- domains in lower case, IDNs as A-labels (punycode), subnets in canonical form (`netip.Prefix.Masked`);
- sorted, no duplicates, UTF-8, LF, no comments.

The server reads only this form and the client only `.srs`. Both come from one commit in one CI run, and both
are listed in the manifest.

**Country sets.** `country-<cc>.srs` and `country-<cc>.txt`, `kind: country`, the same addresses in both forms (the
node's mirror serves clients the srs, a relay reads the text), with `cidr:` lines alone, merged and collapsed; no
address is in two countries' sets:

- an address is in a country's set only when **both** sources place it there: the RIR delegations
  (delegated-extended of all five RIRs) **and** IPinfo Lite. An intersection, not a union: a foreign address
  taken as domestic would open a relay to the outside, while the opposite error only sends a connection through
  the node;
- subnets of CDNs and clouds (the same exclusions as for entries), private, special-purpose and bogon ranges are
  removed;
- IPinfo Lite is CC BY-SA 4.0, so a country set is published under CC BY-SA 4.0 with attribution to IPinfo, here
  and in the manifest;
- if a country set changes by more than 5 % of its addresses between versions, CI requires a person's explicit
  mark (the label `countries-reviewed`) with a reason in the PR, so a broken source does not slip through;
- a network whose AS is registered in another country is left out, even when both sources give it to the country.

A relay lets out the destinations of its own country's `inside-only` sets and the addresses in
`country-<its cc>`.

Two keys, as the content and timestamp roles in TUF:

- the **lists key** signs `manifest.json` on a release, after reviewed PRs, with a human approving the job. Its
  public keys are built into the Niko client and raycontrol only and change only with their releases;
- the **freshness key** signs a small `timestamp.json` (the epoch, the manifest's version and SHA-256, the signing
  time and `expires`, exactly 14 days later) every day and right after each release, committed to the unprotected
  branch `timestamp-e<epoch>`. The key lives in a GitHub environment open only to the `main` branch, not in
  repository secrets; the job itself requires the schedule or a call from the release workflow on `main`, and the
  workflow has no `pull_request_target` or `workflow_dispatch` trigger.
  Its public keys are listed in the signed manifest. A leak of it can only keep an old version alive, never change
  the lists.

The manifest carries one signature per lists key, `manifest.json.<key id>.minisig`; a reader accepts it if any
trusted lists key verifies. A reader checks the manifest first (the lists key, its epoch, a version not below the one it accepted in
that epoch), then `timestamp.json` under the freshness keys that manifest lists.

## Contributing

The rules of the Niko repositories: [CONTRIBUTING.md](CONTRIBUTING.md) (in Russian). The lists are maintained by the
Niko team; the lists key is held by the owner. Outside PRs are welcome within these limits:

- a PR from outside may touch only entries under `apps/`; CI rejects anything else (workflows, keys, scripts,
  country sets, exclusions), and `CODEOWNERS` puts every other path under the maintainers;
- every change is a PR with `evidence`, reviewed by two maintainers;
- `inside-only` entries get the strictest review: they send traffic past the foreign exit, directly or through a
  relay in the user's country;
- third-party lists may be used as input to CI, never shipped as they are;
- `evidence` by risk: for a `blocked` or `ads` entry a link to the line of a third-party list (at a pinned commit)
  is enough, as a mistake only sends a connection through the proxy or drops it; an `inside-only` entry needs a
  source of its own (the service's documentation, a traffic capture), as a relay lets the app out to any address;
- the records are published under CC BY-SA 4.0 ([NOTICE](NOTICE)). Data under a licence that does not go into CC BY-SA
  4.0 (GPL-3.0: Chocolate4U, runetfreedom) is a lead for CI alone: an entry from it ships only with evidence of its
  own, never as the list's line.

## Setting up the keys (owner)

Current keys, epoch 1: lists key `352369B3BF839B6E` (`keys/lists.pub`), freshness key `062B6A45D2714A34`
(`keys/freshness.pub`).

- lists key: `minisign -G` on an offline machine; the secret key goes into the environment `lists-release` as
  `LISTS_MINISIGN_KEY`, its password as `LISTS_MINISIGN_PASSWORD`, with the owner as its only required
  reviewer, never into repository secrets: every workflow of the repository can read those, the freshness job
  included, and the two keys would become one. The environment admits the `main` branch only; the signing job
  itself requires `github.ref == 'refs/heads/main'` and `github.event_name == 'workflow_dispatch'`, and its
  workflow has no `pull_request` or `pull_request_target` trigger. The owner starts the run and approves it
  ("Prevent self-reviews" off while there is no other reviewer). The public key goes into `keys/lists.pub` here
  and into the Niko and raycontrol builds. The same environment holds `LISTS_TAG_TOKEN`, a token that may push
  tags `m*` (a fine-grained token or a GitHub App's, contents read and write on this repository); the tag ruleset
  lets only it create `m*`, so the freshness job, whose `GITHUB_TOKEN` has `contents: write`, cannot;
- the lists' second key, ML-DSA-65: `.github/scripts/build-sigtool.sh ./sigtool`, then
  `./sigtool keygen -seed lists.seed -pub lists.mldsa65.pub`, on the owner's machine and outside every checkout; the
  seed file goes whole into `lists-release` as `LISTS_MLDSA_SEED` and is kept offline, the public key into
  `keys/lists.mldsa65.pub` here and into the Niko build. Without either of them, or if they are no pair, a release stops;
- freshness key: `minisign -G` the same way; the secret key goes into the environment `lists-freshness` as
  `FRESHNESS_MINISIGN_KEY`, its password as `FRESHNESS_MINISIGN_PASSWORD`. That environment has no reviewers
  (the job runs daily on a schedule) and admits `main` only; the public key goes into `keys/freshness.pub` and
  is listed in `manifest.json`.

The format the readers code against, with signed test vectors: [docs/FORMAT.md](docs/FORMAT.md).
