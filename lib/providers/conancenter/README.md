# ConanCenter source evidence

## Measurement before implementation (2026-12-13)

The saved [measurement ledger](../../../test/fixtures/conancenter/measure.json)
contains URLs, SHA-256 digests, HTTP results and OSV query bodies. Recipe files
are unmodified responses from
`https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/<name>/all/conandata.yml`.
Only eleven small recipe requests were made; no consumer project, source archive,
recipe Python, repository clone or historical recipe was downloaded. The samples
below are twelve old requirements and eight latest versions **in the retrieved
recipe files**, not a claim about latest upstream releases.

Read this table as a measurement of identity and selected CVEs, not a complete
vulnerability census. “Missing” and “blocked” never mean clean. CVE details were
read from `https://api.osv.dev/v1/vulns/<CVE>`; Boost's missing OSV record was
checked at `https://cveawg.mitre.org/api/cve/CVE-2013-0252`.

| Requirement | Per-version evidence / proposed identity | Selected CVE and expected result | False-positive control / limitation |
|---|---|---|---|
| zlib 1.2.11 | Version absent (file now contains only 1.4) | Miss CVE-2022-37434 | No inferred `madler/zlib` or `v1.2.11` |
| openssl 1.1.1q | `all/conandata.yml` HTTP 404 | Miss CVE-2023-0286 | CVE-2022-0778 is already fixed in q; do not emit it |
| openssl 3.0.5 | Same 404 | Miss CVE-2022-3602 | No name-to-CPE fallback |
| sqlite3 3.44.2 | sqlite.org amalgamation ZIP + SHA-256; no repository/tag in URL | Miss CVE-2025-6965 | Do not invent a GitHub mirror or convert SQLite's archive numbering into a Git tag |
| libcurl 8.3.0 | Version absent (only 8.23.0 remains) | Miss CVE-2023-38545 | Study found converted OSV data included the fixed 8.4.0 tag; no guessed tag query |
| libxml2 2.9.10 | Version absent | Miss CVE-2022-40303 | GNOME archive hosting alone does not establish a Git repository |
| expat 2.4.8 | SHA-256 + `github.com/libexpat/libexpat/releases/download/R_2_4_8/...`; no listed patches | Find CVE-2022-43680 and CVE-2022-40674 | Exact repository query returns 47 IDs; two selected old CVEs independently inspected. Other 45 not individually audited |
| libpng 1.6.36 | Version absent | Miss CVE-2019-7317 (fixed in 1.6.37) | No SourceForge project-name guessing |
| brotli 1.0.7 | Version absent | Miss CVE-2020-8927 (fixed in 1.0.8) | Do not transfer the same record's .NET/PowerShell ranges to Brotli |
| hiredis 1.0.0 | SHA-256 + `redis/hiredis`, tag `v1.0.0`; listed build patch | Block CVE-2021-32765 | Patch description does not prove security neutrality; patched recipe remains unassessed |
| protobuf 3.19.1 | Version absent | Miss CVE-2021-22570 | CVE-2022-3171 concerns Java, not a general C++ verdict; same repository is insufficient for a subproduct |
| boost 1.52.0 | Version absent | Miss CVE-2013-0252 (Boost.Locale 1.48–1.52); OSV 404, CVEProject confirms | CVE-2022-41409 is PCRE2, not Boost; inspected and excluded |
| zlib 1.4 | SHA-256 + `madler/zlib`, tag `v1.4`, listed patch | Block; no old CVE asserted | No patch effectiveness inferred |
| sqlite3 3.55.0 | sqlite.org ZIP + SHA-256 only | Unassessed; CVE-2025-6965 is fixed by 3.50.2 | No CPE supplied by existing product catalogue |
| libcurl 8.23.0 | SHA-256 + `curl/curl`, tag `curl-8_23_0`, listed patch | Block; CVE-2023-38545 fixed by 8.4.0 | No patched-source verdict |
| expat 2.11.0 | SHA-256 + `libexpat/libexpat`, `R_2_11_0`; no listed patches | Neither selected 2022 CVE; **five newer CVEs returned** | CVE-2026-137951, -137992, -139881, -141595, -141596 inspected: all include 2.11.0; first has XML_GE/XML_UNICODE build conditions |
| libpng 1.6.59 | SourceForge archive + SHA-256 only | Unassessed; selected CVE-2019-7317 fixed | No repository or CPE guessed |
| brotli 1.2.1 | SHA-256 + `google/brotli`, `v1.2.1`; no listed patches | OSV empty; CVE-2020-8927 absent | Empty is unknown, not safety |
| hiredis 1.3.1 | SHA-256 + `redis/hiredis`, `v1.3.1`; no listed patches | OSV empty; CVE-2021-32765 absent | Empty is unknown, not safety |
| protobuf 7.36.2 | SHA-256 + `protocolbuffers/protobuf`, tag `v36.2` | OSV empty, but block version alias | Conan/upstream numbering differs and repository spans multiple language products; do not promote the query to a C++ assessment |

Before: 0/20 requirements have an upstream identity or a matchable query.
Proposed conservative lane: 8/20 repository/tag identities (including patches and
the version alias), 4/20 matchable queries, **1/12 old requirements matchable**.
The latter gives two checked old CVEs (and 47 API candidates), versus zero before.
Current controls give zero matches for those selected old CVEs, not zero current
vulnerabilities. No observed other-product or already-fixed CVE is emitted by the
proposed lane in these controls. This small, selected sample is not a precision
or recall estimate. It cannot reproduce the comparison scanners' 43/224 counts.

## Design and boundaries

Fetch one bounded text file per package through `lib/providers/index.js`, cache
the response, and reuse it across versions and offline. Preserve recipe URL,
observation date, metadata digest, source URLs/checksum and version-specific
patches. Only an unqualified exact Conan requirement, with no explicit foreign
remote, is eligible. A user/channel is always a gap, even if a remote is labelled
ConanCenter. Recipe and binary revisions are packaging evidence, never Git IDs;
current master metadata is not proof of the historical recipe revision.

Recognize explicit GitHub tag archive/release paths only. A source URL can prove
an upstream repository/tag without proving that the consumed build equals that
source. Declared findings retain that distinction. SHA-256 establishes which
archive the recipe declares, not a Git commit. All listed patches block upstream
applicability; no patch is executed or classified from its description. Unknown
archive hosts, missing versions, inconsistent selectors and unverified version
aliases remain gaps. No archive or tag-object lookup is required.

The existing binary/image product lane is `lib/artifacts/product-catalog.js` →
`lib/artifacts/product-advisories.js` → the typed NVD `image-product` provider.
It requires proven product identity, uses curated CPEs and checks configuration
ranges. None of these eleven libraries has a corresponding catalogue CPE or a
repository binding there. A GitHub owner is not a CPE vendor. Consequently this
sample establishes **zero CPEs** and no NVD product assessments. Adding a second
name/CPE dictionary or passing a library off as an image product is not justified.
The existing OSV lane accepts repository-scoped GIT ranges, including ecosystem-
less CVE records, and exact saved consultations offline; Git ancestry is not
reconstructed locally.

## Publication decision

`createDiscoveryCoverage().assessAll()` sets `fatal` when all assessed package/version
slots are unassessed and a failure is among the causes (source evidence or a
consultation VigieVuln could not obtain, offline or online); `publication()` cancels
on that flag. This is the intended **no assessing advisory source** case. A recipe
without an exact upstream identity, a patched or custom recipe, or a component
assessed by one lane only is a limit: stated with its reason, never clean, never
incomplete (`lib/scan/reliability.js`). Explain how to obtain source evidence/warm a
cache, and that unsupported or patched recipes need review. With at least one
successful assessment, failures still publish an incomplete report;
`--fail-on-incomplete` remains stricter.

## Implemented transport and relay registration

Operation: `conancenter/recipe`, parameters: `{ "name": "expat" }`. The name is
restricted to lowercase Conan identifiers, at most 100 characters; callers cannot
supply a host, revision or path. The file is capped at 256 KiB; the YAML reader
uses the existing JSON schema with depth/node limits and rejects anchors,
duplicate keys and executable types. Nothing is executed. Parsed, dated text is
stored in the existing SQLite resource cache (four-hour refresh policy), keyed
by package rather than version. No dependency was added.

The codec resolves identity in `checkRegistry`, where the CLI supplies its offline
setting, before OSV matching. Collection remains a local inventory operation.
Standard unqualified Conan occurrence keys stay stable when metadata becomes
available; contexts, remotes, user/channel and revisions distinguish occurrences.
An old offline snapshot retains its date and emits a notice. A failed online
refresh, missing offline cache, malformed metadata or undated relay answer cannot
establish a usable identity. Hosted responses are also saved in the portable local
cache for the next offline process.

The client uses the normal relay protocol. The bundled relay registers the typed
operation in `lib/cache/resource/validate.js`; an integration test exercises its
HTTP endpoint, upstream fixture, cache and offline replay. No change to the text
transport in `lib/cache/resource/engine.js` is needed. An older relay's HTTP 400
`unknown resource conancenter/recipe` becomes
`conancenter-relay-operation-unsupported`, with instructions to update the relay.
Other failures remain provider gaps; no fallback bypasses a configured relay.

Lock entries resolve explicit remote names against the lock's remote table.
A single recorded remote also supplies entries without a selection. Ambiguous,
conflicting or foreign remote records remain unassessed. The constructed Conan 2
fixture includes a single ConanCenter remote and retains its 47 old / 5 current
recorded Expat findings; before remote resolution it yielded none.

Local collection, including `watch --export`, emits a diagnostic for every Conan
identity awaiting registry evidence. These pending notices are informational so
they do not mark a later successful assessment incomplete. The registry pass
still emits coverage warnings for unresolved identities. Custom provenance
diagnostics request upstream source evidence rather than a network retry.

## Fixture results and delivery report

The real source texts and advisory responses are recorded unchanged in
`test/fixtures/conancenter`. Consumer manifests/locks and the two-CVE filtered API
responses are deliberately constructed controls, not scans of the two comparison
projects. The full Expat query responses are replayed separately.

| Fixture / verdict | Before | After |
|---|---:|---:|
| Twenty measured requirements: repository identities | 0 | 8 |
| Twenty measured requirements: matchable queries | 0 | 4 |
| Eight-component text fixture: inventory | 8 | 8 |
| Same text fixture: matchable queries | 0 | 4 |
| Same text fixture: selected old Expat findings | 0 | 2 |
| Same text fixture: selected old CVEs on current controls | 0, unassessed | 0; empty queries remain unknown |
| Same text fixture: patched/custom/missing/alias gaps | 8 total unmatchable | 4 still unmatchable |
| CLI with prepared cache | cancellation, no report | 8 components, 2 CVEs, incomplete JSON report |
| CLI without cache | cancellation, no report | unchanged; names missing evidence and next action |
| Four-component Conan 2 lock: full recorded old/current Expat findings | 0 / 0 | 47 / 5 |
| Injected PCRE2 advisory for Expat | 0 | 0; scope mismatch blocks coverage |
| Patched hiredis, foreign remote, user/channel, stale online evidence | 0 findings | 0 findings, explicit gaps |

Focused test files run successfully (59 tests in total, overlapping development
runs counted once):

- `test/conancenter-measure.test.js` (2), `test/conancenter-provider.test.js` (5),
  `test/conancenter-matching.test.js` (5).
- `test/cpp-codec.test.js` (8), `test/cpp-identity.test.js` (3),
  `test/cpp-git.test.js` (5), `test/cpp-exports.test.js` (3),
  `test/cpp-cli.test.js` (2).
- `test/osv-repository.test.js` (10), `test/providers.test.js` (16).

Commands use `node --test` with named files only and
`TMPDIR=/home/da9pings/vv-tmp/pl/conanmatch/tmp`. Node is the installed
`/home/da9pings/.nvm/versions/node/v24.22.2/bin/node`; it was absent from the shell
PATH. `git diff --check` passes. No whole-suite run, installation, real-project
scan, push or merge was performed.

**Commits: none created.** The first logical step (measurement and its passing
tests) could not be staged: the worktree's shared Git index under
`/home/da9pings/onAir/_libs/VigieVuln/cli/.git/worktrees/conanmatch` is read-only in
the sandbox. The requested escalation failed with `approval request failed`.
Work remains in `wip/conanmatch` as reviewable files. Intended logical commits:
measurement/fixtures; provider/cache validation; Conan identity integration and
CLI regression tests; documentation. They are not represented as existing commits.

Remaining uncertainty: master metadata is mutable and not bound to a locked
recipe revision; no source archive was checked, no patch was adjudicated, and
OSV's remaining old Expat records were not independently audited. Repository
identity alone does not distinguish every subproduct or build configuration.
Unknown archive bindings, version aliases and CPEs are deliberately not invented.
The study's curl conversion discrepancy is outside this new lane; the existing
OSV matcher was not changed. The 43/224 comparison counts were not reproduced or
used as expected totals. The new lane materially improves assessed identities
where evidence exists; it does not solve all Conan vulnerabilities.

## Product lane: recipe names to NVD products (2026-12-14)

This section supersedes two statements above: “no name-to-CPE fallback” and
“adding a second name/CPE dictionary is not justified”. The comparison bench on
two real projects showed that the repository lane assesses almost nothing
(0 of 7 Conan components of a `conanfile.txt`, 3 findings-bearing components of a
90-component lock), because ConanCenter removes old versions from its recipe
files and most sources are tarballs on the project's own site. The maintainer
decided to add a curated correspondence table and to assess those packages
against NVD by product and version. The repository lane is unchanged.

### The table (`data/conancenter-cpe.json`, loaded by `products.js`)

Recipe name → `{ cpe, aliases?, versionScheme?, cveProduct?, evidence }`. Rules:

- ConanCenter is one curated namespace: its `openssl` recipe builds OpenSSL. An
  entry exists only when the recipe is unambiguously the upstream product that
  NVD names. `evidence` is the homepage the recipe's `conanfile.py` declares.
- No pair is invented or derived from a name: each `vendor:product` was asked to
  NVD (`virtualMatchString=cpe:2.3:a:<vendor>:<product>`) and has CVE
  configurations naming it. The answers (URL, date, count, SHA-256) are recorded
  in `test/fixtures/conancenter-cpe/verification.json`, which a test checks
  against the table. A pair that only exists in the CPE dictionary, without any
  CVE configuration, was not added: it could only ever answer “no finding”.
- A pair of the same product name that NVD uses for something else is left out,
  whatever its name suggests: `cmake_project:cmake` is an npm package,
  `bzip2_project:bzip2` a Rust crate, `alsa-project:alsa` covers ALSA plugins
  and utilities rather than `alsa-lib`.
- Recipes that build a part of a larger NVD product are left out (`libpq` and
  PostgreSQL, `libmysqlclient` and MySQL, `tensorflow-lite` and TensorFlow), and
  so are products whose CPE needs characters the request validation refuses
  (`crypto\+\+`, `xerces-c\+\+`).
- A recipe name without an entry stays exactly as before.
- `cveProduct` lists the vendor/product pairs under which CVE records (CNA or ADP
  `affected` entries) name the project, found in the local CVE list and checked on
  sample records of the CVE Program list. Left out: placeholder vendors (`n/a`,
  `unspecified`), distribution packagings (Red Hat, Canonical, openEuler), other
  projects of the same name (a WordPress plugin `Boost`, the Elixir `grpc`, the Go
  `xz`), pairs whose statements are mostly unreadable (`ImageMagick`, `LibRaw`,
  `The Tcpdump Group`/`libpcap`, `Facebook`/`Zstandard`, `NASM`) and Red Hat's 2016–2019
  records that write the fixed release as affected (`The Curl Project`/`curl`,
  `The libssh2 Project`, `JasPer`, `pixman`, `The OpenJPEG Project`).

### The assessment (`lib/codecs/cpp/conancenter-products.js`)

Registered as the `product` native scanner of the `cpp` codec. For a Conan
component that passes the provenance check of the repository lane
(`eligibility()`), has an entry and an exact version the entry's scheme
understands:

1. NVD is asked once per product CPE for **every** record naming the product
   (`nvd/image-product` with `catalog: "conancenter"`, no version). NVD does not
   evaluate version ranges for a match string that carries a version (measured:
   `virtualMatchString=cpe:2.3:a:zlib:zlib:1.2.11` returns the four records that
   pin some other release and none of the four range records that cover 1.2.11),
   so the version is never part of the request.
2. Each configuration is evaluated at the declared version by
   `evaluateConfiguration` of `lib/artifacts/product-advisories.js`, the code of
   the system-scan product lane, with two rules that lane does not use: a
   criterion whose version or bounds exclude the assessed version does not apply
   whatever its update field says (otherwise every pre-release pin of the product's
   history would be undetermined), and a criterion whose target software is a
   language binding (`google:flatbuffers` for Rust) names another packaging.
3. A record whose version fields are not understood gives no finding and is
   listed as undetermined in a blocking notice. Findings are `nvd`/`probable`
   with a `product-version` applicability proof; the merge joins them with the
   repository lane's findings on the same CVE and component.

Limit of the source: NVD no longer writes a CPE configuration for most recent
CVE records (status `Deferred` or `Awaiting Analysis`, `configurations` absent).
Such a record does not appear in the answer for a product and cannot be found by
this lane, whatever the version. The measure below counts them per component.
The second lane of the same scanner (`assessRecordLane`) reads the CVE records'
own `affected` entries from the local CVE list through the identities of the
entry (its CPEs and `cveProduct` pairs, `lib/advisories/product-records.js`); both
lanes add up, each finding names what each lane established, and a record the
second lane cannot evaluate stays undetermined in a blocking notice.

Versions: dotted numeric by default; `letter-suffix` (OpenSSL before 3.0) only
for entries that declare it. `cci.*`, `*.cci*` and `system` are not upstream
versions and are not assessed. No other scheme is guessed.

Patches: the recipe's patch list for the version, when the recipe file still has
the version, is attached to each finding (`patches`, with a statement) and one
notice per component says the patches may already fix some findings. The code
has no status for a finding whose applicability is possible but not established
in source scans (the `possible` status of distribution packages belongs to the
system-scan observations), so findings stay `probable` and the notice carries the
doubt.

Consultations are saved per CPE and version (`conancenter-product-nvd/1` in the
cache repository) and replayed offline. Direct requests follow NVD's public
limit (five per thirty seconds without an API key, fifty with one).

### Relay

The request is the existing `nvd/image-product` operation with a `catalog`
field. `lib/providers/nvd/index.js` only builds a URL for a pair of the shipped
table. A relay validates parameters in `lib/cache/resource/validate.js` before
calling the provider: its `nvd/image-product` schema must accept
`{catalog, product, cpe}`. A relay whose schema does not know the catalog answers
HTTP 400 `params.catalog: unexpected field`, which the lane reports as
`conancenter-product-relay-operation-unsupported` with the instruction to update
the relay. Nothing bypasses a configured relay.

### Measure on the two bench projects (2026-12-14)

The lane was run on the component lists of the two projects of the comparison
bench (names and versions only; no project was downloaded or scanned), with the
recipe files and NVD answers of that day. "Before" is the repository/OSV lane
alone, as the bench recorded it. Grype 0.122.1 matches by product name and is
not a reference of truth; its list says which identifiers another tool reports.

| | `conanfile.txt`, 7 Conan requirements | Conan 2 lock, 89 Conan components |
|---|---:|---:|
| Components with a table entry | 5 | 51 |
| Components assessed, before → after | 1 → 6 | 11 → 56 |
| Findings, before → after | 0 → 60 | 12 → 244 |
| Grype identifiers on the same components | 43 | 224 |
| In common | 37 | 202 |
| Ours only | 23 | 42 |
| Grype's only | 6 | 22 |
| … of which NVD publishes no configuration | 4 | 21 |
| Components with undetermined records (records) | 1 (2) | 18 (67) |

Every identifier that only Grype reports was looked up in NVD: 25 of 28 have no
CPE configuration at all (status `Awaiting Analysis`, `Deferred` or `Received`)
and cannot be found by product; 2 are OpenSSL records whose configuration
excludes 1.1.1t (one pins the bare release `1.1.1`, one names 3.x and 4.x only);
1 is a PulseAudio record whose version is `-`, kept undetermined. "Ours only"
are records whose NVD range covers the version (SQLite 3.40.1: 17, yasm 1.3.0:
21, zlib 1.2.13: 2 in `contrib/`), plus one known false positive: NVD files a
Python-only flaw under `google:protobuf` without target software, and
`protobuf` 3.21.12 receives it. Undetermined records are old pins and bounds in
formats no scheme reads (`0.59r`, `2021-04-07`, `1.3.0.55.g101bc`, `-`).
