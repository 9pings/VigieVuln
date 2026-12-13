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

`createDiscoveryCoverage().assess()` deliberately sets `fatal` when all assessed
package/version slots are unassessed; `publication()` cancels on that flag. Its
comments, `CLAUDE.md` and the existing C/C++ usage section agree. This is the
intended **no assessing advisory source** case, not an accidental Conan-only
branch. Other ecosystems publish through a source outage when another source
has assessed a component. Keep the rule unchanged. Explain how to obtain source
evidence/warm a cache, and that unsupported or patched recipes need review.
With at least one successful assessment, gaps still publish an incomplete report;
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
