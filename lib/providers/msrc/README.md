# MSRC Windows updates

`require('./lib/providers/msrc').assessWindowsUpdates(distribution, options)`
assesses the registry-derived Windows version without changing inventory or reports.
The implementation is in `updates.js`; `data.js` validates, projects and caches CVRF
data. `index.js` describes the `index` and `document` resources for the shared router.

The result contains `status`, `product`, `consulted`, `matches`, `missingUpdates`,
`indeterminate`, `coverage` and `warnings`. Coverage and warnings are arrays, as in
the other assessing providers. Consulted documents include their ID, title, initial
and current release dates, URL and consultation status; `from` and `to` are the
oldest and newest attempted initial release dates. Failed attempts are explicitly
marked `unavailable`.

Only type 2 remediations with a fixed build from the system's numeric build family
establish applicability. Hotpatch fixes participate in branch comparisons. A CVE
whose fixes straddle the installed build is indeterminate. If every branch is
missing, its one match contains the lowest fixed build and a `fixes` array listing
all alternatives; grouped updates include each alternative. These are fixing
options, not a recommendation to install every servicing branch. Newer consulted
guides supply metadata for duplicate CVEs; conflicting installed/missing evidence
across guides remains indeterminate. Empty titles fall back to the record ID,
including Microsoft's non-CVE advisory identifiers. Empty fixed builds are absent;
an applicable update without a comparable build remains indeterminate. Threats
and CVSS scores without a product scope apply to every product of that vulnerability.
Unknown metadata stays null; unspecified release dates and the CVRF `0001-01-01`
sentinel are also null. Unused dates, affected files and auxiliary CVSS fields are
not retained.

Malformed vulnerability records are omitted individually. The projection preserves
`Projection.skippedVulnerabilities` across relay and cache replay. Such documents
have consultation status `partial`, and warnings name the guide and omission count;
they cannot produce a clean assessment. A malformed record counts as an omission only
if it may carry a Windows security update (an unreadable remediation list or entry, or
a type 2 remediation for a Windows product of the guide or without a product scope).
Microsoft's stray records, such as "CVE-2023-38039 mariner - do not use this one" in
2023-Oct (CBL-Mariner fixes beside the real record) or the empty "CVE-2023-32002 - M"
in 2023-Sep, are dropped without making the guide partial. Each projection records the
rule that counted its omissions (`Projection.rule`, now 3; none recorded is rule 2). A
cached or relayed projection of an earlier rule that counted omissions is not reused:
online the guide is fetched again, offline it stays partial with a notice that it must
be fetched once, and an earlier relay's answer is named as such. Without omissions both
rules give the same projection, which is kept. Invalid JSON, missing document structure
and invalid product trees still fail the document.

The stop boundary is the newest guide containing product fixes that are all
installed. After that boundary, three consecutive older guides with no missing
fix end the walk. Empty guides cannot establish the boundary. A missing fix in
an older guide resets the consecutive count, even if its CVE was already seen.
A build older than every fix never reaches that boundary: once a guide has held a fix
for the product, three consecutive older guides holding none (empty ones included)
end the walk, since they predate the product's first build. There is no default
document cap, so a build of any age reads every guide since its product's first one:
10.0.17763.0 reads 103 guides (July 2018 to December 2026), a current build four.
When three successfully read guides containing Windows security fixes have no fix
for the system's build family, discovery stops with an unknown-product result and
an old-or-unsupported warning; the same three guides end discovery when the family is
known but no product matches the installation type and architecture. An ambiguous
product ends it at once: products are only added, so it cannot become unambiguous.
Empty Windows guides do not count toward this limit. Three consecutive guides that
cannot be read (source failure, or offline without them) end the walk, and
`msrcMaxDocuments` sets an explicit cap; either stop, with guides left in the index,
is partial and warns that the list is a lower bound. `up-to-date` refers only to the guides read. Source
failures, unavailable cache entries and unresolved servicing branches cannot
produce that status; definite findings can still accompany partial coverage.

Options:

| Option | Default / purpose |
| --- | --- |
| `msrcMonthsBeyond` | 3 consecutive older guides |
| `msrcMaxDocuments` | No cap; an explicit cap makes a truncated list a lower bound |
| `msrcIndexTtlMs` / `msrcTtlMs` | 4 hours |
| `msrcIndexMaxBytes` | 4 MiB |
| `msrcDocumentMaxBytes` / `msrcMaxBytes` | 64 MiB |
| `timeoutMs` | 120 seconds per request |
| `offline` | Read repository entries only, including expired prepared data |
| `forceUpdate` / `refresh` | Reconsult the index and documents through the router |
| `cacheDir` / `cacheRepository` | Standard SQLite cache repository |
| `fetcher` | Router transport injection |
| `fetchResource` | Test injection `(type, params, requestOptions) => Response` |
| `signal` | Caller cancellation, propagated without replacing cached evidence |
| `architecture` | Fallback when distribution architecture is absent |

The client cache namespace is `msrc-security-updates:v2`. It contains the reduced
index, Windows-only document projections, and refresh failures. Documents are
keyed by their exact index URL and revalidated when the index revision advances.
The relay projection key includes both URL and revision. Client entries use the
cache repository, so access tracking and SQLite archive export/import apply.
Direct document reads use the existing streaming JSON parser to project individual
vulnerabilities when the product tree precedes them. Other field orders remain
supported by final projection. Identical metadata and remediations share a product
scope in the projection. Each monthly body is released after assessment; only
findings, product candidates and seen record IDs are retained across the walk.
The relay projection is `windows-v2`, so older projections cannot hide omissions.

The relay transport whitelist admits `msrc/index` with empty parameters and
`msrc/document` with the validated Microsoft `url` and index `revision`. Both
resources support revalidation. No direct fallback bypasses a relay that refuses MSRC.

Focused tests are `test/msrc-updates.test.js` and `test/msrc-pathways.test.js`.
The optional local-data test is:

```sh
TMPDIR=/home/da9pings/vv-tmp MSRC_LOCAL_FIXTURES=1 node --test test/msrc-local.test.js
```

It reads the three original documents and index from
`/home/da9pings/vv-tmp/win/msrc` without modifying or copying them. Absent files or
missing opt-in produce an explicit skip reason. Every other index document returns
HTTP 404; those failures remain in coverage (three consecutive ones end the walk, after
seven documents), so build 9625 has no missing fixes but cannot be called up-to-date.
Each assessment runs in a separate process and reports
elapsed assessment time and peak process RSS, including parsing and SQLite caching.
