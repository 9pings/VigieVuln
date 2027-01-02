# Architecture

For contributors: how a scan flows through the code, where to add things, and the rules a
change must keep. The folder layout is in [lib/README.md](../lib/README.md); setup, tests
and commit conventions are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Entry points

| Command | Starts in | Main path |
| --- | --- | --- |
| `scan <path>` | `vigievuln.js` (routing in `lib/cli-command-routing.js`) | codecs, application plugins, findings, reports |
| `system scan` | `lib/cli-image.js` | `lib/artifacts/scan.js` |
| `system collect` | `lib/cli-collect.js` | `lib/system-inventory/`, `lib/artifacts/` |
| `watch`, `system watch` | `lib/cli-watch.js` | `lib/watch/`: each check runs `scan` / `system collect` / `system scan` as child processes |
| `cache`, `setup`, account | see [lib/README.md](../lib/README.md) | |

Options are resolved from the command line, the environment and configuration files in
`lib/options-env.js` and `lib/config.js`.

## Source scan

1. **Collect.** Each codec in `lib/codecs/<ecosystem>/` finds its manifests and lockfiles and
   returns dependency records built with `makeDepRecord()` (`lib/inventory/dep-record.js`).
   Application plugins (`lib/applications/plugins/`) recognise CMS and framework instances.
   Other collectors look at committed binaries, JARs, certificates, invisible text and
   vendored JavaScript.
2. **Resolve.** Codecs supply versions and relationships: Maven POM inheritance and BOMs,
   Gradle locks, lock graphs of npm, Yarn, Composer, Cargo… Missing or ambiguous evidence
   becomes a warning or a coverage record, never a guess.
3. **Match.** OSV, the native CVE and GCVE records (`lib/advisories/`), publisher and CMS
   sources, Packagist and the Ruby advisory database give advisories. Applicability is decided
   per package and version; an unknown version is not affected, it is undetermined.
4. **Merge and enrich.** `lib/findings/` merges advisories per CVE and component, adds NVD,
   EUVD, EPSS, KEV, GCVE and CERT-FR context, rates, prioritises and attributes each finding
   to the versions, paths and owners that carry it.
5. **Record what ran.** `lib/scan/` keeps coverage, source health and provenance; every
   package/version to check is a unit with the dated check of each source
   (`lib/scan/reliability.js` createDiscoveryCoverage), and the data sets checked whole (KEV,
   EPSS) are dated in `lib/freshness/record.js`.
6. **Verify.** `lib/freshness/` decides, from those dates alone, whether the report is complete:
   `policy.js` (the strategy and the two durations of each family, `decide()`), `requirements.js`
   (which source checks each kind of unit), `from-scan.js` (a source's silence as a cause, VigieVuln's
   own failures apart), `verification.js` (the `verification` block of findings.json), `statement.js`
   (the one statement every output prints), `outcome.js` (the exit code). `lib/cache/policy.js`, which
   the lanes ask about the age of their saved data, answers from the same policy and never refuses data.
7. **Render and gate.** `lib/reports/` renders every format from one finding model;
   suppression, baselines and `--fail-on` run on the same model. The HTML report follows the
   pipeline below.

## System scan

1. **Acquire.** `lib/images/` reads registries and the local Docker Engine;
   `lib/artifacts/index.js` opens archives, layers and OCI layouts; `lib/artifacts/disk.js`
   reads VM disks with the embedded 7-Zip WebAssembly reader, and Android images with
   `lib/system-inventory/android/image/` (GPT, `super`, EROFS, ZIP, `payload.bin`), both in a child
   process; `lib/artifacts/sbom.js` reads
   SBOMs. A saved inventory skips this step.
2. **Inventory.** `lib/system-inventory/` identifies the system (`os-release`, Windows hives
   read with hivex compiled to WebAssembly, Android properties, ADB) and reads the dpkg, APK
   and RPM databases. `lib/artifacts/` inventories installed applications, binaries and the
   runtimes and services catalogued in `data/fingerprints/`.
3. **Assess.** `lib/system-inventory/advisories.js` maps a distribution to its advisory scope;
   `distribution-sources.js` runs the independent trackers; MSRC, Android bulletins, product
   records (`lib/advisories/product-records.js`) and publisher feeds follow. Findings then take
   the source-scan path from step 4, kept apart from project findings.

## Report pipeline

```
scan payload ──► buildFindings()            fad-findings/1        lib/reports/json-export.js
             └─► payloadExtras()            what the payload adds lib/reports/model/extras.js
                 buildReportModel(docs[])   vigievuln-report-model/1  lib/reports/model/
                      │
   ┌──────────────────┼────────────────────────┬──────────────────────────┐
   ▼                  ▼                        ▼                          ▼
 HTML views       first screen, print,     text templates             exports
 (browser)        tests (Node)             (alerts, diff)             (JSON, XLSX…)
 lib/reports/html/app/ (render, evidence,  lib/reports/text/          lib/reports/*-export.js
 annex, charts, dispatch, app)             lib/reports/delta/
```

- **The model** is computed once, in Node, from one or several findings documents (a portfolio
  with `report render`): scans (state, failures, limits, sources), targets (family, kind, counts,
  most affected components, end of life, the decision view of a system), actions (the remediation
  plan joined to the findings), maintenance, and the findings in **columns** with dictionaries. The
  details (every advisory record and occurrence, deduplicated; the inventories and chapters of the
  annexes) are a separate block, compressed above 96 KB and decoded when first needed.
- **Adapters** (`lib/reports/model/index.js`): `migrationSource` and `decisionSource` render the
  remediation model's `migration` changes and the decision view (`summary.systems`, per finding
  `sourcePackage`, `remediationGesture`) when the document has them, and derive them otherwise.
- **The overview charts** keep the rules of `lib/reports/charts.js`: `chartRows()` gives the rows
  as data, `model/charts-data.js` builds their input exactly as the previous report did.
- **The views are pure functions** `(context, route) → HTML`, escaping by default (`html` tagged
  template). The same files run in Node (first screen, print view, tests) and in the browser; the
  script and styles are concatenated, stripped of comments (`html/minify.js`) and hashed into the
  page's Content-Security-Policy: no request is possible at display time.
- **Templates** (`lib/reports/templates/`): declarative, validated, never code; the default
  VigieVuln template is one of them. Alert texts are logic-free templates (`lib/reports/text/`) over
  the delta model (`lib/reports/delta/`, `vigievuln-delta/1`); the watch alert JSON is its projection.
- **Watch pages** (`lib/reports/status/`, `lib/reports/fleet/`, served by `lib/watch/serve.js`) share
  the severity scale and the templates, not the report's script.
- **Parity.** `test/report-parity.test.js` renders every view of the new report for a corpus of every
  type of scan (`test/helpers/report-corpus.js`) and fails when a value the previous renderer shows is
  on no screen, or a chart differs; intentional removals would go in
  `test/report-parity-allowlist.json` (empty).

## The dependency record

`makeDepRecord()` creates the record every codec returns. The map of records is keyed by
ecosystem and coordinate; embedded and binary components keep location-specific keys. Main
fields: `ecosystem`, `ecosystemType`, `namespace`, `name`, `coordKey`, `provenance`;
`version` and `versions`; `scope`, `isDev`, `manifestPaths`; `via`, `viaPaths`, `depth` and
version-specific paths where the ecosystem provides them. A finding applies to one version:
attribution uses those version-specific paths, never "every manifest that names the
coordinate".

## Where to add things

| To add | Where | Also |
| --- | --- | --- |
| An ecosystem | a codec in `lib/codecs/<name>/` implementing `lib/codecs/codec.interface.js`, registered in `lib/codecs/index.js` | fixtures in `test/fixtures/`; the orchestrator needs no change |
| A data source | `lib/providers/<name>/index.js` (request builder, cache lifetime) and its parsing and matching beside it, registered in `lib/providers/index.js` | relay operations are validated in `lib/cache/resource/validate.js`; tests use a fake fetcher |
| A CMS or framework | a plugin in `lib/applications/plugins/` following `plugin.interface.js`, registered in `plugins/index.js` | [CMS-FRAMEWORKS.md](CMS-FRAMEWORKS.md) |
| A Linux distribution | its scope in `DISTRIBUTIONS` (`lib/system-inventory/advisories.js`); an independent source as an adapter in `lib/system-inventory/distribution-sources.js` | the [distribution table](IMAGES.md#supported-distributions) and [COVERAGE.md](COVERAGE.md) |
| A runtime or service | a JSON fingerprint in `data/fingerprints/`, imported literally in `data/fingerprints/index.js` | declare a `cveProduct` pair only when real CVE records use it |
| A report format | `lib/reports/`, from the shared finding model | |
| A view or fact of the HTML report | `lib/reports/model/` for the data, `lib/reports/html/app/` for its view; strings in `i18n.js` (both languages) | the parity test and its corpus |

## Rules a change must keep

- **Discovery, applicability and enrichment stay distinct.** Enrichment (NVD, EUVD, EPSS,
  KEV, GCVE, CERT-FR) never makes a package affected; a product name alone is not a package
  identity.
- **Per-version evidence survives merging.** Keep version-specific paths, scopes and source
  evidence when findings are merged, deduplicated or compared with a baseline.
- **Missing evidence is not a clean result.** Undetermined verdicts stay undetermined, in
  reports and in baseline differences.
- **One completeness rule.** A report is partial only when a unit to check has no check that
  counts from one of its required sources, or VigieVuln itself could not read or do something
  (`lib/freshness/`). A lane never decides that its data is too old: it reads it and passes its
  date. A source warning is a note (`kind: 'limit'`) once the verification exists; a new required
  check that no unit records is listed in `lib/freshness/from-scan.js` (REQUIRED_CHECKS).
- **One network door.** Every lookup goes through `lib/providers/index.js` (cache, proxy or
  direct). The only exception is the ADB loopback socket
  (`lib/system-inventory/android/adb.js`); the account and project client (`lib/service/`) and the
  watch's alert webhooks (`lib/watch/notify.js`) are not lookups of a data source. `--offline`
  makes no request; `test/offline-guarantee.test.js` checks it. That door also keeps the run's
  circuit per source (a source that keeps failing is not asked again), its time budgets and the
  cause of each unusable answer (`lib/providers/source-circuit.js`, `failure-cause.js`).
- **Nothing inspected is executed.** Parsers read bounded prefixes and sizes and refuse path
  traversal and links. Live Windows collection runs only the system's `reg.exe` and Windows
  PowerShell.
- **Source and image findings stay separate** in summaries and charts.
- **One remediation model.** The update-advice chapter, the JSON `remediation` collection and
  the XLSX sheet render `lib/findings/remediation-plan.js`: change the model, not one
  rendering.
- **Advisories are believed on fixed versions.** A version one source names is never cancelled by a source that names
  none (`lib/advisories/fixes.js`); published versions are then put to the same evidence
  (`lib/findings/published-releases.js`). "No fix" is said only when the last release is affected too, or when the
  distribution's records have none.
- **Modules loaded by the server.** The server repository loads some modules by path
  (`vigievuln/lib/<name>`), kept working by the `exports` map of `package.json`. After moving,
  renaming or removing a module, run `node scripts/check-server-modules.js ../server`.

## Tests

`npm test` runs the offline suite with a temporary `HOME`. A single file run directly with
`node --test` writes into the real `~/.config/vigie-vuln` and `~/.cache/vigie-vuln` (and would move a
real `~/.vigie-vuln`): give it a scratch `HOME` and no `XDG_*` / `VIGIEVULN_*_DIR` variables
(`env -u XDG_CONFIG_HOME -u XDG_CACHE_HOME HOME=$(mktemp -d) node --test test/<name>.test.js`). Tests use fixtures and fake providers;
network tests are opt-in.
