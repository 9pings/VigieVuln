# Usage

VigieVuln reads what you point it at (a project's manifests and lock files, an image, a disk, a
host inventory, a CMS installation) and matches its components against vulnerability advisory
sources, without building your project or running its code. It writes a report directory
(`./vigievuln-report/`: an HTML report, `findings.json`, `SHA256SUMS`) and keeps its cache and
configuration in `~/.vigie-vuln/`.

Below: how the commands are organised, the use cases, every option, recipes and configuration.
Images, systems and CMS have their own guides: [IMAGES.md](IMAGES.md),
[CMS-FRAMEWORKS.md](CMS-FRAMEWORKS.md).

## How the commands are organised

```text
vigievuln
├── scan <path|zip|descriptor.json>       scan a project: source tree, ZIP or dependency descriptor
├── system collect [root] -o <file>       write a portable inventory of a host, disk, image or device
├── system scan <input>                   assess an image, archive, filesystem, VM disk, inventory or SBOM
├── cache prepare <input> --output <file> online: build the offline archive for a descriptor or inventory
├── cache export | import <file>          copy the whole local cache to an archive, or merge one in
├── diff <baseline.json> <current.json>   compare two findings.json exports
├── watch <dir> --name|--id|--export      send a project's dependencies to hosted monitoring
├── project status | push                 list monitored projects, upload a reviewed descriptor
├── login | logout | whoami               account session (aliases of auth login | logout | status)
├── setup                                 choose the data sources: direct, hosted proxy or your server
├── config show                           print the saved configuration, credentials masked
└── serve-cache                           run a shared cache for other scanners
```

- Every command prints its options with `--help`; `vigievuln --help-all` shows every `scan` option.
- `scan` folds its on/off switches into two lists: `-d` (`--disable`) turns off what is on, `-a`
  (`--activate`) turns on what is off: `-d nvd,certs -a licenses`. The single flags (`--no-nvd`,
  `--licenses`…) still work. `-r` (`--report`) picks the outputs.
- `system scan` and `system collect` have their own options; a shared name means the same thing.
- Tool settings (`--set-nvd-key`, `--add-repo`, `--set-proxy-cache`…) are flags that exit at once.

### Exit codes and incomplete reports

| Code | Meaning |
| --- | --- |
| 0 | Done, no gate failed. |
| 1 | A gate failed: `--fail-on`, `--fail-on-new`, or a known-malicious package in production or embedded code (always blocks). `vigievuln` alone also exits 1 after its short help. |
| 2 | Usage or configuration error, an output not written, a cancelled scan, or a `--fail-on-incomplete` requirement not met. Wins over 1. |

A report is **incomplete** only when VigieVuln itself failed: a source it needed did not answer
and no current saved data covered it, a refresh or parse failed, a file could not be read, one
of its own limits cut a read short, or a step crashed. The report is still written; a banner and
chapter 0 name each failure, and `summary.scanReliable` is `false` in `findings.json`. The scan
is cancelled (exit 2, no report) only when a failure leaves no inventory or no source that
assessed anything, or when `--fail-on-incomplete` requires what a failure left incomplete.

Limits of the input or of the sources are not failures: no lock file, unknown versions, a
package only one source covers, a source your options exclude, saved data read offline. Chapter
0 lists them under **What was assessed**. Nothing that could not be assessed is shown as clean.

## Use cases

### Scan a project

Use it on a source tree, or a ZIP of it.

```bash
vigievuln scan ./my-project
vigievuln scan ./release.zip -e '^(com\.acme\.|@acme/)' --lang fr   # your packages left out; French
```

The report ranks vulnerabilities by known exploitation (CISA KEV), EPSS, then CVSS, and lists
end-of-life, obsolete, outdated and private dependencies, plus embedded JARs, native binaries,
vendored JavaScript, certificates and keys.

| Ecosystem | Codec id | Main files read |
| --- | --- | --- |
| Java | `maven`, `gradle` | `pom.xml`, embedded `.jar`/`.war`/`.ear`; `gradle.lockfile`, `build.gradle(.kts)`, `*.versions.toml` |
| JavaScript | `npm`, `yarn` | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| PHP | `composer` | `composer.json`, `composer.lock` |
| Python | `pypi` | `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `requirements*.txt`, `pyproject.toml` |
| .NET | `nuget` | `packages.lock.json`, `*.csproj`, `Directory.Packages.props`, `packages.config` |
| Go, Ruby, Rust | `go`, `ruby`, `cargo` | `go.mod`, `go.sum`, `go.work`; `Gemfile.lock`, `Gemfile`; `Cargo.lock`, `Cargo.toml` |
| C/C++ | `cpp` | `conanfile.txt`, `conan.lock`, Meson `subprojects/*.wrap`, `.gitmodules` |

No package manager runs. Without a lock file, npm, Python, Ruby and Rust manifests yield exact
pins only, and Gradle build files are read statically, which can differ from Gradle's own
resolution. The walk skips package stores, build output, VCS metadata and test fixtures
(`node_modules`, `target`, `.git`…), and the report lists them. Limits per ecosystem:
[COVERAGE.md](COVERAGE.md).

### Gate a CI pipeline

Use it in a pipeline to fail the job on findings.

```bash
vigievuln scan . --fail-on high --no-report                  # exit 1 on a high or critical finding
vigievuln scan . --fail-on kev --report-sarif vigievuln.sarif # known-exploited only; SARIF for code scanning
vigievuln scan . --fail-on critical --fail-on-incomplete     # also exit 2 when a failure left gaps
vigievuln scan . --report-json current.json --baseline main.json --fail-on-new   # new findings only
```

The gate counts production and embedded-binary findings, not development or suppressed ones, and
reports are written first. A known-malicious package (OSV `MAL-…`) always fails the run. With
`--fail-on-new`, only findings absent from `main.json` (the `findings.json` of an earlier run,
such as the last one on your main branch) fail the job: see
[Differential audits](#differential-audits). Limit: a finding of `UNKNOWN` severity never reaches
a severity level.

### Scan the images a project declares

Use it when the project ships container images.

```bash
vigievuln scan ./code --images         # dependencies plus the images of Dockerfile, Compose, Kubernetes files
vigievuln scan ./code --images-only    # the images alone, into ./vigievuln-report-images
```

Off by default. Images are read from their registry without Docker. `--images-only` keeps image
findings, often far more numerous, in a report of their own. Details: [IMAGES.md](IMAGES.md).

### Audit an image, a VM disk or a server

Use `system scan` for anything that is not a source tree.

```bash
vigievuln system scan nginx:1.27                # local Docker image, else pulled (--registry: no Docker)
vigievuln system scan ./image.tar               # docker save or OCI archive, rootfs tar or directory
vigievuln system scan ./server.qcow2            # VM disk: RAW, QCOW2, VHD, VHDX, VMDK, VDI (ext4)
sudo vigievuln system collect / -o server.json  # live server: inventory only, no network...
vigievuln system scan server.json               # ...assessed on your machine
```

The report covers the operating system and its packages (against the distribution's own
tracker), installed applications, runtimes and binaries. Distributions and limits:
[IMAGES.md](IMAGES.md#supported-distributions).

### Audit a Windows host

Collect on the host from an elevated terminal, then assess the inventory anywhere.

```powershell
vigievuln system collect -o C:\Audit\inventory.json
vigievuln system collect C:\ --root C:\Apps --include-users -o C:\Audit\inventory.json
```

```bash
vigievuln system scan inventory.json
```

Collection exports the registry hives with the host's own `reg.exe` and deletes them after
reading (`live-export` provenance). It walks Program Files and ProgramData; `--root` adds
directories on the system volume, `--include-users` the user profiles and their loaded hives.
The report lists installed software and missing security updates (Microsoft MSRC). Limit:
without elevation the registry part is missing and the inventory incomplete. Details:
[live Windows hosts](IMAGES.md#collect-a-live-windows-host), [Windows images](IMAGES.md#windows-images).

### Audit an Android image

Use it on the partitions of an Android build, or on a device.

```bash
vigievuln system scan ./android-root           # extracted root, or partition directories side by side
vigievuln system scan ./system.img             # raw or sparse ext4 partition image
vigievuln system collect --adb -o device.json  # a device, through an ADB server you already started
vigievuln system scan device.json
```

The system is assessed against the Android security bulletins by patch level; APKs and APEX
modules are listed as software. Limit: factory ZIPs, super partitions, EROFS and `payload.bin` are
refused, and ADB collection is not yet tested on a real device. Details:
[IMAGES.md](IMAGES.md#android).

### Audit a CMS site

WordPress, Drupal, Joomla, PrestaShop, TYPO3, Magento, SPIP, Symfony, Laravel, Ghost and Redmine
are detected by `scan` without options.

```bash
vigievuln scan ./site
vigievuln scan ./site --private-component wp-content/plugins/acme-internal
vigievuln scan ./my-wp-plugin --scan-context component    # one plugin, theme or extension
```

Each instance gets its own section (core, plugins, themes, modules); online, the publishers'
advisories are consulted, and private components are never sent to them. Limit: the `us` and `eu`
source profiles turn CMS plugins off. [Options](#application-inventory-experimental);
[coverage per product](CMS-FRAMEWORKS.md#coverage-and-its-current-limits).

### Air-gapped audit

Use it when the audited machine has no network and its source must not leave it.

```bash
# 1. Audited machine, offline: coordinates only, your own packages left out
vigievuln scan ./proj -e '^(com\.acme|internal)\.' --export-anonymized deps.json
# 2. Connected machine: fetch what this descriptor needs
vigievuln cache prepare deps.json --output vigievuln-cache.tar.gz
# 3. Audited machine: import, then scan with zero network access
vigievuln cache import vigievuln-cache.tar.gz
vigievuln scan ./proj --offline
```

`deps.json` holds coordinates, versions, scopes and Maven parent/BOM hints (image references with
`--images`), no paths or source. Offline, your packages cannot be told from public ones: exclude
them with `-e` and read the file before it leaves. For a system, `cache prepare` the collected
inventory, then `system scan <inventory> --offline`. Limit: keep the options and manifests
unchanged between phases; a dependency found only offline has no prepared data.

### Hosted VigieVuln proxy

Use the hosted VigieVuln service as your single data source, with VigieVuln's reviewed advisories
for Maven and npm. It needs a verified account at https://www.vigievuln.fr/account.

```bash
vigievuln login                                  # selects the official proxy if none is configured
vigievuln scan ./project                         # creates a proxy key on first use when needed
vigievuln scan ./project --proxy-cache vigievuln # for this scan only
vigievuln setup --mode direct --sources all      # back to direct sources
```

The proxy (`vigievuln` or `default`: `https://api.vigievuln.fr`) receives package coordinates and
vulnerability identifiers, never source code; private registries stay direct, and a failed proxy
request never falls back to a direct one. Answers are cached locally for up to four hours and
reused offline; VigieVuln advisories appear as `VV:CVE-…`. Unattended runs need a saved key
(`--set-proxy-cache-token`) or `VIGIEVULN_PROXY_CACHE_TOKEN`. Limit: when rate-limited, the CLI
waits at most 45 s per request; press S or Esc to go on with the data available.

### Project monitoring

Send a project's dependencies to the hosted service, which watches them for new advisories.

```bash
vigievuln login
vigievuln watch ./project --name 'My Project'        # collect locally, upload once
vigievuln project status                             # your projects and their ids
vigievuln watch ./project --id <project-id>          # update an existing project
vigievuln watch ./project --export deps.json         # review first: no login, no upload
vigievuln project push --file deps.json --name 'My Project'
```

`watch` uploads coordinates and versions (which can reveal private package names), never source,
paths or credentials; filter with `-e`, `--exclude-path`, `--ecosystem`. It uploads once: run it
again when dependencies change. A free account holds 1 project and 100 distinct direct
coordinates; the [terms](https://www.vigievuln.fr/terms) apply. Limit: Python and Gradle
inventories cannot yet tell direct dependencies reliably.

### Shared proxy-cache server (`serve-cache` / `--proxy-cache`)

Run one cache for a fleet of scanners: each public lookup is made once for all of them, and the
store survives restarts.

```bash
vigievuln serve-cache --host 0.0.0.0 --token "$CACHE_TOKEN" --nvd-key "$NVD_API_KEY"   # cache host
export VIGIEVULN_PROXY_CACHE_TOKEN="$CACHE_TOKEN"                                       # each scanner
vigievuln scan ./proj --proxy-cache http://cache-host:8321
vigievuln --set-proxy-cache http://cache-host:8321                                      # or save it
```

Only public data sources go through it; private registries stay direct. When an upstream source
fails, the server serves its last copy; its keys serve every client. `GET /__stats` shows
counters, `POST /__clear` empties the store (`~/.vigie-vuln-proxy-cache/`, one server per store).
Limit: plain HTTP does not encrypt the token; put TLS in front across an untrusted network.
[Options](#serve-cache).

### Private registries

Add your registries so that resolution, outdated checks and licenses reach private packages:
`maven`, `npm`, `pypi`, `ruby`, `go`, `nuget`, `composer`.

```bash
vigievuln --add-repo maven nexus https://nexus.acme.com/repository/maven-public/ --auth alice:s3cr3t
vigievuln --add-repo npm verdaccio https://npm.acme.com/ --token "$NPM_TOKEN"
vigievuln --list-repos
vigievuln --remove-repo npm verdaccio
vigievuln scan ./proj --repo npm=https://npm.acme.com/       # this scan only; repeatable
```

Registries are tried in order, the public one last. `--auth` sends Basic, `--token` Bearer; with
`--repo`, put credentials in the URL. PyPI and Ruby registries need the public JSON API, NuGet the
v3 API, Composer the v2 metadata API.

### Reports and exports

Pick the formats your readers and tools need.

```bash
vigievuln scan ./proj -r html,json,xlsx,sbom             # pick the formats
vigievuln scan ./proj --report-sarif out/vigievuln.sarif # one format, at a path you choose
```

| `-r` | Flag | Content | Default name (`scan` / `system scan`) |
| --- | --- | --- | --- |
| `html` | `--report-html [file]` | Self-contained HTML report | `cve-report.html` |
| `doc` | `--report-doc [file]` | The same report as Word-compatible `.doc` | `cve-report.doc` |
| `xlsx` | `--report-xlsx [file]` | Excel workbook | `findings.xlsx` / `report.xlsx` |
| `sbom` | `--report-sbom [file]` | CycloneDX 1.6 SBOM with vulnerabilities | `sbom.cdx.json` |
| `csaf` | `--report-csaf [file]` | CSAF 2.0 VEX | `csaf-vex.json` / `vex.csaf.json` |
| `json` | `--report-json [file]` | Every finding, coverage and summary | `findings.json` |
| `sarif` | `--report-sarif [file]` | SARIF 2.1.0 for GitHub and GitLab | `fad.sarif` / `findings.sarif.json` |

Without `-r` or `--report-*`, HTML and JSON are written; naming formats writes exactly those.
`SHA256SUMS` goes beside them (`sha256sum -c SHA256SUMS`). `--lang fr` translates the report and
CWE titles, never advisory text. Each report records its provenance and states in its Methodology
chapter what VigieVuln does not assess. The update-advice chapter, the `remediation` object of
`findings.json` and the Excel Remediation sheet list the changes to make per owner (project, CMS
instance, image, system).

#### Large reports

Findings are grouped by component (a system source package with the packages built from it). The
HTML and Word reports detail the 100 highest-priority advisories of each group and count the
others by severity; the exports keep every finding, those beyond the limit as compact entries
(`detail: "compact"`, counted in `summary.cve.compact`).

### Differential audits

Use it to see what changed between two audits.

```bash
vigievuln scan . --report-json this.json --baseline last.json   # adds the changes chapter
vigievuln diff audit-q1.json audit-q2.json --report-json delta.json
```

A finding is identified by advisory, ecosystem, coordinate and version: a version bump shows the
old finding fixed and the new one added. Findings missing because a source failed are unassessed,
not fixed. `--fail-on-new` counts new production and embedded CVE findings.

### Triage with `--ignore` and `--vex`

Use it to record accepted risks and vendor statements.

```bash
vigievuln scan . --ignore .vigievuln-ignore --vex vendor.csaf.json --fail-on high
```

```text
# .vigievuln-ignore: one rule per line; text after # is the reason shown in the report
CVE-2021-44228                          # this advisory everywhere
CVE-2022-22965 org.springframework:*    # only for these coordinates (glob)
GHSA-xxxx-xxxx-xxxx lodash              # aliases such as GHSA ids match too
* pkg:npm/left-pad@*                    # every advisory of a package, by purl glob
```

Coordinates are `group:artifact` (Maven), `vendor/package` (Composer), the package name, or a purl;
a global `*` rule triggers a warning. `--vex` suppresses what a CSAF VEX marks `known_not_affected`
or `fixed` for a product purl. Suppressed findings leave the chapters, SARIF and the gates, but
stay in JSON, Excel, SBOM and CSAF with their reason. `scan` only.

## Options reference

The options of `vigievuln scan`; the [other commands](#other-commands) follow. Each `-d <token>`
also exists as `--no-<token>` (`-d ruby-advisories` is `--no-ruby-advisories`), and each
`-a <token>` as `--<token>` (`-a cve-offline` is `--cve-offline`).

### Inputs and selection

| Option | What it does | Default |
| --- | --- | --- |
| `--ecosystem <list>` | `auto`, `all`, or [codec ids](#scan-a-project) | `auto` |
| `-d <codec>` | Skip an ecosystem; `-d js` skips npm and Yarn | all on |
| `-e, --exclude <regex>` | Leave out dependencies whose group or name matches | — |
| `--exclude-path <glob...>` | Skip sub-paths, gitignore-style, relative to the scanned root; repeatable | — |
| `-d default-excludes` | Also walk `node_modules`, `vendor`, build output, test fixtures | skipped |
| `--ignore-test` | Leave out test and development dependencies | off |
| `-d transitive`, `--transitive-depth <n>` | Maven transitive resolution, and its depth | on, `20` |
| `-d jars`, `-d binaries`, `-d retire`, `-d certs`, `-d hidden-text` | Skip embedded JARs, native binaries, vendored JavaScript (retire.js), certificates and keys, invisible Unicode runs in text files | on |
| `-d vendored-js-inventory` | List only vulnerable vendored JavaScript | on |
| `--cert-expiry-days <n>` | Warn about certificates expiring within n days | `90` |
| `-d eol`, `-a eol-support` | End-of-life check; also report versions out of active support | on, off |
| `-d all-libs` | Skip latest-version lookups (outdated chapter) | on |
| `-a licenses` (`--licenses`) | Detect licenses, check the copyleft policy | off |
| `-a typosquat` (`--typosquat`) | Flag npm and PyPI names one edit from a popular package (heuristic) | off |
| `--images` (`-a images`; `-d images` reverts) | Also scan the images the project declares | off |
| `--images-only` | Scan only those images, into `./vigievuln-report-images` | off |
| `--image-platform <os/arch[/variant]>` | Platform of a declared image that names none | `linux/amd64` |
| `--image-retire`, `--no-image-retire` | Scan JavaScript bundled in images with retire.js | off |
| `-t, --target <dir>`, `--force` | Extraction mode (below); `--force` replaces a non-empty directory | — |
| `-a snyk` | Run `snyk test` on the `-t` tree and merge its findings | off |

**Extraction mode.** `-t <dir>` writes a cleaned copy of the descriptors to `<dir>`: POMs reduced
to their dependencies, private ones removed, reactor modules linked, plus the other manifests and
lock files. It flags private modules (absent from every repository; not checked offline) and
stops, unless you also ask for an output, a gate, `--baseline` or `--snyk`. The source is never
changed.

**What leaves your machine.** Identity lookups of native binaries and of JARs without
`pom.properties` send a hash only. `--offline`, `-d binaries`, `-d jars` or `--exclude-path`
prevent them; `-e` prevents the JAR lookup when it matches the archive's group. Every source:
[DATA-SOURCES.md](DATA-SOURCES.md).

### Advisory sources

| Option | What it does | Default |
| --- | --- | --- |
| `--source-profile <profile>` | `all`; `us` or `eu`: only sources operated there (CMS plugins and binary identification off); `proxy`: everything through the configured proxy | `all` |
| `-d osv` | Skip OSV.dev | on |
| `-d osv-db`, `-a osv-db` | Matching against OSV advisories stored locally | on |
| `-d nvd`, `-d nvd-mirror` | Skip NVD enrichment; skip the fkie-cad NVD mirror fallback | on |
| `-a nvd-cpe-match` | Also match NVD CPE ranges; low precision, a triage aid | off |
| `-d epss`, `-d kev`, `-d euvd`, `-d gcve`, `-d certfr` | Skip EPSS, CISA KEV, ENISA EUVD, GCVE, CERT-FR | on |
| `-d packagist-audit`, `-d ruby-advisories` | Skip the Packagist feed (Composer), the Ruby advisory database | on |
| `--set-nvd-key <key>` | Save an NVD key: 50 requests per 30 s instead of 5 (or `NVD_API_KEY`) | — |

### Offline / cache control

| Option | What it does | Default |
| --- | --- | --- |
| `--offline` | No network access; local cache only, missing data reported | off |
| `--force-update` | Revalidate every source consulted, keeping cached data on failure | off |
| `--advisory-query-ttl <hours>` | Refresh an advisory lookup after this age (0 to 8760; 0: every scan) | `4` |
| `--reuse-stable-advisories`, `--no-reuse-stable-advisories`, `--stable-advisory-age-days <days>` | Advisories unchanged for this long are reused as they are; the `--no-` form refreshes them too | reuse, `365` |
| `-a cve-refresh`, `-a cve-offline` | Download the CVE list again; use the saved one only | — |
| `-a gcve-offline`, `-a osv-db-refresh`, `-a retire-refresh` | Saved GCVE data only; revalidate OSV lookups; ignore saved retire.js results | off |
| `--export-anonymized <file>` | Write the path-free descriptor and stop | — |

Older spellings still work: `--prepare-offline <file> --output <file>` (`cache prepare`),
`--import-anonymized <file>` (`scan <descriptor.json>`), `--export-cache`, `--import-cache`,
`--replace` (`cache export|import`). `--include-config` is ignored: an archive never holds the
configuration or keys.

### Outputs

| Option | What it does | Default |
| --- | --- | --- |
| `-o, --report-output <dir>` | Directory of outputs left at their default name | `./vigievuln-report` |
| `-r, --report <list>`, `--report-<format> [file]` | Formats to write, see [the formats](#reports-and-exports) | `html,json` |
| `-d report` (`--no-report`) | Write no file; the scan, summary and gates still run | — |
| `-d checksums` | Do not write `SHA256SUMS` | written |
| `--lang <code>` | Report language, `en` or `fr` | `en` |

### CI gating and triage

| Option | What it does | Default |
| --- | --- | --- |
| `--fail-on <level>` | Exit 1 when a production or embedded finding reaches `low`, `medium`, `high`, `critical`, or is known-exploited (`kev`) | `none` |
| `--fail-on-incomplete [list]` | Exit 2 when a failure left one of these incomplete: `inventory`, `advisories`, `recipes` (Symfony Flex), `sources` | all but `recipes` |
| `--baseline <file>`, `--fail-on-new` | Compare with an earlier `findings.json`; exit 1 on a new production CVE | — |
| `--ignore <file>`, `--vex <file>` | Suppress findings, see [Triage](#triage-with---ignore-and---vex) | — |

### Network and proxy

| Option | What it does | Default |
| --- | --- | --- |
| `--proxy <url>` | Send every request through a corporate HTTP(S) proxy (Node.js 24 or later, or the standalone binary); a `--proxy-cache` URL in the same command bypasses it | — |
| `--proxy-cache <url\|vigievuln\|default>` | Use a shared cache server or the hosted VigieVuln proxy | — |
| `--proxy-cache-token <token>` | Token or key for it (or `VIGIEVULN_PROXY_CACHE_TOKEN`) | — |
| `--set-proxy-cache <…>`, `--unset-proxy-cache`, `--set-proxy-cache-token <token>`, `--unset-proxy-cache-token` | Save or remove the proxy, its key | — |
| `--vigievuln-proxy [fr\|com]` | Older form of `--proxy-cache vigievuln` | — |
| `--allow-insecure-http` | Allow plain HTTP to the proxy for this run | off |
| `--retries <n>` | Retries before a source is unavailable, waiting 5+n s each | `5` |
| `--proxy-rate-limit-wait-ms <ms>` | Longest wait per request when the proxy rate-limits | `45000` |
| `--repo <eco=url...>` | Extra registry for this scan; repeatable | — |
| `--add-repo <eco> <name> <url>` (`--auth <user:pass>` or `--token <token>`), `--remove-repo <eco> <name>`, `--list-repos` | Save, remove, list registries ([details](#private-registries)) | — |

### Application inventory (experimental)

Options of the CMS and framework plugins; what each detects: [CMS-FRAMEWORKS.md](CMS-FRAMEWORKS.md).

| Option | What it does | Default |
| --- | --- | --- |
| `--app-plugins <list>` | `auto`, `none`, `all`, or plugin ids | `auto` |
| `--list-app-plugins` | List the plugin ids and exit | — |
| `--scan-context <kind>` | `source`, `installation`, or `component` (one plugin, theme or extension) | `source` |
| `--private-component <path>` | Mark a component private (relative path); repeatable | — |
| `--public-component <path=slug>` | Slug of a WordPress extension in a renamed directory; repeatable | — |
| `--wordfence-feed <file>`, `--wordfence-live` | Use Wordfence instead of WPVulnerability: a local v3 feed, or live (through a proxy holding a key, or with a client key) | off |
| `--wordfence-api-key <key>`, `--wordfence-feed-url <url>` | Client key (or `WORDFENCE_API_KEY`); another feed URL | — |
| `--drupal-advisories <file>`, `--prestashop-advisories <file>`, `--typo3-advisories <file>`, `--spip-advisories <file>` | Local snapshot instead of the live query | — |
| `--drupal-advisories-live [url]`, `--prestashop-advisories-live [url]`, `--typo3-advisories-live [url]`, `--spip-advisories-live [url]` | Live query; with a URL, from a mirror of the same API (online, the official API is queried without the flag) | official |
| `--wp-checksums <file>`, `--wp-checksums-live [url]`, `--wp-checksums-locale <locale>` | Compare WordPress core files with the official checksums (diagnostics, not CVEs) | off, `en_US` |
| `--max-advisory-age <duration>` | Refuse snapshots older than this (`72h`, `30d`) | — |

An invalid or unreadable snapshot stops the scan with exit 2. Formats: Drupal
`{ "queriedPackages": [...], "advisories": {...} }` (every package asked, those without
advisories included); PrestaShop and TYPO3 `{ "advisories": [...] }`; WordPress checksums
`{ "checksums": { "<file>": "<md5>" }, "version": "...", "locale": "..." }`. For
`--max-advisory-age`, a snapshot states its date in a top-level `collectedAt` or `generatedAt`, or
in `"_fadSnapshot": { "collectedAt": "..." }`.

### Display, help and configuration

| Option | What it does |
| --- | --- |
| `--verbose` | Progress per source; full error stack |
| `-h, --help`, `--help-all` | Common options, all options |
| `-v, --version` | Print the version (`-V` also works) |
| `--config <file>`, `--show-config` | Load defaults from a JSON file you trust; print the saved configuration |
| `--completion <bash\|zsh>` | Print a shell completion script |
| `--third-party-notices` | Print the licenses of bundled libraries |

### Other commands

#### `system scan`

Options shared with `scan` keep their meaning: sources, offline and cache, network, outputs,
gates, `--lang`, `--licenses`, `--exclude-path` and the CMS snapshot files. There is no `-d` or
`-a`: write `--no-osv`, `--no-nvd`, `--no-kev`, `--no-epss`, `--no-gcve`, `--no-euvd`,
`--no-certfr`, `--no-eol`, `--no-all-libs` in full.

| Option | What it does | Default |
| --- | --- | --- |
| `-r, --reports <formats>` | Formats to write (plural here) | `html,json` |
| `--registry` | Read the image from its OCI registry, without Docker | off |
| `--platform <os[(osversion)]/arch[/variant]>` | Platform to inspect, e.g. `linux/arm/v7`, `'windows(10.0.17763)/amd64'` | all |
| `--prefer-sbom` | With `--registry`: use an attached publisher SBOM, else the layers | off |
| `--registry-auth <file>` | Credentials JSON `{registry, username, password, token, authOrigins}`; no credential helper runs | `VIGIEVULN_REGISTRY_*` |
| `--docker-socket <path>` | Docker Engine socket | `/var/run/docker.sock` |
| `--inventory`, `--sbom` | Force the input type | detected |
| `--definitions <dir>` | Bind the image declarations of this source tree, by exact digest | — |
| `--export-inventory <file>` | Also save the portable inventory | — |
| `--prepare-cache <file>`, `--cache-dir <dir>` | Write an offline archive for an inventory (what `cache prepare` runs); use another cache directory | — |
| `--enrich <sources>` | `nvd,kev,epss,gcve,euvd,certfr` or `none` | all six |
| `--no-distro-advisories`, `--no-publisher-advisories` | Skip distribution trackers, publisher feeds | on |
| `--eol-support`, `--no-eol-support` | Also report versions out of active support | on |

Advanced, see [IMAGES.md](IMAGES.md): `--insecure` (HTTP registries), `--expected-digest
<digest>` (an SBOM must describe this image), `--distribution <id:release>`, `--advisory-config
<file>`, `--import-advisories <file>`, `--snapshot-complete`, `--sync-advisories` (distribution
advisory snapshots), `--limits <file>` (resource limits).

#### `system collect`

| Option | What it does | Default |
| --- | --- | --- |
| `[input]` | Filesystem root, Docker or OCI archive, or VM disk | `/`; on Windows, the system volume |
| `-o, --output <file>` | Inventory to write (required) | — |
| `--exclude-path <path...>` | Directories to leave out (the collection kit, a data volume) | — |
| `--images`, `--projects <dir>` | Inspect local images the collected projects declare; look for declarations only here | off |
| `--docker`, `--docker-socket <path>` | Collect every image of the local Docker Engine, through this socket | off, `/var/run/docker.sock` |
| `--image <path...>` | Add image archives, OCI layouts or extracted directories | — |
| `--root <path...>`, `--include-users` | Windows: application directories on the system volume; user profiles and hives | — |
| `--adb [serial]` | Android: collect through an ADB server already running here | — |

#### `cache`, `watch`, `project`, `login`

`cache prepare <descriptor|inventory> --output <archive>` takes the `scan` source options
(`--images`, `--proxy-cache`, `--wordfence-live`…). `cache export <file>` writes the whole local
cache, without configuration or keys. `cache import <file>` merges, keeping the newest entry;
`--replace` replaces the cache and keeps a backup unless `--force`. Both take `--config`,
`--source-profile`, `--proxy-cache`, `--vigievuln-proxy` and `--cache-dir` to pick the cache (a
proxy has its own), and `--verbose`.

`watch <dir>` takes `--name <name>`, `--id <id>` or `--export <file>` (see
[Project monitoring](#project-monitoring)) and the `scan` filters `-e`, `--exclude-path`,
`--ecosystem`, `--no-default-excludes`, `--ignore-test`. `project push --file <descriptor>`
takes `--name` or `--id`; `scan <dir> --prepare-project <file>` is the older way to write the
descriptor. `login` accepts `--allow-insecure-http` for a server on plain HTTP.

#### `setup` and `config`

| Command or option | What it does |
| --- | --- |
| `setup` | Interactive choice of sources, with an optional seed download |
| `--mode <direct\|official\|server>`, `--sources <all\|us\|eu>`, `--server-url <url>` | Same choice without prompts |
| `--seed`, `--seed-url <url>` | Download a cache seed and merge it (`--seed-url`: direct mode) |
| `--accept-terms <version>`, `--allow-insecure-http` | Accept this terms version; allow a server on HTTP |
| `config show` | Print the configuration, credentials masked |

Without a terminal, `setup` uses an existing session or `VIGIEVULN_EMAIL` and `VIGIEVULN_PASSWORD`.

#### `diff`

`--report-json <file>` writes the differences (`fad-diff/1`); `--fail-on-new` exits 1 on a new
production CVE finding, 2 when the baseline cannot tell.

#### `serve-cache`

| Option | What it does | Default |
| --- | --- | --- |
| `--port <n>`, `--host <address>` | Listen address; `0.0.0.0` shares it (use `--token`) | `127.0.0.1:8321` |
| `--token <token>` | Require this token on every endpoint but `/__health` | — |
| `--cache-dir <dir>` | Store directory | `~/.vigie-vuln-proxy-cache` |
| `--ttl <seconds>`, `--no-swr` | Override every source's lifetime; refetch an expired entry before answering instead of serving it while it refreshes | OSV 12 h, NVD and endoflife.date 7 days, WPVulnerability 4 h, others 24 h |
| `--max-body-mb`, `--max-transfer-mb`, `--max-store-mb`, `--max-entries <n>` | Largest stored response, largest upstream response, store budget, entries | `32`, `1024`, `2048`, `10000` |
| `--upstream-timeout <seconds>`, `--max-concurrent <n>` | Upstream deadline, simultaneous transfers | `120`, `16` |
| `--nvd-key`, `--wordfence-key`, `--github-token` | Keys added upstream for every client | environment |
| `--upstream-proxy <url>` | Corporate proxy for the server's requests | — |
| `--seed <manifest.json>`, `--trust-key <public.pem>`, `--seed-only` | Fill the store from a VigieVuln dump, require its signature, exit after seeding | — |

## Recipes

```bash
# CI job: SARIF for code scanning, block critical and new findings
npm install -g vigievuln
NVD_API_KEY="$NVD_API_KEY" vigievuln scan . -o out -r json,sarif --fail-on critical \
  --baseline baseline/findings.json --fail-on-new     # keep main's out/findings.json as next baseline

# Offline machine fed from a connected one (the source may be on both)
vigievuln scan ./proj                                        # connected machine
vigievuln cache export vigievuln-cache.tar.gz
vigievuln cache import vigievuln-cache.tar.gz                # offline machine
vigievuln scan ./proj --offline

# Prove that an offline scan makes no network request (Linux)
unshare -rn vigievuln scan ./proj --offline -o ./airgap-report

# Image prepared online, assessed offline
vigievuln system scan alpine:3.20 --registry --platform linux/amd64 --export-inventory alpine.json
vigievuln cache prepare alpine.json --output alpine-cache.tar.gz
vigievuln cache import alpine-cache.tar.gz                   # offline machine
vigievuln system scan alpine.json --offline

# Server with containers, gated on incomplete inventories
sudo vigievuln system collect / --docker --exclude-path srv/data -o /mnt/audit/web01.json
vigievuln system scan /mnt/audit/web01.json --fail-on high --fail-on-incomplete inventory,sources

# CMS site offline, with a dated Drupal snapshot
vigievuln scan ./drupal-site --drupal-advisories ./drupal-advisories.json --max-advisory-age 30d --offline

# Monthly audit with history
vigievuln scan ./proj -o reports/2026-12 -r html,json,xlsx --baseline reports/2026-11/findings.json
vigievuln diff reports/2026-06/findings.json reports/2026-12/findings.json
```

From a source checkout, `node scripts/test-offline-docker.cjs` runs the export, prepare and
offline cycle in a container without network (needs Docker).

## Configuration file and environment variables

For each option, the first of these layers that sets it wins:

1. flags on the command line;
2. a JSON file you select with `--config <file>`;
3. `VIGIEVULN_ENV`: a string of flags, or the path of a file holding them;
4. `~/.vigie-vuln/config.json`, written by `setup`, `--set-*` and `--add-repo`.

A file in the scanned repository is never loaded on its own: select only configuration you
trust. `registries` and `excludePath` are merged across layers. In a JSON file, keys are option
names in camelCase, `--no-x` is `"x": false`, and `source` names the project:

```json
{
  "source": "./my-project",
  "exclude": "^(com\\.acme|client)\\.",
  "excludePath": ["packages/legacy/**", "**/fixtures/**"],
  "disable": "certs,hidden-text",
  "failOn": "high",
  "nuget": false,
  "registries": { "npm": [{ "name": "verdaccio", "url": "https://npm.acme.com/", "token": "…" }] }
}
```

```bash
vigievuln scan --config ./ci/vigievuln.json
VIGIEVULN_ENV='--fail-on high -d nuget' vigievuln scan ./proj
```

| Variable | Use |
| --- | --- |
| `VIGIEVULN_ENV` | Default flags for `scan` and `system scan` (older name `FAD_CHECKER_ENV`) |
| `NVD_API_KEY` | NVD API key |
| `VIGIEVULN_PROXY_CACHE_TOKEN` | Hosted proxy key or shared cache token (older name `FAD_PROXY_CACHE_TOKEN`) |
| `WORDFENCE_API_KEY` | Wordfence key |
| `GITHUB_TOKEN` | Authenticates the CVE list download from GitHub; `serve-cache` adds it upstream |
| `VIGIEVULN_EMAIL`, `VIGIEVULN_PASSWORD` | Sign-in for `setup` without a terminal |
| `VIGIEVULN_REGISTRY_HOST`, `_USER`, `_PASSWORD`, `_TOKEN` | OCI registry credentials for `system scan` without `--registry-auth` |
| `GOWORK` | Go workspace file, as for Go (`off` ignores `go.work`) |
| `TMPDIR` | Temporary space; decoding a VM disk needs room |

`~/.vigie-vuln/` holds the cache (`cache.sqlite`), the configuration (`config.json`, mode 0600)
and the account session; `~/.vigie-vuln-proxy-cache/` is the store of `serve-cache`.

## Where to read more

- [IMAGES.md](IMAGES.md): images, hosts, VM disks, Windows and Android: inputs, supported
  distributions, limits.
- [CMS-FRAMEWORKS.md](CMS-FRAMEWORKS.md): CMS and framework detection, advisory sources, coverage.
- [DATA-SOURCES.md](DATA-SOURCES.md): every data source, its use, and what it receives.
- [COVERAGE.md](COVERAGE.md): what is supported per ecosystem and platform, with its limits.
- [ARCHITECTURE.md](ARCHITECTURE.md): how VigieVuln works inside.
