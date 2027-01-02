# Usage

VigieVuln reads what you point it at (a project's manifests and lock files, an image, a disk, a
host inventory, a CMS installation) and matches its components against vulnerability advisory
sources, without building your project or running its code. It writes a report directory
(`./vigievuln-report/`: an HTML report, `findings.json`, `SHA256SUMS`) and keeps its configuration
in `~/.config/vigie-vuln/` and its cache in `~/.cache/vigie-vuln/` (Linux; see
[Where VigieVuln keeps its files](#where-vigievuln-keeps-its-files) for macOS and Windows).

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
├── watch list|add|update|rm|check|show|schedule|defaults
│                                         keep named projects under watch, with alerts
├── system watch <same verbs>|collect|hooks
│                                         the same for this host, inventories and images
├── project status | push                 list hosted projects, upload a reviewed descriptor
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

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, no gate failed. |
| 1 | A gate failed: `--fail-on`, `--fail-on-new`, or a known-malicious package in production or embedded code (always blocks). `vigievuln` alone also exits 1 after its short help. |
| 2 | Usage or configuration error, an output not written, nothing at all could be checked, or a requirement of `--fail-on-incomplete`, `--freshness strict` or `--fail-on kev` not met (the report is written). Wins over 1. |

### Freshness and completeness

**The rule.** Every package/version a scan must check carries, for each source, the date of its last
successful check, made during this scan or saved by an earlier one. An answer "nothing known" (a 404,
an empty list) is a check. A report is **complete** when every unit it must check has a check that
counts, and it says one date, the oldest of them:

```
✔ Complete as of 2026-12-22 · 1,240 packages checked
✔ Complete as of 2026-12-18 (NVD) · 1,240 packages checked          the late source is named
✔ Complete as of 2026-11-26 · 1,240 packages checked · archive of 2026-11-27
✔ Complete as of 2026-12-24 · 4,782 packages checked · inventory of 2026-12-20   system scan of a collected inventory
```

A collected inventory older than its limit (`--max-age inventory=<n>d`, 30 days by default, whatever
the strategy) adds "older than 30 d: collect it again"; its results stand.

Online or offline, the same words: the date says how recent the data is. Otherwise the report is
**partly checked**, and one statement says how many units were not checked, where, why, and what to
do; the rest of the report stands:

```
✔ Checked as of 2026-11-26: 139 of 206 packages
⚠ Not checked: 67 of 206 packages (npm, node:22-alpine) — not in the saved data — the rest stands · to do: `vigievuln cache prepare` on a connected machine, then `cache import`
```

The terminal prints this statement in three lines at most (one note: a complementary check not done,
units not checkable); the HTML report shows it as its badge and, when partly checked, one banner;
"What was assessed" holds the table per source and the lists, folded; `findings.json` holds all of it
(below). `--quiet` keeps only the findings and the statement.

**Three words.** *Checked*: one of the unit's required sources has a check that counts. *Not
checked*: none has (the source did not answer and nothing saved counts, the saved data lacks it, the
time budget was spent, the check is older than the limit): the report is partial for that unit and its
target only. *Not checkable*: no source can check it — version unknown, private package, a package no
public registry knows, no source for its kind (an unsupported distribution), a source your options
exclude, no identity a source knows. Not checkable never makes a report partial, under any strategy.

**What is required, per unit** (one of the sources listed suffices; the others are complementary and
never leave a unit unchecked):

| Unit | Required (any one) | Complementary |
| --- | --- | --- |
| npm, Maven/Gradle, PyPI, Go (modules of a binary too), Cargo, NuGet | OSV | CVE list, VigieVuln advisories, GCVE, GitHub (Go) |
| RubyGems | OSV or RubySec | CVE list |
| Composer | OSV or the Packagist advisories | CVE list, Drupal advisories |
| C/C++ (ConanCenter, submodules, wraps) | the CVE records, or OSV by repository | NVD configurations |
| Runtime or service outside the package manager | the CVE records' affected entries | NVD configurations |
| Distribution package (dpkg, apk, rpm) | the distribution's advisory data (its OSV data, Wolfi secdb, Red Hat errata), Azure Linux OVAL, a vendor's own feed (nginx) | Debian tracker, Freexian, Red Hat OVAL, Alpine tracker, Chainguard OSV (Wolfi, Chainguard OS) |
| WordPress core, plugin, theme | WPVulnerability or Wordfence | — |
| Windows build, Android patch level | MSRC guides; Android bulletins | — |
| Exploitation of a CVE found | KEV | EPSS, EUVD, CERT-FR |
| Rating of a CVE found | NVD, EUVD, the CVE record's own metrics or the advisory's own rating | — |

End-of-life dates and registry metadata (latest versions, deprecations, licences) never make a report
partial: a finding from such data carries its own date.

**Age never removes data.** A saved answer is always read, whatever its age: a vulnerability known
twenty days ago is still one. Its age only decides whether its check *counts*. Past the limit, the
results stay in the report, dated, and the statement says the units were not checked:

```
⚠ Beyond the limit asked for (1 h): 3 of 3 packages — results given from the data of 2026-12-22
```

**Strategies** (`--freshness`; `--offline` is `--freshness offline`):

| Strategy | Network | Asks a source again | A saved check counts until | Partly checked |
| --- | --- | --- | --- | --- |
| `online` (default) | yes | past refresh-after | max-age | report written, exit 0 |
| `cached` | yes | only what is missing or past max-age | max-age | report written, exit 0 |
| `offline` | no | never | always (or an explicit `--max-age`) | report written, exit 0 |
| `strict` | yes | past refresh-after | refresh-after | report written, exit 2 |

**Durations** by family, `refresh-after` / `max-age`: advisories (OSV, NVD, the CVE list, the
distributions, the CMS feeds…) 6 h / 7 d; signals (KEV, EPSS) 24 h / 7 d; lifecycle 7 d / 30 d;
registry 24 h / 30 d; inventory (a watched system's collection) 30 d. Facts bound to one published
version (a POM, a checksum, a module path) never expire. `--refresh-after` and `--max-age` take a
duration with its unit (`90s`, `30m`, `6h`, `7d`, `0`, `never`), without key for the families that
count, or `family=` / `source=` (`--max-age kev=72h`, `--refresh-after nvd=24h,cveproject=never`;
repeatable). `--refresh-after 0` asks every source again. An explicit `--max-age` is a firm limit,
offline too; a check obtained during the run always counts, a limit of `0` included. The `offline` strategy,
whatever chose it (`--offline`, `--freshness offline`, the configuration's preset), sends no request at all.
The configuration file can hold the same, durations written as strings with their unit (a bare number is refused):

```json
{ "freshness": { "preset": "online", "refreshAfter": { "nvd": "24h" }, "maxAge": { "kev": "72h" } } }
```

**When a source does not answer**, the scan sends one capped attempt (30 s, no retry) when a saved
copy is at hand, then uses the saved copy; without network at all one line says so and no source is
asked again. A source that stays silent is reported by the units it left unchecked, never as a
failure of its own; a refusal (key, terms, quota) names its remedy.

**Exit codes.** The report is always written. Exit `2` when nothing at all could be checked; under
`--fail-on-incomplete [inventory,advisories,recipes,sources]` or the `strict` strategy, when the report
is partly checked for those capabilities; under `--fail-on kev`, when the exploitation of a CVE found
could not be checked. A scan is cancelled (exit 2, no report) only when a failure leaves no inventory.
CI recipes:

```bash
vigievuln scan . --fail-on high --freshness strict          # nothing older than 6 h counts; partial → exit 2
vigievuln scan . --fail-on high --max-age 3d --fail-on-incomplete
vigievuln scan . --offline --max-age 30d --fail-on-incomplete  # air gap: an archive older than 30 days fails
```

**`findings.json` `verification`** (schema `vigievuln-verification/1`): `state` (`complete` or
`partial`), `asOf` and `asOfSource`, `checkedAt`, `policy` (strategy, durations, whether a limit was
explicit), `coordinates` (`total`, `verified`, `unverified`, `notCheckable`), `exploitation`,
`nothingChecked`, `archive`, `inventory` (`collectedAt`, `maxAge`, `older`), `sources[]` (role, units, `asOf`, `newest`, `notAnswered`), `unverified[]` (by cause,
source, scope and target, every item listed), `complementaryNotDone[]`, `notCheckable[]`, `targets[]`
and `units[]`: every unit with the date of each source's check, its state and the source that
satisfied it. `summary.complete` is `state === 'complete'`; `summary.scanReliable` is its former name,
kept for this minor version.

**Watch and diff** settle a finding unit by unit: a finding gone is resolved only when its package was
checked this time, by each source that detected it, against data at least as recent as the check that
established it. A partial check resolves what it checked and nothing else; a package that was not
checked keeps its findings followed. The same rule decides `diff`, `--baseline` and `--fail-on-new`.

**Former options**, accepted for this minor version with one notice: `--force-update` (`--refresh-after
0`), `--advisory-query-ttl <h>` (`--refresh-after advisories=<h>h`), `--max-advisory-age <d>`
(`--max-age <d>`: it no longer removes data), `-a cve-refresh` (`cveproject=0`), `-a cve-offline`
(`cveproject=never`), `-a gcve-offline` (`gcve=never`), `-a osv-db-refresh` (`osv=0`), `-a
retire-refresh` (`retire=0`); `--reuse-stable-advisories`, `--no-reuse-stable-advisories` and
`--stable-advisory-age-days` are ignored (a record unchanged for a year is reused by the policy).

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
| JavaScript | `npm`, `yarn` | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` |
| PHP | `composer` | `composer.json`, `composer.lock` |
| Python | `pypi` | `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `requirements*.txt`, `pyproject.toml` |
| .NET | `nuget` | `packages.lock.json`, `*.csproj`, `Directory.Packages.props`, `packages.config` |
| Go, Ruby, Rust | `go`, `ruby`, `cargo` | `go.mod`, `go.sum`, `go.work`; `Gemfile.lock`, `Gemfile`; `Cargo.lock`, `Cargo.toml` |
| C/C++ | `cpp` | `conanfile.txt`, `conan.lock`, Meson `subprojects/*.wrap`, `.gitmodules` |

No package manager runs. Without a lock file, npm, Python, Ruby and Rust manifests yield exact
pins only, and Gradle build files are read statically, which can differ from Gradle's own
resolution. The same goes for the packages a `package.json` declares and its lock file lacks, or holds only
in versions the manifest excludes: a note gives their number.
A name that can be a workspace member in an excluded directory is listed as not assessed. The walk skips package stores, build output, VCS metadata and test fixtures
(`node_modules`, `target`, `.git`…), and the report lists them. Limits per ecosystem:
[COVERAGE.md](COVERAGE.md).

End of life comes from endoflife.date: frameworks found in the lock files (Spring, Angular,
React, Vue, Next.js, Nuxt, Express, Electron, Symfony, Laravel, Django, Rails…; the Rails gems
make one row), the PHP version a Composer project declares, and the Ruby, Node.js and Python
versions declared next to the manifests or in their parent directories up to the scanned root:
`.ruby-version`, `.node-version`, `.nvmrc`, `.python-version`, `.tool-versions`, `runtime.txt`
(`python-…`), `RUBY VERSION` in `Gemfile.lock`, `Pipfile.lock`, and `volta.node` and
`engines.node` in `package.json`. An alias (`lts/*`, `node`, `system`) or another interpreter
(JRuby, PyPy) gives no verdict. A range such as `engines.node` gives one only when even the newest
version it allows is end of life (`^16`, `16.x`, `<19`); an open range (`>=18`) gives none. In one
directory the version files decide over `Gemfile.lock`, `Pipfile.lock` and `engines`, and when they
disagree the newest version is assessed.

### Gate a CI pipeline

Use it in a pipeline to fail the job on findings.

```bash
vigievuln scan . --fail-on high --no-report                  # exit 1 on a high or critical finding
vigievuln scan . --fail-on kev --report-sarif vigievuln.sarif # known-exploited only; SARIF for code scanning
vigievuln scan . --fail-on high,eol                         # also exit 1 on an end-of-life runtime or framework
vigievuln scan . --fail-on critical --fail-on-incomplete     # also exit 2 when the report is partly checked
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

Without Node.js on the server, the shell collector copies the files to assess:
[IMAGES.md](IMAGES.md#collect-without-nodejs-shell-collector).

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
vigievuln system scan ./system.img             # disk, super or partition image (ext4 or EROFS, raw or sparse)
vigievuln system scan ./ota.zip                # factory ZIP, full OTA ZIP or payload.bin
vigievuln system collect --adb -o device.json  # a device, through an ADB server you already started
vigievuln system scan device.json
```

The system is assessed against the Android security bulletins by patch level; APKs and APEX
modules are listed as software. A directory of `.img` files is read too.
Limit: incremental OTA archives are refused, and ADB collection is not yet tested on a real device. Details:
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
vigievuln scan ./proj -e '^(com\.acme|internal)\.' --offline   # the same -e as step 1
```

`deps.json` holds coordinates, versions, scopes and Maven parent/BOM hints (image references with
`--images`), no paths or source. Offline, your packages cannot be told from public ones: exclude
them with `-e` and read the file before it leaves. For a system, `cache prepare` the collected
inventory, then `system scan <inventory> --offline`. Limit: keep the options and manifests
unchanged between phases; a dependency found only offline has no prepared data. A `watch` entry
takes its exclusions from `"exclude"` in config.json (`watch add --exclude` applies to `--hosted`
only).

Offline the saved data is used as it is, whatever its age, and the report says the date of the oldest
check: see [Freshness and completeness](#freshness-and-completeness). A package the saved data lacks is
"not checked" there, with the remedy.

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
request never falls back to a direct one, except for NVD (below). Answers are cached locally for
up to four hours and reused offline; VigieVuln advisories appear as `VV:CVE-…`. Unattended runs need
a saved key (`--set-proxy-cache-token`) or `VIGIEVULN_PROXY_CACHE_TOKEN`. Limit: when rate-limited,
the CLI waits at most 45 s per request; press S or Esc to go on with the data available.

When a source does not answer through the proxy, see [When a source does not
answer](#when-a-source-does-not-answer).

NVD records are often answered by the service from its own copy of the fkie-cad mirror, without a
request to NVD, when the copy is recent enough for the record. Such a record is dated by the mirror
release it comes from, not by the time of the scan: the report's data-source table says "N from the
NVD mirror release of <date>", and `nvdRecordEvidence` in `findings.json` carries `via`
(`fkie-cad/nvd-json-data-feeds@<release>`) and `fetchedAt` (the release time).

#### What the proxy's answers mean

The service names each refusal with a code (the CLI also recognises the texts of older servers).
What the scan prints, and what it does:

| Code | Printed cause (abridged) | What the scan does |
| --- | --- | --- |
| `unauthorized`, `session_required` | the proxy key is missing, invalid, expired or revoked / an account session is required | stops every lookup through the proxy; remedy: a new key (`--set-proxy-cache-token`) or `vigievuln login` |
| `terms_required` | the account has not accepted the current terms | same; remedy: `vigievuln login` |
| `key_scope`, `session_scope`, `verified_key_required`, `account_required` | the key was used outside the proxy API / a session token instead of a proxy key / the proxy accepts only keys of a verified account / the key is tied to no account | same, with the matching remedy |
| `CLI_UPGRADE_REQUIRED` (426) | this VigieVuln version is older than the proxy accepts | same; remedy: `npm install -g vigievuln@latest` |
| `rate_limited` (429) | the request quota of this proxy key was reached | every request waits for `Retry-After` (within 45 s per request) |
| `upstream_quota` | this proxy key's hourly allowance of requests to the sources is spent; answers the proxy already holds still come | printed once; only the request that got it waits, when `Retry-After` fits its budget; the source is not counted as failing (no "not asked again"); a lookup left without data keeps the report incomplete |
| `budget_exhausted` | the proxy's request budget towards the source is exhausted (a server-side limit, not your key) | that source waits (two retries at most); three failed lookups stop it |
| `source_rate_limited` | the source rate-limited the proxy moments ago | that source waits for `Retry-After`, or its next lookups are not sent before it ends; never stops the source |
| `capacity_reached`, `overloaded` | the proxy is at its capacity of concurrent requests / overloaded | waited for (`Retry-After`), counted as a failure only when the lookup ends refused |
| `mirror_not_ready` | the proxy's own copy of the source is not ready yet | retried after `Retry-After`; the next lookups of the source wait for it |
| `source_unavailable` | the source gave the proxy no usable answer; the proxy asks it again in N s | that source only waits for `Retry-After` (other sources go on), also for its next lookups |
| `bulk_unavailable` (410) | the proxy no longer relays this bulk download | remedy: update VigieVuln, current versions use targeted lookups |
| `source_not_found` (404/410), `not_in_mirror` | the source has no such entry | an answer, not a failure |
| `internal_error` | the proxy failed (HTTP 500, reference …) | an outage of the proxy; report the reference if it persists |

### When a source does not answer

- **A source that keeps failing is not asked again.** After three lookups of one source have
  failed with no usable answer in between (5xx, an exhausted proxy budget, 403, no network), the
  source is not asked again during the scan. One line says so at once, with the probable cause
  and the remedy (`--no-nvd`, `--set-nvd-key`, retry later…). Its remaining lookups use the cache
  when it holds them. NVD and its mirror are then asked directly when the scan may do so (a
  project scan whose source profile is not `proxy`); a system scan through a proxy never asks a
  source directly and goes on without it.
- **A refusal by the proxy itself stops every lookup through it at the first answer**: unknown or
  revoked key, current terms not accepted (`vigievuln login`), a session token instead of a proxy
  key, an outdated CLI. The line names the cause from the proxy's answer.
- **Rate limits.** A `Retry-After` is honoured for that source only: its next requests wait for
  it (within the 45 s budget of each request) or are not sent; the other sources go on. Through the
  hosted proxy the same holds for a source the proxy reports unavailable or rate-limited; the
  key's hourly allowance holds back no other lookup ([codes](#what-the-proxys-answers-mean)).
- **Saved data at once.** When the cache holds an older answer, the source is asked once, within
  30 s and without retry; if that fails, the saved answer is used at once, with its date in the
  report. A proxy answer that holds saved data because its own refresh failed is used as it is,
  never waited for. Without network at all, one line says so and no source is asked again.
- **Time budgets.** `--timeout 15m` stops all lookups after fifteen minutes of running time (a
  suspended machine does not count); `--source-timeout nvd=5m,freexian=2m` stops one source. The
  scan goes on with what it has, writes its report and says which units were not checked (cause:
  time budget). Everything fetched is cached: the next run asks only for the rest.
- **Sleep.** A request in flight while the machine slept is sent again once on resume.
- **Progress.** Every 30 s a system scan prints the stage, its running time, the requests done out
  of the total where known, and the lookups of each source so far.
- **Classification.** A source that does not answer is said by the units it left unchecked
  ([Freshness and completeness](#freshness-and-completeness)), never as a failure of its own.

### Watch projects and systems

Keep a project or a system under watch and be alerted when its vulnerabilities change: see
[Watch](#watch).

```bash
vigievuln watch add shop ./shop --mail ops@example.org && vigievuln watch schedule 6h
```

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
counters, `POST /__clear` empties the store (`serve-cache/` of the cache directory, one server per store).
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
| `html` | `--report-html [file]` | Self-contained HTML report ([the report](#the-html-report)) | `cve-report.html` |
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

#### The HTML report

One self-contained page, readable offline: no request at display time (a Content-Security-Policy
with hashes forbids any), French and English both embedded (`--lang` picks the default, the reader
switches), light, dark or automatic theme, print and PDF from the browser (cover page, running
footer). A menu reads in three steps:

- **Read**: the overview (the two families, code source and images and systems, side by side and
  never summed: totals, severity bar, known exploited, fixes, end of life; the first three actions of
  each family; three charts per family on one line), the targets (each project, CMS instance, image
  or system with its own page and tabs: actions, findings, charts, maintenance, what was assessed),
  and the charts page. Every chart of the previous report is kept, with its double ring, its question
  and its rules; each copies as a PNG, downloads as SVG or PNG and has its data table.
- **Act**: the remediation plan (exploited, then critical, then migrations off an end-of-life
  release, then the rest), with select all, per target and per action; a target or a selection
  copies as a short prompt for an AI agent (goal, the facts the agent cannot know, how to check with
  VigieVuln; the method and the result are the agent's), a Markdown ticket, JSON or CSV. The findings
  view filters, sorts and groups (component, target, advisory, source package) thousands of findings
  in a virtual list; a finding opens a side panel with everything recorded about it, down to its
  complete record. Maintenance and changes (with `--baseline`).
- **Check**: what was assessed (failures of VigieVuln apart from the limits of inputs and sources),
  inventories and context (descriptors parsed, ignored directories, licences, unmanaged components,
  application instances, images and systems, end-of-life declarations, configuration, data sources,
  warnings), appendices.

Severity is never a colour or a sign alone: each level has a sign, a word and a badge (💣 Critical,
🚨 High, ⚠️ Medium, 🔔 Low, ℹ️ Unrated; in French Critique, Majeure, Modérée, Mineure, Non notée),
known exploitation its own badge (☠️ KEV), a malicious package ☣️, an end of life 🪦. The signs are
Unicode emoji, the same characters in the page, the copied tickets, prompts and summaries, the alerts
and the terminal: a copied text keeps them. In the page a subset of Noto Color Emoji (SIL Open Font
License 1.1, embedded: 6 KB, nothing is downloaded) draws them the same way in Chrome, Edge and
Firefox; Safari, which does not read that font format, draws them with the system's emoji font. Where
no colour emoji font is available the sign may be drawn in black and white or not at all; the word
in the badge still says the level. Charts, bars and legend swatches draw critical as a plain black
segment (a charcoal one in the dark theme); the red border is the badge's. A chart copied or
downloaded carries the font with it. The CSV and JSON work items keep the severity codes
(`CRITICAL`, `HIGH`…), not the signs. In the critical, high, medium and low badges the sign sits
on a white segment, cut from the coloured word by a slanted edge, in both themes and on paper, so
that it stays visible on black, red, orange and yellow. The level of a whole target (a project, a
CMS instance, an image, a system: the menu of the report, the alert lines of the status page) is a
signal gauge, bars filled up to the level, named by its tooltip ("Level: critical"); the emoji are
for counts and single vulnerabilities.
Where a terminal cannot show emoji (a locale that is not UTF-8, the Linux console, the classic
Windows console), the alerts printed by `watch check`, `diff` and the scan summary use ASCII forms:
`[CRIT]` `[HIGH]` `[MED]` `[LOW]` `[INFO]` (in French `[CRIT]` `[MAJ]` `[MOD]` `[MIN]` `[INFO]`),
`[KEV]`, `[MAL]`, `[EOL]`.

| Option | What it does |
| --- | --- |
| `--report-template <dir\|name>` | Brand template: a directory with `template.json`, or a name looked up in the templates directory (`~/.config/vigie-vuln/templates/<name>/` on Linux; see "Where VigieVuln keeps its files"), then among the bundled ones (`default`, `atelier-exemple`) |
| `--report-var <key=value>` | A variable the template declares (repeatable) |
| `--report-url <url>` | Where the report will be published (`http(s)`, no credentials): copied tickets, prompts and JSON then link to the target or action, and the panels offer "Copy link". Without it, no link is written anywhere |
| `--report-html-legacy` | The previous renderer, kept for one minor version |

A template is declarative: name, logo (PNG, JPEG or SVG of 96 KB at most, checked), accent colours
(contrast verified), menu style, corner radius, fonts among system stacks, cover page, footer,
classification, a closed list of brand texts per language, variables, the maintenance and changes
pages and the "About VigieVuln" page (`sections.hide`) it may hide, and the texts of the alerts (`alerts/`, see [Alerts](#alerts)). No HTML, CSS,
script or URL; no key that states a result; "What was assessed", the verification badge and banner and the
disclaimer cannot be hidden. A template that does not validate stops the run before the scan
(exit 2); the appendix names the template and its fingerprint. Variable values, whether a default or
`--report-var`, follow the same rules as the texts (no control or direction-override characters),
and the length limits apply to the filled text.

```bash
vigievuln report templates list                          # templates that can be named, valid or not
vigievuln report templates init ./brand                  # start from a copy of the default one
vigievuln report templates validate ./brand              # errors and warnings; exit 0 or 1
vigievuln scan ./proj --report-template ./brand --report-var client=ACME --report-url https://reports.example/acme/cve-report.html
vigievuln report render findings.json -o fr.html --lang fr --report-template ./brand   # again, without scanning
vigievuln report render a/findings.json b/findings.json -o portfolio.html --title "Portfolio"
vigievuln report render findings.json --baseline last.json -o changes.html
```

`report render` reads `findings.json` documents (several make a portfolio, each scan its own
targets, named after its document unless the target is the document itself, as an image scanned
alone); without `--title` a portfolio is titled with the names of its scans, or "N scans" when they
are more than three or too long. `--fleet <file>` also writes the fleet view of the systems among
them. Each host is compared through its own system; container images found on a host are not
compared with the hosts (the overview says how many) and stay in the host's own report. A
distribution out of active support is not listed as end of life. `vigievuln report <command> --help`
describes each command (exit 0).

The overview charts of `report render` follow the scan's own rules (the same rows, slices and
colours), computed from `findings.json` alone; a portfolio's charts count the findings of its
documents together. What a findings document does not carry is said under the chart it concerns:
the direct dependency that brings an indirect CVE when no dependency path names it, and, for the
modules chart, that modules are named by their descriptor file and counted only when they have a
finding. A chart the page has to approximate says so in its caption.

Copied tickets, prompts and summaries name a known exploitation with its sources: "☠️ exploited
(KEV, EUVD)", "☠️ exploited (EUVD)"; KEV is written only for a vulnerability CISA KEV lists. The
work items (JSON) carry `exploitedBy` per vulnerability. The configuration
file can hold `reportTemplate`, `reportVars` (an object) and `reportUrl`.

#### Large reports

No report and no export limits the number of results: every finding is listed with its texts. Long
lists are folded in the HTML report, whole behind their heading, and its print lists everything. An
advisory of a system source package is written once for all the packages built from it: in the
exports the other packages are compact entries (`detail: "compact"`, counted in
`summary.cve.compact`) that keep their identity, component, rating and fix.

#### Decision fields of `findings.json`

`findings.json` (`fad-findings/1`) keeps every finding (one per advisory and package). These
fields add what a decision is made on; nothing is removed or re-rated because of them.

| Field | Content |
| --- | --- |
| `summary.cve.development` | Findings of development dependencies (npm `dev`, Bundler `development`/`test` groups), counted in `total` |
| `summary.systems[]` | One entry per assessed system (`system scan`, `scan --images`): `artifactTargetId`, `distribution`, `state`, `lifecycle`, `findings`, `gestures`, `runningKernel` |
| `summary.systems[].state` | `end-of-life` (the release is past its end of life: its tracker no longer records vulnerabilities, so no finding proves nothing), `incomplete` (partly checked: some of its units were not checked, or VigieVuln could not read part of it), `not-assessed` (no package of it checked), `vulnerable`, `no-known-vulnerability` (in the sources consulted), `not-identified` |
| `summary.systems[].lifecycle` | `status` (`eol`, `unsupported`), `product`, `cycle`, `eol` (date), `extendedSupport` (paid support, date), `supportedCycle` and `latest` (the migration target), or `null` |
| `summary.systems[].findings` | `occurrences` (all findings of the system), `osPackageOccurrences`, `vulnerabilityPackagePairs` (vulnerability × binary package), `vulnerabilitySourcePairs` (vulnerability × source package: what is decided), `sourcePackages`, `kev` (KEV pairs) |
| `summary.cve.total`, `summary.cve.occurrences` | Findings counted per (vulnerability, source package) for a distribution's packages, and every binary-package occurrence |
| `summary.systems[].runningKernel.notRunningImages`, `notRunningPackages` | The older kernel images installed beside the one that runs (or is assessed as running), and the packages of their releases (headers, modules, kbuild): their findings are set aside (`suppressionStatus: "kernel-not-running"`), one change removes them. Findings of a package from another origin that no upstream range decides: `suppressionStatus: "other-origin-undecided"` (`other-origin-not-affected` when one says not affected) |
| `summary.systems[].gestures` | Per gesture, `{vulnerabilities, findings}`: `reboot` (the running kernel is affected and a fixed kernel of its flavour is installed: closed by a reboot onto it), `package-update` (a fixed version is published), `no-fix` (none published), `not-running` (only kernel packages that do not run: an older image, headers). `vulnerabilities` counts vulnerability × source package pairs, `findings` the occurrences |
| `summary.systems[].runningKernel` | `state` (`installed`, `build-differs`: same release but an older build than the package upgraded in place, `not-installed`: removed since boot, `unknown`, `no-kernel-package`), `release`, `build`, `source` (the file read), `package`, `installedImages`, `rebootTargets` |
| `cve[].sourcePackage`, `cve[].remediationGesture` | Of an OS package finding: its source package and the gesture that closes it (above) |
| `cve[].kernel` | Of a kernel package finding: `role` (`running`, `installed-not-running`, `kernel-package` for headers and the like, `running-unknown`), `runningRelease`, `fixInstalled` (`{name, version, release}` of the installed kernel that fixes it) |
| `cve[].distributionContext` | What the distribution's tracker says next to the finding: `source`, `release`, `urgency` (`unimportant`, `low`…), `noDsa` and `noDsaReason`, `state` (Red Hat "Will not fix"…), `notes`. Free-text tracker notes are only those the consulted records carry |
| `cve[].branchRelease`, `cve[].latestRelease` | The last published version of the installed branch and of the package: `version` and `fixed` (`true`, `false`, or `null` when the advisories do not decide it). `fixCandidates` lists the versions named by advisories that differ |
| `cve[].successor` | No fix under this name: the packages that replaced it, closest first: `name`, `version` (last published), `fixed` (this vulnerability is not known of that version; `null`: not checked), `known` (vulnerabilities OSV knows of it) |
| `remediation` changes: `targetStatus` | `verified` (fixes every vulnerability of the line according to the advisories), `verified-component` (those of the component itself), `latest-known` (last published version, some vulnerabilities may stay open), `successor` (another package replaced this one: `target` is its name and version, `successor` the names in order), `own-module` (a module of the scanned project), `unknown`. `latest` is the last published version |
| `remediation` changes | Besides updates: `reboot` (one per system: reboot onto the installed fixed kernel, `target` its release, `targetStatus: "installed"`) and `migration` (an end-of-life release, runtime or framework: `target` the newest supported version, `lifecycle` with `product`, `cycle`, `eol`, `supportedCycle`, `extendedSupport`, `via`). Changes are ordered exploited, then critical, then migrations, then the others; `remediation.summary` counts `migrations` and `reboots` |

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

## Watch

`vigievuln watch` keeps named projects under watch, `vigievuln system watch` named systems: this
host, an inventory, an image. Each check runs the ordinary scan, compares it with the previous
check and alerts on what changed. Everything happens on your machine; the hosted service is an
option (`--hosted`).

```bash
vigievuln watch add shop ./shop --mail ops@example.org         # first check now: the baseline
vigievuln watch add api ~/src/api --level critical --webhook https://ntfy.sh/my-topic --webhook-format ntfy
vigievuln watch list                                            # what is watched, last check, open findings
vigievuln watch check                                           # check everything now
vigievuln watch show shop                                       # the last check in detail
vigievuln watch schedule 6h                                     # every 6 hours (systemd user timer)
vigievuln watch update shop --level medium --no-mail --command /usr/local/bin/page-oncall
vigievuln watch rm shop
```

The verbs are the same for both families: `list`, `add`, `update` (only the options given
change), `rm`, `check`, `show`, `schedule`, `defaults`; systems also have `collect` and `hooks`.
A name is 1 to 64 lowercase letters, digits, `.`, `_` or `-`. Tags (`--tag prod web` on `add`;
`--tag`, `--add-tag`, `--remove-tag` on `update`) select entries in `list`, `check`, `collect`,
`show` and `rm`: `system watch check --tag prod` checks the entries that have every tag given.

### What a check does

- **Project**: `scan <dir>` with the entry's `--exclude-path` and `--ignore-test`. A directory is
  read again at each check.
- **This host** (`system watch add <name> /`, as root): `system collect /` (with `--images`, the
  local Docker images too, as `--docker`), then `system scan` of that inventory.
- **An inventory file** written by `system collect`: read again at each check; refresh it by
  writing it again.
- **An image** (reference or archive) or a root directory: acquired again at each check.

Checks use the same configuration as a scan you run by hand (`setup`, `config.json`,
`VIGIEVULN_ENV`). The previous findings are the baseline, so the report has the changes chapter.
Each entry keeps its state in the watch directory (`~/.config/vigie-vuln/watch/` on Linux, as
root in root's home; see "Where VigieVuln keeps its files"), under `projects/<name>/` or
`systems/<name>/`: settings, the findings and HTML report of the last check, the inventory of a
system, the last 200 alerts and the alerts still to deliver. The findings and inventories of a check
are written whole in a new `data/<generation>/` directory before `state.json` names it, so an
interrupted check leaves the previous one in force; findings of the last check that cannot be read
any more are said, and the check compares with the alerts already recorded instead of failing: the
findings they followed are rebuilt from them, so a complete check can still establish that one is
resolved. The scan's baseline (the report's changes chapter) is the same comparison base as the
alerts'.

Each entry is checked on its own. A state file that cannot be parsed (`state.json`, a queued alert
in `pending/`, `defaults.json`, `schedule.json`) is renamed `<file>.damaged-<date>`, said, and read
as absent. `state.json` is written with a copy, `state.json.bak` (each flushed to the disk before and
after its rename): a damaged `state.json` is read from the copy; when both are lost, the next check
compares with the newest findings kept on disk (the findings at the level in them count as already
alerted) and its alert says the state was lost, or, with no findings kept either, alerts every
finding at the level as new: never a silent new baseline. An entry whose
`settings.json` cannot be read is not checked and says why (exit 2); an error that stops a check (a
file it cannot write, a full disk) is that entry's failed check, counted toward the alert of three
failures in a row; the other entries are checked in every case. A line of `history.jsonl` that
cannot be parsed is skipped with a warning. A scan step that runs past its 6 hours gets SIGTERM, then
SIGKILL 30 s later, and the check fails.

**Collecting and assessing are separate for systems.** With `--collect on-request`, a check
assesses the last collected inventory against today's advisories without collecting again; the
inventory is refreshed when someone asks:

```bash
sudo vigievuln system watch add prod-1 / --collect on-request --mail ops@example.org
sudo apt upgrade                          # an alert said what to update
sudo vigievuln system watch collect prod-1
#   prod-1: 1 resolved
#   Resolved: 1. Still open at high or above: 0
```

`collect` collects again and runs the same comparison as `check`: it confirms what the update
resolved and lists what is still open at or above the level. Every check, `show` and every alert
give the date of the inventory assessed ("inventory collected 2026-12-21 08:14 UTC, 3 days ago").
When that inventory is older than `--max-age inventory=<n>d` (default 30d), one reminder alert says so; it is
a limit of what was assessed, not a failure: it is printed with that reminder only, not at every
check. `/` and images default to `--collect each-check`. A check never collects an entry watched on
request: before its first collection (`add --no-check`), the check fails with "no inventory collected
yet: vigievuln system watch collect <name>"; `add` without `--no-check` collects once. An inventory
file is read again at each check, so `--collect on-request` is refused for it: write it again with
`system collect`.

### Alerts

| Event | When |
| --- | --- |
| new | a finding at or above the level that was never alerted |
| worse | its severity rose to the level or above, or it became known exploited (KEV) |
| fix available | an open finding at or above the level that had no fixed version now has one |
| resolved | an alerted finding is gone, where its package was checked this time (at any version it now has: an upgrade to a version not checked resolves nothing) by each source that detected it, against data at least as recent as the check that established it; a check that was partly checked settles what it checked |
| check failing | the third failed check in a row, or the third check in a row that was partly checked (such a check still alerts on its findings), once until a complete check; or a state that was lost (above) |
| old inventory | the inventory assessed is older than `--max-age inventory=…` (30 days by default; once per collection) |
| end of life | a component or target of the entry reached its end of life (once) |
| end of life soon | its end-of-life date is within the next 90 days (once per date: a date moved later warns again), also for a component still supported or in security-only support that the report does not list as end of life (`eolUpcoming` of `findings.json`) |

`--level kev|critical|high|medium|low` (default `high`) is the minimum severity (`low`: every finding, an unrated one included); a known exploited
vulnerability (CISA KEV) and a known malicious package alert at every level. A finding is followed
per target, advisory and package, not per version: an upgrade that leaves the same advisory open
is not a new alert. The first check records the baseline and alerts nobody. A check settles what it
checked, unit by unit ([Freshness and completeness](#freshness-and-completeness)): a finding gone is
resolved only when its package was checked this time, against data at least as recent as the check that
established it; the findings of a package that was not checked stay followed, as last observed. The last
line of every alert says the verification: "Complete as of … · N packages checked", or what was not
checked, where and why. Development dependencies and suppressed findings
do not alert. End of life alerts at every level; an entry checked before these alerts existed records
the end of life it already has at its next check, without alerting. Lowering the level with `update --level` records the open findings of the last check
that it brings in as known: they do not alert as new, and `update` says how many ("2 open finding(s)
of the last check now at medium or above were recorded as known"); `show` lists them.

Where alerts go (`add`, `update`, and `defaults` for new entries):

| Option | What it does |
| --- | --- |
| `--mail <address...>` | Plain-text e-mail through a sendmail-compatible program (`watch defaults --sendmail <program>`, default `/usr/sbin/sendmail`; `--mail-from <address>`). No SMTP credentials in VigieVuln. Subject: `[VigieVuln] prod-1: 2 alerts (💣 1 critical, ☠️ 1 KEV)`, RFC 2047 encoded. |
| `--command <program>` | Runs the program, without a shell, with the alert JSON on standard input and `VIGIEVULN_WATCH_NAME`, `VIGIEVULN_WATCH_KIND`, `VIGIEVULN_WATCH_ALERTS`, `VIGIEVULN_WATCH_MAX_SEVERITY` set; 60 s at most (SIGTERM, then SIGKILL 5 s later). On Windows, an executable (`.exe`): a `.bat` or `.cmd` file needs cmd.exe, a shell, and is refused. |
| `--webhook <url>`, `--webhook-format json\|slack\|ntfy` | POSTs the alert JSON, a Slack message (`{"text": …}`) or an ntfy notification (text with `Title`, `Priority` high for KEV or critical, `Tags`: the emoji of the worst severity among the alerts, `bomb`, `rotating_light`, `warning`, `bell` or `information_source`, then `skull_and_crossbones` for known exploitation, `biohazard` for a malicious package, `headstone` for an end of life; `exclamation` for an alert that is only a notice of the check). HTTPS only (plain HTTP to this machine only), 15 s, never redirected to another host. |
| `--hosted` | Also monitored by the hosted service, which e-mails you itself (see below). |
| `--exclude <regex>` | With `--hosted`: packages whose name matches are not sent (internal packages). A project matches `namespace:name` (or the name alone), a system the package or its source package. |

Each entry has a language and a report template (`add`, `update`, and `defaults` for new entries):
`--lang en|fr` (default `en`) and `--report-template <dir|name>` with its `--report-var key=value`
choose the texts of its alerts (mail, Slack, ntfy) and the HTML report of each of its checks, which
the scan writes with `--lang`, `--report-template` and `--report-var`. A template is validated with
the entry's variables (and `reportVars` of the configuration) before it is saved; `--no-report-template`
goes back to the default texts and report. A template removed since is replaced by the default texts,
in the entry's language: an alert is never lost to its wording. The alert JSON is never translated.

Mail, Slack, ntfy and terminal texts come from logic-free templates (`mail.subject`, `mail.body`,
`slack`, `ntfy.title`, `ntfy.body`, `terminal`, and for a fleet `fleet.mail.body`, `fleet.slack`,
`fleet.ntfy.body`, each `.fr` and `.en`), with the signs of the
severity scale (💣 🚨 ⚠️ 🔔 ℹ️, ☠️ KEV, ☣️ malicious, 🪦 EOL, as Unicode characters, Slack included; a
notice of the check is ❗). A template receives them prepared: `{{mark}}` (the sign), `{{severity}}`
(the word), `{{severityText}}` (sign and word), `{{kevTag}}`, `{{malTag}}`, `{{eolTag}}`; with ASCII
forms where the channel asks for them (the terminal without emoji). A report template overrides any
of them in its `alerts/`
directory (`<channel>[.fr|.en].txt`; for a language, the template's file of that language, else its file
without language, else the bundled one; a template's `.en.txt` stands in for a language only after the
bundled texts): `{{x}}`, `{{#x}}…{{/x}}`, `{{^x}}…{{/x}}` and nothing else;
each channel escapes its own values (Slack `&<>`, headers on one line); a body template must show, at
its top level (not inverted, not inside another section), `{{#incomplete}}` with a text or value,
`{{#groups}}` with `{{label}}` and `{{count}}` or the events' `{{id}}`, and for `terminal`
`{{#unassessed}}` with `{{unassessed}}`; a subject or ntfy title must show `{{headline}}` (which starts with
"partly checked" for a check that did not check everything) or its own `{{#incomplete}}` text (`{{text}}`:
the verification statement; `{{#checked}}{{line}}{{/checked}}`: "Complete as of …"); a template whose rendered
text does not show them gives way to the default text of that channel. The alert JSON is never templated: it is the
`vigievuln-watch-alert/1` projection of the delta model (`vigievuln-delta/1`), unchanged.

`update` takes `--no-mail`, `--no-command`, `--no-webhook`, `--no-hosted`, `--no-exclude`. Without any channel,
alerts are printed. An alert is queued for each channel before the check records it as sent, and
each channel is acknowledged as soon as it accepts it: a channel that fails, or a check interrupted
while delivering (a reboot), keeps the alert pending for the channels that did not accept it, and
the next check sends it again (at least once: the alert id is stable), for 30 days at most. Pending
alerts go oldest first, at most 20 sends per check; a channel that fails is not tried again in that
check (one timeout per failing channel, not one per alert). Delivery runs after the entry's check
has released it, one delivery of an entry at a time. One check of an entry runs at a time, and
`update` and `rm` wait for none: they refuse while a check holds the entry ("a check of <name> is
running"). A lock whose owner is gone (another boot, a dead process, or, where the start time of a
process cannot be read (macOS, Windows), a lock its owner stopped renewing for 15 minutes) is taken
over; the time a lock has been held is counted on the monotonic clock, so a machine that slept is
not taken for a stuck check, and a stuck check whose process lives is never advised away.

### Scheduling

`watch schedule 6h` installs systemd user units (`vigievuln-watch.service`, `.timer`) that run
`watch check --quiet`; `loginctl enable-linger $USER` lets them run while you are logged out.
Project checks are user units only: a project scan needs no root, and `watch schedule` refuses to
run as root (schedule as the user who watches the projects; `--print` shows the user units).
`sudo vigievuln system watch schedule 1d` installs system units: the collection of this host runs
in its own unit with no network at all (`PrivateNetwork=yes`), a read-only view of the system
(`ProtectSystem=strict`, only the watch directory writable), `NoNewPrivileges`, and the check
follows. With `--images`, the collection still reaches the local Docker Engine socket
(`/var/run/docker.sock`): a Unix socket in the filesystem is not cut off by `PrivateNetwork=yes`,
and a read-only mount does not prevent connecting to it. The units run with the account's own home
(`/root` for system units, whatever `$HOME` the installing shell had): `schedule` refuses when the
entries are kept under another home (`sudo -E`, or a `sudo` that keeps `$HOME`: use `sudo -H`), says
so when nothing is watched there yet, and, for system units, refuses a program, CLI or watch
directory that another account than root owns or can write (a user's nvm Node, a checkout in a home
directory): root would run code that account can change. The standalone executable schedules itself
(`ExecStart=/usr/local/bin/vigievuln system watch check …`). `schedule off` removes what was installed,
also what a failed or interrupted install left (an install that fails removes its units itself);
`schedule` alone says what is. With `--print`, or when no systemd manager answers (as a user: no
user manager in this session), the units and a crontab line are printed and nothing is installed:

```cron
17 */6 * * * /usr/bin/node /usr/lib/node_modules/vigievuln/vigievuln.js watch check --quiet
```

A crontab line is given only for an interval cron keeps: minutes that divide an hour (`15m`,
`20m`, `30m`), hours that divide a day (`1h`, `2h`, `3h`, `4h`, `6h`, `8h`, `12h`), whole days (`1d`;
`7d` is weekly; another number of days restarts on the 1st of each month, which the line's comment
says). For another interval (`90m`), `--print` gives the systemd units and names the nearest
intervals cron keeps (`1h or 2h`); without systemd, such an interval is refused rather than rounded.
`--quiet` prints only alerts and failures, so cron's `MAILTO` writes only when there is something.

Windows has neither systemd nor cron: `watch schedule <every>` (with or without `--print`) installs
nothing and gives the command line to schedule with the Task Scheduler instead
(`"…\node.exe" "…\vigievuln.js" watch check --quiet`).

### After package installations (incremental)

`sudo vigievuln system watch hooks on` adds a systemd path unit on the package databases present
(`/var/lib/dpkg/status`, `/lib/apk/db/installed`, `/var/lib/rpm/rpmdb.sqlite`,
`/usr/lib/sysimage/rpm/rpmdb.sqlite`, `/var/lib/rpm/Packages`). A minute after the last change,
it runs `system watch check --packages-only`: only os-release and the package databases are read
again, and their packages replace those of the last full inventory; binaries, applications,
projects and images keep their last full collection until the next scheduled check. The inventory
keeps the date of that full collection, which the `--max-age inventory=` reminder follows; the package refresh
is dated apart ("collected 2026-11-02 03:17 UTC, 49 days ago; packages read again 2026-12-21 08:14
UTC"). Without
systemd, `hooks on --print` gives the apt (`DPkg::Post-Invoke`), apk (commit hook) and dnf
(post-transaction action) equivalents.

### Hosted copy

`--hosted` also sends the entry to the hosted service (sign-in required), when its content
changed since the last check, with the project's revision. Only an inventory read whole is sent: one
with a part that could not be read (a Docker Engine that did not answer, a part of the collection that
failed) would drop what it missed, so the service keeps the last complete copy and the check says so.
A source that did not answer does not hold the copy back. A project sends its fad-deps/2
descriptor: coordinates, versions and scopes, which can reveal private package names; keep them
off with `--exclude '^(@acme/|com\.acme:)'`, also settable in `watch defaults`. A system
sends `fad-system/1`: per target its kind (host or image), an image label (`nginx:1.27`, no
registry), the distribution, the package manager and the packages (name, version, architecture,
source package and version). No source code, path, hostname, file list, maintainer or credential
leaves the machine. Packages whose name or version uses other characters are left out and said;
more than 50 targets, 10,000 packages or 1.6 MB is refused rather than truncated. `rm` keeps the
hosted copy unless `--delete-hosted`.

Each entry creates its own hosted project at its first push, named `project <name>` or
`system <name>`; an existing project is never taken over because it has the same name (two
machines of one account can both watch a `system host`). When the account already has a project of
that name, the new one gets the start of the entry's own random id, `system host (3f9a1c)`, and
the check says so. To send an entry to an existing hosted project, attach it by its id
(`vigievuln project status` lists them): `watch update <name> --hosted-project <id>` (it implies
`--hosted`). The id is checked at every push: one the account does not have (a typo, or
a project deleted since) is refused, never replaced by a new project; the entry stays attached until
another id is given. A project the entry created and that was deleted on the service is created again. `scan <dir> --prepare-project <file>` and `project push`
remain for a reviewed one-off upload.

The service caps the number of system inventories it monitors. At the cap, creating a hosted system
(or replacing a dependency project by one) is refused: the check prints `hosted copy not updated:
the service is not accepting new system inventories for now; the local watch continues` and exits 2
as for any hosted copy not sent, but the local check, its report and its alerts are complete and it
is not a failed check. When the service gives a `Retry-After`, no push is tried before it (`retryAt`
in `status.json`); otherwise the next check tries again. `project push` prints the same cause, with
when to retry. An inventory already hosted is always updated.

### Exit codes of `check` and `collect`

| Code | Meaning |
| --- | --- |
| 0 | Nothing new, or another check of the entry was running (skipped). |
| 1 | Alerts were emitted (a resolved finding is one). |
| 2 | A check failed or was partly checked, an entry could not be read, an alert or the hosted copy could not be sent (retried at the next check), or another check has held the entry for more than 13 hours of running time (longer than a check can last; counted as a failed check). Wins over 1. |

### Status file (`vigievuln-watch-status/1`)

After every `check`, `collect`, `add`, `update`, `rm`, `schedule` and `hooks`,
`status.json` at the root of the watch directory is written again (atomically) with every entry, projects and
systems together: name, kind, tags, source (a URL without its password), level, collection policy
(`each-check`, `on-request`, `re-read`), the last check (time, mode, `ok`, `alerts`, `incomplete` (partly checked), `not-assessed`
or `failed` with the reason, report path, its `verification`: state, date, counts and statement), for systems the date and age of the inventory assessed
against `--max-age inventory=`, the open findings at or above the level by severity with the KEV and
fix-available counts, the channels (webhook URLs shortened to their host), the hosted project
(its last error, and `retryAt` when the service asked to wait),
failed checks in a row, alerts waiting for delivery, the last 5 alerts (their subject in the entry's
language and template), the end of life its last findings name (`eol`: product, cycle, date, `eol` or
`soon`; null without readable findings), and what `schedule` and `hooks` installed: the interval
(`every`) and, when systemd tells it, the next run of the timer (`next`). `machine` names the watching
machine: `title` is its host name, or what `watch defaults --status-title <text>` set
(`--no-status-title` goes back to the host name), and `hostname`. It is a view for a status screen;
the entries' own files remain the state.

### Status page (`watch serve`)

```bash
vigievuln watch serve                       # http://127.0.0.1:8765/ — status of every watched entry
vigievuln watch serve --lang fr --title "Veille prod" --refresh 30
vigievuln watch serve --write /var/www/status   # static status.html, status.json, fleet-<tags>.html
```

A read-only page of the watching machine: one card per entry, title first, then the same rows at the
same height on every card (state, open findings at the followed level, known exploited, fixes, end of
life, inventory age, last alert, failure); the most urgent first; systems sharing the same tags fold
into one card from five, counted in systems by their worst severity (vulnerabilities of different
hosts are never summed); the last alerts beside. The page reads `status.json` again every 60 s
(`?refresh=15…3600`), says when it was written and keeps the last dated state with a banner when a
read fails; opened from disk, it shows the snapshot written with it. `#wall` enlarges it for a wall
screen. The page draws what `status.json` says: the machine's title (`--title` overrides it), the next
scheduled check when known, and each entry's end of life.

`--host` (default `127.0.0.1`; any other address prints a warning), `--port` (default 8765),
`--write <dir>`, `--lang`, `--title`, `--refresh`, `--report-template`, `--report-var`. Only `GET`
and `HEAD` of `/`, `/status.html`, `/status.json` (no-store) and `/fleet.html` are answered; no
authentication: keep the loopback default, or put it behind a proxy that authenticates.

**Fleet view** (`/fleet.html?group=<tags>`, linked from a folded card): the systems that share tags,
read from their last findings: overview (exposed to an exploited vulnerability with a fix, behind
their peers, inventory too old, failed collection), by vulnerability (each once, with its hosts), by
host, drift against the version most peers of the same distribution run, and the work per group
with a short ticket and agent prompt. A host already at the fixed version is known from the
inventory the watch keeps; a failed collection keeps the fleet incomplete for that host.

### Alert JSON (`vigievuln-watch-alert/1`)

What `--command` reads on standard input and `--webhook-format json` posts:

```json
{
  "schema": "vigievuln-watch-alert/1",
  "id": "1ca677fd9627b02b12de91d9b1b8b3b2",
  "generator": "vigievuln <version>",
  "entry": { "name": "db", "kind": "system", "source": "/srv/inventory.json", "tags": ["prod"] },
  "checkedAt": "2026-12-21T08:06:36.648Z",
  "level": "high",
  "check": { "complete": true, "incomplete": [] },
  "collection": { "collectedAt": "2026-12-21T07:55:41.666Z", "packagesAt": null },
  "summary": { "alerts": 1, "maxSeverity": "CRITICAL", "critical": 1, "high": 0, "medium": 0, "low": 0, "kev": 0, "resolved": 0 },
  "events": [ {
    "entry": "db", "type": "fix-available", "id": "CVE-2026-0001", "aliases": [],
    "package": "specimen", "version": "1.0-1", "ecosystem": "deb", "distribution": "debian 12", "target": "host",
    "severity": "CRITICAL", "score": 9.8, "kev": false, "malicious": false, "fixedIn": "1.0-2",
    "link": "https://www.cve.org/CVERecord?id=CVE-2026-0001",
    "previous": { "severity": "CRITICAL", "score": 9.8, "kev": false, "fixedIn": null }
  } ],
  "report": "/root/.config/vigie-vuln/watch/systems/db/report/cve-report.html"
}
```

`type` is `new`, `worse`, `fix-available`, `resolved`, `check-failing`, `stale-inventory`, `eol`
or `eol-soon`. `check-failing` and `stale-inventory` carry a `message` instead of a finding; `eol`
and `eol-soon` carry `product`, `cycle`, `since` (the end-of-life date, or null when only declared),
`moveTo`, `package`, `version`, `target` and a `message`, and count in `summary.alerts` only (a
consumer that does not know these types can skip them: every other key is unchanged). `summary.alerts`
counts the events that call for attention, every type but `resolved`; `summary.resolved` counts the
resolved ones. The mail subject and body, Slack, ntfy, the terminal and `VIGIEVULN_WATCH_ALERTS` say
the same numbers ("6 alerts, 1 resolved"). `fixedIn` is null when no fix is published yet;
`previous` is the state last alerted, for `worse`, `fix-available` and `resolved`. `id` stays the
same when a failed delivery is retried.

## Options reference

The options of `vigievuln scan`; the [other commands](#other-commands) follow. Each `-d <token>`
also exists as `--no-<token>` (`-d ruby-advisories` is `--no-ruby-advisories`), and each
`-a <token>` as `--<token>` (`-a licenses` is `--licenses`).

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
`pom.properties` send a hash only. When Maven Central does not know a JAR's hash, the
coordinates its manifest and file name suggest are checked against Central (a HEAD of their
POM): one it publishes, the only one, is the JAR's identity; otherwise the JAR is said
"identity unverified" and is neither queried under a guess nor counted checked. `--offline`,
`-d binaries`, `-d jars` or `--exclude-path` prevent these requests (offline, saved answers
are used); `-e` prevents the JAR lookup when it matches the archive's group. Every source:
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

Without NVD, a finding keeps its advisory's own rating, else EUVD's, else the CNA or ADP metric of
the CVE record (local CVE list), and the report names which; CVEs that only NVD rates stay
UNKNOWN, with the distribution urgency shown separately where the distribution gives one, never
as a CVSS rating.

### Offline / cache control

| Option | What it does | Default |
| --- | --- | --- |
| `--offline` | No network access: the saved data as it is (`--freshness offline`) | off |
| `--freshness <strategy>` | `online`, `cached`, `offline` or `strict` ([Freshness and completeness](#freshness-and-completeness)) | `online` |
| `--refresh-after [family\|source=]<duration>` | Ask a source again past this age; `0` always, `never` | 6 h advisories, 24 h signals |
| `--max-age [family\|source=]<duration>` | A saved check older than this no longer counts (its results stay, dated) | 7 d |
| `--quiet` | Print only the findings and the verification statement | off |
| `--include-minor` | Also count the CVEs a distribution rates without security impact (Debian "unimportant", Ubuntu "negligible"); KEV entries and CVEs with a published fix are always counted ([IMAGES](IMAGES.md#running-kernel-closing-gestures-and-end-of-life)) | off |
| `--export-anonymized <file>` | Write the path-free descriptor and stop | — |

The former `--force-update`, `--advisory-query-ttl`, `--max-advisory-age`, `-a cve-refresh`,
`-a cve-offline`, `-a gcve-offline`, `-a osv-db-refresh` and `-a retire-refresh` are aliases of these
for this minor version ([list](#freshness-and-completeness)).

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
| `--report-template <dir\|name>`, `--report-var <k=v>`, `--report-url <url>` | Brand template, its variables, the publication address of the HTML report ([the HTML report](#the-html-report)) | default template, no link |
| `--report-html-legacy` | The previous HTML renderer (one minor version) | — |

### CI gating and triage

| Option | What it does | Default |
| --- | --- | --- |
| `--fail-on <level>` | Exit 1 when a production or embedded finding reaches `low`, `medium`, `high`, `critical`, or is known-exploited (`kev`); `eol`: when a component is past its end of life (a system's release, a runtime, a framework, a CMS; development dependencies and "out of active support" excluded). Levels combine with commas: `high,eol` | `none` |
| `--fail-on-incomplete [list]` | Exit 2 when the report is partly checked for one of these: `inventory`, `advisories`, `recipes` (Symfony Flex), `sources`; the report is written | all but `recipes` |
| `--baseline <file>`, `--fail-on-new` | Compare with an earlier `findings.json`; exit 1 on a new production CVE | — |
| `--ignore <file>`, `--vex <file>` | Suppress findings, see [Triage](#triage-with---ignore-and---vex) | — |

### Network and proxy

| Option | What it does | Default |
| --- | --- | --- |
| `--proxy <url>` | Send every request through a corporate HTTP(S) proxy (Node.js 22.21, 24 or later, or the standalone binary); `host:port` without a scheme is `http://host:port`; a `--proxy-cache` URL in the same command bypasses it | — |
| `--proxy-cache <url\|vigievuln\|default>` | Use a shared cache server or the hosted VigieVuln proxy | — |
| `--proxy-cache-token <token>` | Token or key for it (or `VIGIEVULN_PROXY_CACHE_TOKEN`) | — |
| `--set-proxy-cache <…>`, `--unset-proxy-cache`, `--set-proxy-cache-token <token>`, `--unset-proxy-cache-token` | Save or remove the proxy, its key | — |
| `--vigievuln-proxy [fr\|com]` | Older form of `--proxy-cache vigievuln` | — |
| `--allow-insecure-http` | Allow plain HTTP to the proxy for this run | off |
| `--retries <n>` | Retries before a source is unavailable, waiting 5+n s each (with no network at all, one retry after 2 s, then every source fails at once) | `5` |
| `--timeout <duration>` | Stop all lookups after this running time (`90s`, `15m`, `2h`); the report is still written and says which units were not checked | — |
| `--source-timeout <source=duration,...>` | Time budget per source, e.g. `nvd=5m,osv=10m`; the names are those of the providers (nvd, nvd-mirror, osv, epss, freexian…), an unknown name is refused | — |
| `--proxy-rate-limit-wait-ms <ms>` | Longest wait per request when the proxy rate-limits | `45000` |
| `--repo <eco=url...>` | Extra registry for this scan; repeatable | — |
| `--add-repo <eco> <name> <url>` (`--auth <user:pass>` or `--token <token>`), `--remove-repo <eco> <name>`, `--list-repos` | Save, remove, list registries ([details](#private-registries)) | — |

`HTTPS_PROXY`, `HTTP_PROXY` (either case) and `NO_PROXY` of the environment are honoured as `--proxy` is:
under Node.js 22.21, 24 or later the command starts again at once with `NODE_USE_ENV_PROXY=1` (Node's own fetch reads
them only then), with the same Node options (`--max-old-space-size`…), passing on the signals it receives and ending
as its child ends (the same exit code, or the same signal), every command included (the watch, its hosted copy and
its alerts); the standalone binary reads them natively; older Node.js releases ignore them and say so. A value
without a scheme (`proxy.corp:3128`, as curl, apt and pip accept it) is `http://proxy.corp:3128`; a value that is not
an http(s) proxy (`socks5://…`, not a URL) is left out with a warning, its credentials masked, and the run continues
without it. `NO_PROXY` lists the hosts reached directly
(comma-separated names, `.example.com` for a domain and its subdomains, `*` for all), as Node and curl read it.
`--proxy <url>` wins over the environment. With no network at all (the name resolver or a route cannot be
reached, before any host answered), a source is retried once after 2 seconds; a second host failing so
establishes that there is no network, then every source fails at once and the scan stops with a line saying
so, instead of waiting through each source's retries. One host alone (a transient resolver error, one DNS zone
that does not resolve) stops nothing else, a refresh with a saved copy at hand included.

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
| `--max-age <duration>` | A snapshot older than this no longer counts: its results stay, dated, and the report says so ([Freshness and completeness](#freshness-and-completeness)) | — |

An invalid or unreadable snapshot stops the scan with exit 2. Formats: Drupal
`{ "queriedPackages": [...], "advisories": {...} }` (every package asked, those without
advisories included); PrestaShop and TYPO3 `{ "advisories": [...] }`; WordPress checksums
`{ "checksums": { "<file>": "<md5>" }, "version": "...", "locale": "..." }`. For
`--max-age`, a snapshot states its date in a top-level `collectedAt` or `generatedAt`, or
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
gates, `--lang`, `--licenses`, `--exclude-path`, `--timeout`, `--source-timeout`, `--freshness`,
`--refresh-after`, `--max-age` and the CMS snapshot files. There is no `-a`; `-d` names sources, as below, and
the `--no-osv`, `--no-nvd`, `--no-kev`, `--no-epss`, `--no-gcve`, `--no-euvd`, `--no-certfr`,
`--no-eol`, `--no-all-libs` flags remain.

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
| `-d, --disable <sources>` | Leave out sources: `osv`, `nvd`, `kev`, `epss`, `gcve`, `euvd`, `certfr`, `eol`, `distro-advisories`, `publisher-advisories`, or one distribution tracker by id: `freexian` (its ELA, tracker and release pages), `freexian-ela`, `freexian-tracker`, `freexian-release-evidence`, `debian-security-tracker-history`, `debian-security-tracker-current-candidates`, `redhat-errata`, `redhat-oval`, `azurelinux-oval`, `chainguard-osv`, `alpine-tracker`, `nginx-vendor-advisories`; `packagist-audit` and `ruby-advisories` for the Composer and Ruby packages of applications. A source left out is stated under "What was assessed" | — |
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

#### `cache`, `project`, `login`

`cache prepare <descriptor|inventory> --output <archive>` takes the `scan` source options
(`--images`, `--proxy-cache`, `--wordfence-live`…). `cache export <file>` writes the whole local
cache, without configuration or keys. `cache import <file>` merges, keeping the newest entry;
`--replace` replaces the cache and keeps a backup unless `--force`. Both take `--config`,
`--source-profile`, `--proxy-cache`, `--vigievuln-proxy` and `--cache-dir` to pick the cache (a
proxy has its own), and `--verbose`.

`watch` and `system watch` are described in [Watch](#watch); each verb prints its options with
`--help`, grouped by purpose. `project push --file <descriptor>` takes `--name` or `--id`;
`scan <dir> --prepare-project <file>` writes the descriptor. `login` accepts
`--allow-insecure-http` for a server on plain HTTP.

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
production CVE finding, 2 when the baseline cannot tell. The terminal shows the six counts of the
delta (new, worse, fix now available, resolved, unchanged, not comparable — never counted as new or
resolved), the not comparable entries by side and the end-of-life changes, with the marks of the
severity scale (ASCII without a UTF-8 locale); `--lang fr|en`. A finding set aside in the baseline (a CVE
the distribution dismissed, a likely false positive) and counted now (it entered KEV, a fix was published) is
new, for `--fail-on-new` too.

A finding that disappeared is "not comparable" rather than "resolved" when the current audit could not
tell: a failure, a source left out, a new limit, or an advisory comparison the audit could not decide.
An undecidable comparison (the `advisory-evidence` note, a coverage entry with `affectsAssessment`) concerns
only the advisory it names, or an alias, on the package it names (at its version, or the version that replaced
it) and its target: an undecidable axios advisory does not keep an upgraded lodash open.

#### `serve-cache`

| Option | What it does | Default |
| --- | --- | --- |
| `--port <n>`, `--host <address>` | Listen address; `0.0.0.0` shares it (use `--token`) | `127.0.0.1:8321` |
| `--token <token>` | Require this token on every endpoint but `/__health` | — |
| `--cache-dir <dir>` | Store directory | `serve-cache/` of the cache directory (`~/.cache/vigie-vuln/serve-cache`) |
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

# Server with containers, gated on a partly checked report
sudo vigievuln system collect / --docker --exclude-path srv/data -o /mnt/audit/web01.json
vigievuln system scan /mnt/audit/web01.json --fail-on high --fail-on-incomplete inventory,sources

# CMS site offline, with a dated Drupal snapshot
vigievuln scan ./drupal-site --drupal-advisories ./drupal-advisories.json --max-age 30d --offline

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
4. `config.json` of the configuration directory (`~/.config/vigie-vuln/config.json` on Linux), written by `setup`, `--set-*` and `--add-repo`.

A file in the scanned repository is never loaded on its own: select only configuration you
trust. `reportTemplate`, `reportVars` (an object of template variables) and `reportUrl` set the
defaults of the HTML report. `registries` and `excludePath` are merged across layers. In a JSON file, keys are option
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
| `VIGIEVULN_CONFIG_DIR` | The configuration directory (configuration, account session, report templates, watch state), instead of the platform's |
| `VIGIEVULN_CACHE_DIR` | The cache directory, instead of the platform's (`--cache-dir`, where a command has it, wins) |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` | Linux and other Unix: the parents of `vigie-vuln/` when the two variables above are not set (absolute paths only) |

### Where VigieVuln keeps its files

Two directories, nothing else in your home directory:

| | Linux and other Unix | macOS | Windows |
| --- | --- | --- | --- |
| Configuration (keep it) | `$XDG_CONFIG_HOME/vigie-vuln/` (default `~/.config/vigie-vuln/`) | `~/Library/Application Support/VigieVuln/` | `%APPDATA%\VigieVuln\` |
| Cache (disposable) | `$XDG_CACHE_HOME/vigie-vuln/` (default `~/.cache/vigie-vuln/`) | `~/Library/Caches/VigieVuln/` | `%LOCALAPPDATA%\VigieVuln\Cache\` |

The configuration directory holds `config.json` (mode 0600: the NVD key, the proxy key, private
registries and their credentials, saved choices), `session/account-session.json` (the account
session of `login`/`setup`: a 0700 directory and a 0600 file; on Windows it is encrypted with
DPAPI and lives in `%LOCALAPPDATA%\VigieVuln\session\`, on the local disk even when a roaming
profile moves `%APPDATA%`), `templates/<name>/` (your report templates) and `watch/` (the watched
entries and everything about them: settings, findings of the last checks, queued alerts, history,
`status.json`, the locks of running checks). Nothing there is ever deleted at startup.

On Windows the watch state stays in `%APPDATA%\VigieVuln\watch\`, with the configuration, by choice: it is
what the user keeps (entries, followed findings, queued alerts), not a cache. With a roaming profile it
therefore travels with the profile, the last checks' findings included, and two machines that share the
profile share their watch entries; a machine whose watch should stay its own sets `VIGIEVULN_CONFIG_DIR`
to a local directory (the session already stays local, see above).

The cache directory holds `cache.sqlite` (advisories, records, downloaded and derived resources),
`proxy-scopes/<id>/` (the separate cache of each `--proxy-cache` origin) and `serve-cache/` (the store
of `serve-cache`). It can be deleted at any time; offline scans then lack their saved data until it is
downloaded or imported again (`--import-cache`, which replaces or merges `cache.sqlite` only, never
the configuration). At startup, VigieVuln clears the transient files of the cache directory of the
platform; it never clears a directory set by `VIGIEVULN_CACHE_DIR` or `--cache-dir`, nor one that
is, contains or lies inside the configuration directory.

`VIGIEVULN_CONFIG_DIR=<dir>` and `VIGIEVULN_CACHE_DIR=<dir>` choose them on any platform (the
session then is `<dir>/session/`). Root uses its own home like any account
(`/root/.config/vigie-vuln/`); a system watch that should live in `/var/lib/vigievuln` sets
`VIGIEVULN_CONFIG_DIR=/var/lib/vigievuln` (and `VIGIEVULN_CACHE_DIR=/var/cache/vigievuln`). The
units and crontab lines written by `watch schedule` and `system watch hooks` carry
`VIGIEVULN_CONFIG_DIR` and `VIGIEVULN_CACHE_DIR`, resolved, when the directories the commands use are
not the defaults of the unit's home (a variable above, or an XDG variable), so a scheduled check reads
the same directories; for a system unit, every directory on the way must belong to root.

**Moving from `~/.vigie-vuln/`.** Up to 1.5, VigieVuln kept everything in `~/.vigie-vuln/`, the
account session in `~/.vigievuln/`, the proxy caches in `~/.vigie-vuln-proxy-scopes/` and the
`serve-cache` store in `~/.vigie-vuln-proxy-cache/` (the 1.6 development builds also used
`~/.local/state/vigievuln/watch/` and `~/.config/vigievuln/templates/`). The first run of any
command of 1.6 (`--version` and the watch commands included) moves them, says where in one line on
standard error, and deletes the old folders: `config.json`, `watch/`, `templates/` and the session
go to the configuration directory, `cache.sqlite` and the proxy caches to the cache directory;
the rest of `~/.vigie-vuln/` is what every startup since 1.2 erased there. Each move is a rename,
or across file systems a copy checked file by file (size and SHA-256) before the original is
removed. `~/.vigie-vuln/` is first renamed `~/.vigie-vuln.migrating`, and removed only when every
item is in its new place: an interrupted move resumes at the next run. When the new place already
holds something, nothing is merged: an identical copy simply replaces the old one; a cache or a
session already there is kept and the old one deleted; for `config.json`, `watch/` and `templates/`
the new one is kept, the old one is set aside beside it as `<name>.from-vigie-vuln-<date>`, and a
warning names both. Nothing moves while a check started before the upgrade holds an entry, a CVE
list refresh runs, or (Linux) a process holds the old `cache.sqlite` open, in the old folder: that
run reads the old places, the next one moves them (on macOS an open cache keeps working where it
moved; on Windows the move fails and is retried). A command started while another vigievuln is
moving the files waits for it as long as it progresses (up to 15 minutes; a line says so), never
takes over its lock, and reads each item where it is at the moment it reads it. A `~/.vigie-vuln`
that is a link (to another disk) is neither moved nor deleted: every run reads its files through
the link and a warning says how to finish the move (move the files, or keep the cache there with
`VIGIEVULN_CACHE_DIR`, then remove the link). An old folder that `VIGIEVULN_CONFIG_DIR` or
`VIGIEVULN_CACHE_DIR` points to (or into), such as `VIGIEVULN_CONFIG_DIR=~/.vigie-vuln` to keep the old
place, is in use: it is never renamed nor deleted, and only the items whose directory lies elsewhere
move out of it (paths compared by their real paths: a home reached through a link, `/home` →
`/var/home`, and an override given by the real path name one folder). What a run with such overrides kept
in `~/.vigie-vuln` (`session/`, `proxy-scopes/`, `serve-cache/`) moves as the other items once the overrides
are gone; a `~/.vigievuln` in use as the cache directory gives only its `account-session.json`. A relative
link (stow) is written again from its new place; a relative link into the folder being removed is refused
with a warning, and that item read where it is. Old folders that belong to another user (root run with the
user's `HOME`, `sudo -E`) are not moved and nothing is created in that home at startup, the cache directory
included: run VigieVuln as that user to move them. A
cache or configuration directory that cannot be used (created by root, a link in place of the cache
directory, an unwritable home, an unreadable `config.json`) stops the command with exit code 2 and a
message naming it and `VIGIEVULN_CACHE_DIR` / `VIGIEVULN_CONFIG_DIR`. A failure of the move never
stops the command and is retried at the next run. A vigievuln 1.5 run afterwards
recreates its own `~/.vigie-vuln/` and finds no configuration there; the next run of 1.6 sets its
`config.json` aside as above, moves its `cache.sqlite` if 1.6 has none (else deletes it), and removes
the folder again.

## Where to read more

- [IMAGES.md](IMAGES.md): images, hosts, VM disks, Windows and Android: inputs, supported
  distributions, limits.
- [CMS-FRAMEWORKS.md](CMS-FRAMEWORKS.md): CMS and framework detection, advisory sources, coverage.
- [DATA-SOURCES.md](DATA-SOURCES.md): every data source, its use, and what it receives.
- [COVERAGE.md](COVERAGE.md): what is supported per ecosystem and platform, with its limits.
- [ARCHITECTURE.md](ARCHITECTURE.md): how VigieVuln works inside.
