<h1 align="center">
<img src="docs/assets/VigieVuln_Logo_sm.png" alt="VigieVuln" height="200">
</h1>

<p align="center">
Audit them all - One shot - The pro way
</p>

[![npm version](https://img.shields.io/npm/v/vigievuln.svg)](https://www.npmjs.com/package/vigievuln)
[![npm downloads](https://img.shields.io/npm/dm/vigievuln.svg)](https://www.npmjs.com/package/vigievuln)
[![license](https://img.shields.io/npm/l/vigievuln.svg)](LICENSE)
[![node](https://img.shields.io/node/v/vigievuln.svg)](https://nodejs.org)
[![CI](https://github.com/9pings/VigieVuln/actions/workflows/ci.yml/badge.svg)](https://github.com/9pings/VigieVuln/actions/workflows/ci.yml)


**VigieVuln** is a fully autonomous polyglot CVE scanner built for professional audits.

It scans dependencies of **12 ecosystems, 11 CMS/frameworks, OS/dockers images** in one pass without any build tools, supports **air-gapped** workflows, detects private packages, binaries and certificates, and produces pro HTML report, common JSON formats, plus various others formats.

🌐 **[Project site & docs →](https://9pings.github.io/VigieVuln/)**

## Quick start

```bash
npm install -g vigievuln
vigievuln scan ./code             # → ./vigievuln-report/cve-report.html
```

## Supported techs

<table>
<tr><th></th><th align="left">Supported</th><th align="left">Recently supported</th></tr>
<tr><th align="left">Ecosystems</th>
<td>
<img src="docs/assets/icons/maven.svg" width="56" height="56" alt="Maven" title="Maven">
<img src="docs/assets/icons/gradle.svg" width="56" height="56" alt="Gradle" title="Gradle">
<img src="docs/assets/icons/npm.svg" width="56" height="56" alt="npm" title="npm">
<img src="docs/assets/icons/yarn.svg" width="56" height="56" alt="Yarn" title="Yarn">
<img src="docs/assets/icons/pnpm.svg" width="56" height="56" alt="pnpm" title="pnpm">
<img src="docs/assets/icons/composer.svg" width="56" height="56" alt="Composer" title="Composer (PHP)">
<img src="docs/assets/icons/python.svg" width="56" height="56" alt="PyPI" title="PyPI (Python)">
<img src="docs/assets/icons/nuget.svg" width="56" height="56" alt="NuGet" title="NuGet (.NET)">
<img src="docs/assets/icons/go.svg" width="56" height="56" alt="Go" title="Go modules">
<img src="docs/assets/icons/rubygems.svg" width="56" height="56" alt="RubyGems" title="RubyGems / Bundler">
</td>
<td>
<img src="docs/assets/icons/rust.svg" width="56" height="56" alt="Rust" title="Rust / Cargo">
<img src="docs/assets/icons/cplusplus.svg" width="56" height="56" alt="C/C++" title="C/C++ (Conan, Meson wraps, git submodules)">
</td></tr>
<tr><th align="left">CMS & frameworks</th>
<td>
<img src="docs/assets/icons/wordpress.svg" width="56" height="56" alt="WordPress" title="WordPress">
<img src="docs/assets/icons/drupal.svg" width="56" height="56" alt="Drupal" title="Drupal">
<img src="docs/assets/icons/symfony.svg" width="56" height="56" alt="Symfony" title="Symfony">
<img src="docs/assets/icons/laravel.svg" width="56" height="56" alt="Laravel" title="Laravel">
<img src="docs/assets/icons/typo3.svg" width="56" height="56" alt="TYPO3" title="TYPO3">
<img src="docs/assets/icons/spip.svg" width="56" height="56" alt="SPIP" title="SPIP">
<img src="docs/assets/icons/joomla.svg" width="56" height="56" alt="Joomla" title="Joomla">
<img src="docs/assets/icons/magento.svg" width="56" height="56" alt="Magento" title="Magento (Adobe Commerce)">
<img src="docs/assets/icons/ghost.svg" width="56" height="56" alt="Ghost" title="Ghost">
<img src="docs/assets/icons/prestashop.svg" width="56" height="56" alt="PrestaShop" title="PrestaShop">
<img src="docs/assets/icons/redmine.svg" width="56" height="56" alt="Redmine" title="Redmine">
</td>
<td align="center">—</td></tr>
<tr><th align="left">Systems,<br>images</th>
<td>
<img src="docs/assets/icons/docker.svg" width="56" height="56" alt="Docker/OCI" title="Docker / OCI images">
<img src="docs/assets/icons/debian.svg" width="56" height="56" alt="Debian" title="Debian">
<img src="docs/assets/icons/ubuntu.svg" width="56" height="56" alt="Ubuntu" title="Ubuntu">
<img src="docs/assets/icons/alpine.svg" width="56" height="56" alt="Alpine" title="Alpine Linux">
<img src="docs/assets/icons/redhat.svg" width="56" height="56" alt="Red Hat" title="Red Hat (RHEL, UBI)">
<img src="docs/assets/icons/suse.svg" width="56" height="56" alt="SUSE" title="SUSE">
<img src="docs/assets/icons/opensuse.svg" width="56" height="56" alt="openSUSE" title="openSUSE">
<img src="docs/assets/icons/chainguard.svg" width="56" height="56" alt="Wolfi/Chainguard" title="Wolfi / Chainguard">
<img src="docs/assets/icons/distroless.svg" width="56" height="56" alt="Distroless" title="Distroless images"><br>
<img src="docs/assets/icons/sbom.svg" width="56" height="56" alt="SBOM" title="Publisher SBOMs (SPDX, CycloneDX)">
</td>
<td>
<img src="docs/assets/icons/almalinux.svg" width="56" height="56" alt="AlmaLinux" title="AlmaLinux">
<img src="docs/assets/icons/rockylinux.svg" width="56" height="56" alt="Rocky Linux" title="Rocky Linux">
<img src="docs/assets/icons/azurelinux.svg" width="56" height="56" alt="Azure Linux" title="Azure Linux / CBL-Mariner">
<img src="docs/assets/icons/windows.svg" width="56" height="56" alt="Windows" title="Windows">
<img src="docs/assets/icons/android.svg" width="56" height="56" alt="Android" title="Android">
<img src="docs/assets/icons/vmdisk.svg" width="56" height="56" alt="VM disks" title="VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI)">
</td></tr>
</table>

All regularly tested and compared with Trivy, Grype and OSV-Scanner on 87 real projects, images and systems → [benchmark results](docs/BENCH.md).

> [!IMPORTANT]
> **Although VigieVuln is an excellent tool—comprehensive, rigorously tested, and regularly updated; it is still relatively new, and like any other scanner, it may occasionally produce errors.
> Whenever possible, cross-check important findings with another analysis tool — though, among the tools we compared, none offers reports as comprehensive as VigieVuln.**

*Terminal demo recorded with VigieVuln 1.6.2.*

<p align="center"><img src="docs/assets/demo.gif" alt="vigievuln animated terminal demo: an offline Maven audit — dependencies absent from Maven Central flagged as private/internal, the compact single-line vulnerability-database progress, then findings coloured by severity" height="450"></p>

## Features

- **Multiple ecosystems in one pass**: Maven and Gradle, npm/Yarn/pnpm, Composer, PyPI, NuGet, Go, Ruby, Rust (Cargo) and C/C++ (Conan, Meson wraps, git submodules) — plus **vendored JS**, system images, committed **native binaries** and **embedded JARs**.
- **No build tools**; No `mvn`/`gradle`/`npm`/`pip`/`dotnet`/`go`, no `node_modules/` → [how](docs/COMPARISON.md#how-its-autonomous-no-build-tools)
- **CVE from multiple sources, merged & prioritised**; CVEProject + OSV.dev + Packagist security advisories + Ruby advisory database + NVD, plus the distributions' security trackers, Microsoft MSRC and the Android security bulletins for systems, ranked **CISA KEV → EPSS → CVSS**.
- **European vulnerability references**: ENISA **EUVD** id + ENISA's exploited flag, **GCVE** id, and the **CERT-FR** advisories citing it. Hosted proxy lookups send relevant CVE identifiers to the proxy.
- **Beyond CVEs**; Report **EOL and out-of-active-support** frameworks, deprecated/abandoned/yanked, outdated, SPDX **licenses**, and **private/internal packages**
- **CMS & frameworks audited as instances**; Symfony, Laravel, WordPress, Drupal, Joomla, PrestaShop, TYPO3, Magento/Adobe Commerce, SPIP, Ghost and Redmine with per-instance inventory (core, plugins, themes, bundles, components) → [the dedicated guide](docs/CMS-FRAMEWORKS.md)
- **Crypto material**; committed **certificates**, **private vs public keys** across PEM/OpenSSH/PuTTY/PGP and JKS/PKCS#12 keystores.
- **Concealed content**; a native **executable under an image, text or archive name**, and **runs of invisible Unicode characters** in text files, reported with their position and the text they carry — facts, not a malware verdict.
- **Air-gapped flow**; **zero network under `--offline`** → [Benchmark](docs/BENCHMARK.md) · [Air-gapped](#air-gapped-audits)
- **Native image and system audits**; Docker/OCI archives, registries, root filesystems, VM disks and live-system inventories without Docker; Linux packages of [a dozen distribution families](docs/IMAGES.md#supported-distributions), Windows images and hosts (installed software, missing security updates from Microsoft's MSRC), Android systems (security bulletins by patch level), ELF/Go metadata and publisher SBOMs, with explicit coverage. Image analysis in source scans is off by default; use `--images` or the separate `vigievuln system scan` command → [image guide](docs/IMAGES.md)
- **Hosted proxy/cache with a verified account**; `--set-proxy-cache vigievuln` → [hosted proxy](docs/USAGE.md#hosted-vigievuln-proxy)
- **Shared cache for a scanner fleet**; `vigievuln serve-cache` + `--proxy-cache`  → [cache usage](docs/USAGE.md#shared-proxy-cache-server-serve-cache----proxy-cache)
- **Supply-chain risk**; known-**malicious** advisories and suspected **typosquats** (`--typosquat`).
- **Audit-grade**; every report carries a **provenance manifest** and a **Methodology & limitations** chapter; a `SHA256SUMS`;
- **Says what was checked, and when**; every package carries the date of its last check per source: a report is **"Complete as of <date>"** or partial, with the packages not checked and why; `--freshness online|cached|offline|strict`, `--refresh-after`, `--max-age` → [freshness](docs/USAGE.md#freshness-and-completeness)
- **Counts real exposure** in images and systems; one finding per CVE and source package, the platforms of one image once; older kernels that do not run, packages from another origin no record decides and the CVEs a distribution dismisses (Debian "unimportant", Ubuntu "negligible") are set aside with their reason, still listed (`--include-minor` counts the latter) → [image guide](docs/IMAGES.md#running-kernel-closing-gestures-and-end-of-life)
- **Differential audits** diff against a prior run (`--baseline`) and CI can gate on *new* findings only.
- **Watch with alerts**; named projects, this host, inventories and images checked on a schedule or after each package installation, alerting by mail, program, webhook (Slack, ntfy) on new, worse, fixable and resolved findings → [watch](docs/USAGE.md#watch)
- **Reports in English or French** (`--lang fr`)
- **Outputs & CI**; Pro HTML report + JSON baseline by default + Word, Excel, CycloneDX 1.6 SBOM, CSAF 2.0 VEX, SARIF 2.1.0, JSON; gate with `--fail-on`, triage with `--ignore`/`--vex`.
- Report **made for productivity**; one offline page with a menu, an overview per family, a page per target, a filterable findings view and a remediation plan that copies as tickets or **short AI-agent prompts**; every chart copies as an image; brand templates (`--report-template`); `vigievuln report render` re-renders a `findings.json`.

📖 **[Usage & all flags](docs/USAGE.md)** · **[Architecture](docs/ARCHITECTURE.md)** · **[Comparison vs other tools](docs/COMPARISON.md)** · **[Data sources](docs/DATA-SOURCES.md)**



## More usage infos

### Faster scans using personal NVD API key

A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (instant) gives 10× faster enrichment: `vigievuln --set-nvd-key YOUR_KEY`. A few common runs; full list via `vigievuln --help` or [docs/USAGE.md](docs/USAGE.md)

### Faster scans using the VigieVuln DB European hosted cache

Use [Vigie Vuln DB](https://www.vigievuln.fr/) as a European-hosted source for scans, including reviewed VigieVuln advisories for Maven and npm.

```bash
vigievuln login                 # sign in and select the official proxy if none is configured
vigievuln scan ./code           # scan using the saved proxy and key
vigievuln setup --mode direct --sources all  # switch back to direct sources
```

The proxy receives package coordinates and CVE identifiers, not source code. Cached advisories remain usable offline; partial version evidence leaves other versions unknown. [Proxy guide](docs/USAGE.md#hosted-vigievuln-proxy).

### Include container images

Add `--images` to scan supported container images referenced by the project alongside its dependencies, without Docker; this option is off by default.

```bash
vigievuln scan ./code --images
vigievuln scan ./code --images-only    # the images alone → ./vigievuln-report-images
```

Images often bring far more findings than the dependencies: `--images-only` keeps them in a report of their own, next to the dependency report of a scan without the option.

The report keeps source and image findings in separate summaries and charts, highlighting vulnerable images and their most critical CVEs. [Image inputs, options and coverage](docs/IMAGES.md).

### Scan container / system images

`vigievuln system scan` audits an image, an archive, a root filesystem, a VM disk or a publisher SBOM without Docker: distribution packages, installed applications and binaries.

```bash
vigievuln system scan nginx:1.25                        # image from the local Docker engine or a registry
vigievuln system scan ./rootfs                          # directory, docker save archive, VM disk or SBOM
sudo vigievuln system collect / --output server.json    # on the server: inventory only, no network
sudo sh vigievuln-collect.sh -o server.tar.gz           # or, without Node.js: the POSIX shell collector of the package
vigievuln system scan server.json                       # on the auditor machine (or server.tar.gz)
```

Debian, Ubuntu, Alpine, the Red Hat family, SUSE, Azure Linux, Wolfi and others are assessed from their own advisories, Windows images and hosts from Microsoft's MSRC guides, Android systems from the Android security bulletins; what could not be assessed is stated in the report. [Inputs, supported distributions and limits](docs/IMAGES.md#supported-distributions).

### Air-gapped audits

Scan a confidential or disconnected project by preparing its advisory and dependency cache on an online machine. The source code and detailed report stay offline.

```bash
# Offline: export coordinates, excluding internal packages; review before transfer
vigievuln scan ./proj -e "^(client|internal)\." --export-anonymized deps.json

# Online: prepare a project-specific cache from the reviewed descriptor
vigievuln cache prepare deps.json --output vigievuln-cache.tar.gz

# Offline: import the cache and generate the report locally
vigievuln cache import vigievuln-cache.tar.gz
vigievuln scan ./proj --offline
```

Review the descriptor before sharing and the report's coverage and freshness information after scanning. An incomplete or outdated cache can limit results. [Offline workflow and cache options](docs/USAGE.md).

VigieVuln keeps its configuration (keys, account session, report templates, watch state) in `~/.config/vigie-vuln/` and its disposable cache in `~/.cache/vigie-vuln/` (macOS `~/Library/Application Support/VigieVuln/` and `~/Library/Caches/VigieVuln/`, Windows `%APPDATA%\VigieVuln\` and `%LOCALAPPDATA%\VigieVuln\Cache\`; `VIGIEVULN_CONFIG_DIR`, `VIGIEVULN_CACHE_DIR`). Version 1.6 moves the `~/.vigie-vuln/` of earlier releases there at its first run. [Where VigieVuln keeps its files](docs/USAGE.md#where-vigievuln-keeps-its-files).

### Keep projects and systems under watch

Name what to watch; each check scans it again, compares with the last check and alerts on what changed: a new finding at or above the level, one that became worse or known exploited, a fix published, a finding resolved.

```bash
vigievuln watch add shop ./shop --mail ops@example.org        # first check now: the baseline
vigievuln watch schedule 6h                                   # systemd user timer (or a printed crontab line)
sudo vigievuln system watch add prod-1 / --webhook https://ntfy.sh/my-topic --webhook-format ntfy
sudo vigievuln system watch schedule 1d                       # collection without network, then the check
sudo vigievuln system watch hooks on                          # also after each package installation
```

Everything runs locally; `--hosted` also hands the entry to the hosted service, which then e-mails you itself (a project's coordinates and versions, a system's distribution and packages; never source, paths or hostnames). [Watch guide](docs/USAGE.md#watch).

### More synthetic usage infos

```bash
vigievuln scan ./proj -e "^com\.acme\."                        # exclude private libs (coord regex)
vigievuln scan ./proj -t ../clean -e "^com\.acme\."            # extract only: normalised descriptors, private modules flagged
vigievuln scan ./proj -t ../clean -e "^com\.acme\." -a snyk   # same extraction + scan + merge Snyk
vigievuln scan ./proj --offline                                # fully offline (zero network, needs a warmed cache)
vigievuln scan ./proj -a osv-db,typosquat                      # OSV advisory matching + typosquat
vigievuln scan ./proj -a licenses --fail-on high               # license chapter + CI gate
vigievuln scan ./proj --report-json --baseline last.json --fail-on-new   # differential audit: fail CI on NEW findings
vigievuln diff last.json this.json                           # standalone diff of two findings JSONs
vigievuln scan ./proj -r html,json,xlsx                        # include the Excel workbook
vigievuln scan ./site --app-plugins wordpress --private-component wp-content/plugins/acme --offline
```


> [!IMPORTANT]
> **`--offline` reads the cache, it doesn't replace it.** On a *cold* cache there is nothing to
> match against;
> Air-gapped machines get their cache via [`cache export` / `cache import`](#air-gapped-audits).

## Why use vigievuln ?

An author-maintained comparison of audit workflows; see [`docs/COMPARISON.md`](docs/COMPARISON.md)
for versions, sources and limitations. `⚠️` indicates partial or conditional support.

| What an auditor actually needs to do                                                       | **VigieVuln** | OSV | Trivy | Grype+Syft | OWASP DC | Snyk |
| ------------------------------------------------------------------------------------------ | :-: | :-: | :-: | :-: | :-: | :-: |
| Audit a **100-module polyglot monorepo in one command**, with **no toolchain installed**  | ✅ 105 modules | ⚠️ reactor skipped | ⚠️ needs `~/.m2` | ⚠️ opt-in | ⚠️ Java build | ⚠️ `mvn` build |
| **Scan offline / air-gapped with cached data**                                            | ⚠️ cached metadata | ⚠️ limited | ⚠️ `~/.m2` | ⚠️ opt-in | ⚠️ mirror | ❌ |
| **Identify the private/internal deps** across a big project                               | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Extract cleaned deps descriptors** into an external directory                           | ✅ `-t` | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Report EOL / deprecated frameworks & deps**, transitive ones included                   | ✅ | ⚠️ deprecated only | ⚠️ OS distros only | ❌ | ❌ | ⚠️ web UI only |
| **Report committed keys & certificates**                                                  | ✅ | ❌ | ⚠️ key rule | ❌ | ❌ | ❌ |
| **Spot committed binaries** (`.dll`, `.exe`, …) and check them against their checksums    | ✅ | ❌ | ⚠️ some | ⚠️ patterns | ❌ | ❌ |
| **Clearly list what was *not* scanned** — before the client asks                          | ✅ warnings + method | ⚠️ log | ⚠️ log | ⚠️ log | ⚠️ log | ⚠️ log |
| **Answer "against what data?" six months later**                                          | ✅ | ❌ | ❌ | ⚠️ DB date | ⚠️ NVD date | ❌ |
| **Send a report, not a JSON dump**                                                       | ✅ HTML + `.doc` | ⚠️ HTML list | ⚠️ template | ❌ | ⚠️ HTML list | ⚠️ `snyk-to-html` |
| **Charts, per-CVE drill-down and a pasteable Word copy**                                 | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Make delta reports showing only what changed**                                         | ✅ `--baseline` | ❌ | ❌ | ❌ | ❌ | ⚠️ cloud |
| **Audit CMS/framework instances as such** — plugins, themes, publisher advisories       | ✅ 11 products | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Share one cache across the fleet**, API keys server-side                               | ✅ `serve-cache` | ❌ | ⚠️ local DB | ⚠️ local DB | ⚠️ local DB | ⚠️ cloud |


**Deliberately not a goal: reachability.** ( That's an AI or human Job )


## CMS & frameworks

See the [CMS coverage limits](docs/CMS-FRAMEWORKS.md#coverage-and-its-current-limits)
and [shared-cache operating limits](docs/USAGE.md#shared-proxy-cache-server-serve-cache----proxy-cache).

VigieVuln inventories the **instance**: core, plugins, themes, bundles and framework components with their observed versions, attributes dependency findings where ownership is established, and reports each instance in its own sub-chapter.

| Product | Inventory | Advisory lane |
| --- | --- | --- |
| **WordPress** | core (`wp-includes/version.php`), plugins (public or private by `Update URI`), themes | **Wordfence** production feed (API key, or a warmed catalogue offline) + **core checksums** integrity (api.wordpress.org) |
| **Drupal** | core (lock + `Drupal.php` marker), modules incl. `modules/contrib`, themes, profiles, Drupal 7 branch | **packages.drupal.org** per-package security advisories |
| **Symfony** | framework, framework-components, bundles, libraries; **Symfony Flex recipes** (`symfony.lock`) | the dependency lanes (OSV.dev, Packagist, NVD) — no publisher feed exists, and the coverage says so |
| **Laravel** | framework, bundles, libraries | the dependency lanes (OSV.dev, Packagist, NVD) |
| **PrestaShop** | core (`_PS_VERSION_`), modules, themes | the publisher's **GitHub security-advisories** feed |
| **TYPO3** | core, extensions | the publisher's **GitHub security-advisories** feed |
| **SPIP** | core (`$spip_version_branche` in `ecrire/inc_version.php`), dist plugins (`paquet.xml`), user plugins (`paquet.xml`/legacy `plugin.xml`) | **NVD product CVEs** (`cpe:2.3:a:spip:spip`) — the only machine-readable SPIP source; plugins stay honestly not-qualified |
| **Ghost** | core (root `ghost` package), themes | the npm dependency lanes (OSV.dev, NVD) for the `ghost` package and the dependencies |
| **Redmine** | core (`Redmine::VERSION`), locked gems | **NVD product CVEs** for the core (`cpe:2.3:a:redmine:redmine`) + the RubyGems dependency lanes |
| **Joomla / Magento (Adobe Commerce)** | core, extensions/modules, themes | no publisher feed gives identifiers and version ranges a scanner can match (Joomla's JSON list of vulnerable extensions names them in free text); components locked as Composer packages read as covered by the **dependency lanes**, the rest stays honestly **not qualified**. A Magento source distribution reports its exact version from the root `composer.json` |

Private/custom components are inventoried separately and never sent to any publisher. → **[the dedicated guide](docs/CMS-FRAMEWORKS.md)** · [application usage](docs/USAGE.md#application-inventory-experimental)


## Docs

- [`docs/USAGE.md`](docs/USAGE.md); every flag and workflow: offline/cache control, private registries, config files, recipes, safety rails.
- [`docs/CMS-FRAMEWORKS.md`](docs/CMS-FRAMEWORKS.md); the CMS/framework instance view: detection markers, per-product advisory lanes, coverage semantics and the air-gapped workflow.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md); internals: codecs, collection, matching, report pipeline.
- [`docs/COMPARISON.md`](docs/COMPARISON.md); vs OSV-Scanner / Trivy / Grype / OWASP DC / Snyk, and how it stays build-free.
- [`docs/BENCHMARK.md`](docs/BENCHMARK.md) — dated scanner comparisons on pinned projects, including warm and cold offline limitations.
- [`docs/DATA-SOURCES.md`](docs/DATA-SOURCES.md); the public datasets vigievuln uses + their licenses.
- [`CHANGELOG.md`](CHANGELOG.md) · [`CLAUDE.md`](CLAUDE.md); current release notes · code-level orientation for contributors.

### Interactive HTML samples

- **[Apache Dubbo 2.7.8 — open the report](https://9pings.github.io/VigieVuln/samples/dubbo.html)**: the project used for the report screenshot below; 105 Maven descriptors, 400 dependencies, direct/transitive CVEs, KEV matches, EOL and fix recommendations.
- **[Multi-instance CMS & frameworks — open the report](https://9pings.github.io/VigieVuln/samples/multi-cms-frameworks.html)**: WordPress 6.4.2, Drupal 8.5.0, Symfony Demo (Symfony 7.1.1) and BookStack v24.10 (Laravel 10.48.22), every ecosystem assessed, with findings attributed to each instance.
- **[Traefik v2.11.0 image](https://9pings.github.io/VigieVuln/samples/traefik-image.html)** and **[NGINX 1.24.0 image](https://9pings.github.io/VigieVuln/samples/nginx-image.html)**: container images acquired from the registry and inventoried without being run (Alpine and Debian packages, Go modules of the binary).

These are standalone reports from real scans, generated on **2026-12-30** with VigieVuln **1.6.2**, online against the public sources; all four are complete as of that date. Image counts are one vulnerability per CVE and source package. [Sample scope, numbers, sources and reproduction commands](docs/samples/README.md).

### Resolution and coverage

- **Gradle:** without a lock, POM-based resolution can differ from Gradle. Locks cover only their recorded configurations, which may mix runtime, tests and build tools.
- **Python:** exact pins are checked; transitives require a supported resolved lockfile or complete inventory.
- **Coverage:** missing metadata or unavailable advisory sources can cause omissions or false positives. Review report warnings.

See [usage](docs/USAGE.md) and [measured results](docs/BENCHMARK.md).

## Contributing

The most useful contribution to a young scanner is **telling it where it's wrong**: run it on a
real project and file a [false positive / false negative report](https://github.com/9pings/VigieVuln/issues/new?template=false_positive.yml)
with the coordinate and the manifest snippet that produced it. Dev setup, ground rules and the
codec extension point → [`CONTRIBUTING.md`](CONTRIBUTING.md). Vulnerabilities in vigievuln
itself → [`SECURITY.md`](SECURITY.md) (please report privately).

## License

Apache-2.0; see [`LICENSE`](LICENSE). `vigievuln --third-party-notices` prints the licenses of the libraries it is distributed with.
