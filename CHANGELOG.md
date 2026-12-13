# Release notes — VigieVuln

## Unreleased

- Go dependency reports now include bounded transitive chains proven by local module manifests or vendored imports, and coverage notices when relationship evidence is missing.
- NuGet records bounded direct-dependency chains from package locks and available assets or published dependency graphs, and reports missing relationship evidence without changing the package inventory.
- Ruby (Bundler) dependencies now carry proven direct/transitive scope and bounded root chains from `Gemfile.lock`, with coverage notices when relation evidence is missing or ambiguous.
- PyPI dependencies now retain direct/transitive relationships and bounded root chains from lockfile, manifest and pip-tools evidence, with coverage notices when those relationships cannot be established.

- Composer collection records proven transitive chains and production version scopes from local manifests and lockfiles while preserving development evidence; missing graph evidence marks scans incomplete and fails `--fail-on-incomplete`, while downstream occurrence expansion and update advice still need consumer fixes.
- Classify undeclared Gradle lockfile entries as transitive while preserving locked versions and development flags, and report missing manifest or dependency-chain evidence.
- Add the Rust (Cargo) codec for workspace manifests and Cargo.lock versions 1–4, with per-version dependency chains, scopes and source-aware advisory matching. Crates.io sparse-index metadata supplies latest and yanked versions through the cache and relay; unresolved requirements and unsupported sources produce coverage notices.
- Add a deliberately limited `cpp` codec: **C/C++: Conan lockfiles and text manifests, Meson wraps, git submodules**. Conan schema 0.4/0.5 locks preserve contexts and revisions; Python recipe presence is reported without reading or executing it. Meson archives/patches and unresolved declarations remain inventory gaps. A bounded Git index/loose-tree reader records submodule commits without running Git; archives without Git metadata remain unknown.
- Assess exact declared upstream commits or explicit tags through typed OSV repository queries, the existing relay/cache route and complete-query offline replay. Findings are labelled declared; unrelated repository entries, unresolved patches and weak identities do not produce findings. Empty/missing evidence never establishes safety or remediation. Conan references have no inferred upstream mapping in this phase, and package names never choose a CPE.
- Add `cpp` to `--ecosystem`, `-d`, `--no-cpp` and shell completions. Preserve occurrence identity and declared-source evidence in exports. This does not add vcpkg, CMake/CPM, Bazel, SwiftPM, vendored-source, NVD-product or image coverage.

- Add initial Android inventory for extracted roots/partition directories, raw or sparse ext4 partitions already accepted by the disk reader, and saved inventories. Build properties retain partition evidence and conflicts; APK binary manifests supply package names and versions, including unknown versions. The official SDK feed assesses declared system patch coverage initially for stable Android 14 / SDK 34, with cached offline replay. Missing security-update coverage lists fixing levels and CVEs without claiming exploitability. Feed completeness, vendor/SoC, kernel, Mainline and active device state remain explicit gaps; no additional firmware-container/filesystem adapters or APK library assessment are included.
- Identify Windows images. `system scan` reads the registry of a Windows image as files (the `SOFTWARE` hive of the base layer and the delta hive of each later layer, merged as a container sees them) and names the product, the installation type and the full version, update revision included: `Windows Server 2019 (Server Core) 10.0.17763.9625`. Nothing of the image is executed. Such an image was reported with no system identity, and every file of Windows as a separate binary (1201 for `nanoserver:ltsc2022`, half of them from the Hyper-V copy of Windows).
- Windows layers are extracted as the system drive (`Windows/System32/…`, `Program Files/…`); the `UtilityVM/` copy is left out, and the `Windows/` directory is attributed to the operating system instead of being listed file by file, together with the files that Windows hard-links from its component store to other places of the drive (386 of them in `dotnet/framework/aspnet:4.8`). What is installed elsewhere on the drive is inventoried as before.
- Assess Windows security updates from Microsoft MSRC guides using the full installed build. Missing CVEs belong to one direct operating-system component, with the usual priority, enrichment, baseline and export handling; HTML and Word keep detail for its 100 highest-priority advisories. Reports show the guides read, their dates, a table of cumulative updates and one update/rebuild action. A clean result means no missing fix in those guides; unavailable or partial evidence remains incomplete. Nano Server uses the fixes of the same-build Server Core product with an approximation notice. Cached guides support offline scans. Programs recorded in the registry are not listed yet.
- A Windows image declared in a project (`FROM mcr.microsoft.com/windows/servercore:ltsc2022`) is scanned by `scan --images` like any other image, with nothing to specify. Such a declaration was looked up as `linux/amd64` and failed with "requested platform is absent from image index"; when no platform is declared and the image has none for Linux, its Windows image is scanned, the newest version when the tag holds several, and the report says which.
- `--platform` accepts an operating-system version, in containerd's spelling: `--platform 'windows(10.0.17763)/amd64'`. One tag can hold several Windows versions (`dotnet/framework/aspnet:4.8` holds two); they are now told apart in labels (`windows(10.0.17763.9625)/amd64`) and in image update suggestions, which compare images of the same build family.
- The registry is read with hivex (Red Hat, LGPL-2.1), compiled to WebAssembly and shipped in the package; `scripts/build-hivex-wasm.sh` rebuilds it from pinned sources, and its notices are in `--third-party-notices`.
- `vigievuln --third-party-notices` prints the licenses and notices of every library VigieVuln is distributed with. The standalone executables contain these libraries in one file, and their archives carried the license files of two of them only (7z-wasm and pep440). The same text is now also in the archives, as `licenses/THIRD-PARTY-NOTICES.txt`. An npm installation is unchanged: each dependency is installed as its own package, with its license files.

## [1.4.4] — 2026-12-09

- Stop warning about the VigieVuln reviewed advisories for every version they do not name: such a record establishes which versions are affected (Keycloak CVE-2026-18569: 26.7.0 to 26.7.2, and 26.8.1 not affected), and a version outside it, such as 26.8.2, raised a "Source data unavailable" warning per advisory and marked the report incomplete. Those versions are left to the other sources, without a notice. Online and air-gapped scans behave the same.
- Update `stream-json` to 3.9 and `stream-chain` to 4.4, used to read the Freexian ELTS tracker: `stream-json` 1.9 carried a prototype pollution in its object assembler (GHSA-mjw6-4jj6-33hc) and two denial-of-service issues.
- Update `minimatch` to 11.0.12 (quadratic pattern compilation and unbounded pattern cache, GHSA-cf2h-pxjq-68xw, GHSA-hqmv-qgp3-jx75, GHSA-c859-jr93-m5j4), `glob` to 14.0.9 through `rimraf`, `retire` to 6.1.2 and `tar-stream` to 3.3.0. `npm audit` reports no vulnerability in the runtime dependencies.
- An image archive whose pax header puts a NUL byte in a path is now refused by `tar-stream` itself ("pax path contains a null byte"), before VigieVuln's own path check; it was and remains rejected.
- Update `htmlparser2` to 12 and `domutils` to 4.1.2, used to read Debian Security Tracker, Freexian ELTS tracker and MIT Kerberos pages: `domutils` before 4.1.0 has six denial-of-service issues, among them unbounded recursion in `textContent()` and `findOne()` and quadratic time in `findAll()` (CVE-2026-145158, CVE-2026-145164 to CVE-2026-145168). Found by scanning VigieVuln with itself; `npm audit` did not report them.
- Update `fflate` to 0.8.4 (denial of service in `unzip`/`unzipSync`, CVE-2026-142183) and `resedit` to 3.1.1.
- `xml2js` 0.6.2 remains: CVE-2026-142213 (XML injection through CDATA sections in the builder) has no fixed release.

## [1.4.3] — 2026-12-08

- Report a native executable committed under a name that announces other content (`logo.png`, `notes.txt`, `backup.zip`…): the file is kept in the unmanaged binaries, marked **extension≠content**, with the announced type and the format read from its header (ELF, PE, Mach-O). A PE or Mach-O image under such a name was ignored; an ELF one was listed without a remark. Executables under a neutral or unknown extension are unchanged.
- Report text files holding a run of at least 8 consecutive invisible Unicode characters (variation selectors, tag characters, zero-width characters), the way payloads were hidden in packages and repositories in 2025: file, line and column, the characters, and the text they carry when it decodes. In the HTML and Word report, `findings.json` (`hiddenText`), the workbook and SARIF (`FAD-HIDDEN-TEXT`); `-d hidden-text` turns it off. Source scans only.
- Both are facts about a file, not a malware verdict: they do not change `--fail-on`, and VigieVuln still has no antivirus lane.
- Show beside the KEV flag the product CISA names as exploited ("KEV: Google Brotli"), in the priority cell, the finding detail, the console and `findings.json` (`kevVendor`, `kevProduct`, `kevName`). One CVE can cover several products: CVE-2026-111497 is exploited in Google's C Brotli decoder and also designates its Go port, where the maintainer describes a denial of service. The product is shown, never compared with the package: over the catalogue of 2026-12-03, a name comparison would have set aside 81 of 287 real package findings (Rails → `actionpack`, Chromium WebP → `pillow`, HTTP/2 → `golang.org/x/net`). The names appear at the next refresh of the catalogue cache.
- Say who rated a finding when the advisory that matched the package carried no rating of its own (Go and RustSec advisories, PyPA and Packagist records): "Severity source: NVD record · CVE-… — the advisory GO-… gives no severity of its own", or "Score source" when the advisory gave the severity and NVD only the number. Source scans now record `severitySource`, `scoreSource` and `riskEvidence` as image scans did.
- Show the summary of the advisory that matched the package under the description, when that description is the text of the CVE record (`descriptionSource` in `findings.json`): the Go advisory "Excessive memory allocation…" was replaced by the CVE text on remote code execution and appeared nowhere in the report.
- None of the three changes a severity, a priority or the `--fail-on` result.
- Stop turning every saved advisory consultation into a warning when no `--max-advisory-age` is given: the unset option counted as a maximum age of zero, so an offline or air-gapped scan raised one "source-stale" warning per package for the VigieVuln reviewed advisories ("reviewed advisory consultation for globals is from …"), and the stale OSV consultations counted against the scan's completeness. The age of saved data is now one informational line per source with the oldest collection date; with `--max-advisory-age`, an expired consultation remains a warning, one per source with the number of packages.

## [1.4.2] — 2026-12-02

- Export in a prepared archive (`cache prepare <descriptor|inventory>`) only what the preparation read or wrote: the advisories and CVE records of the packages it looked up, their NVD records, the Maven POMs, publisher advisories and registry answers it used. The archive carried the generic cache of every scan made on the machine (POMs, CMS plugin advisories, Composer package names, system trackers and registry lookups of other projects), the complete CVEProject corpus as soon as the descriptor held a CMS instance, a binary or an image, and the complete local cache for a system inventory or a descriptor without package coordinates. On a machine with a 2.9 GB cache, the archive of a 23-dependency project goes from 60 MB to 9 MB, that of a WordPress instance from 640 MB to 7 MB and that of an Alpine image inventory to 9 MB, with the same offline findings.
- Carry the retire.js signatures in every prepared project archive: a descriptor without an npm manifest left them out unless an earlier scan had cached them, while the offline scan looks for vendored JavaScript in any tree.
- Carry in the archive the CVE records named by the publisher advisories warmed for a CMS instance, with the NVD, EPSS, KEV, EUVD and CERT-FR data the cache holds for them.
- Stop consulting the advisory store for packages the scan does not hold while matching CVEProject records (5 767 lookups for a one-package project).
- Put the vulnerabilities of a host's interpreters, applications and services under their own collapsible heading, with their count of distinct advisories: the findings table followed the inventory table without a separation.

## [1.4.1] — 2026-11-29

- Remove the `fad-checker` and `fad` command aliases from the package: the command is `vigievuln`. A script that still calls an alias must be updated. The `fad-checker.js` entry file stays in the package.
- Read a CERT-FR advisory again when its listing shows another title, and once a day the alerts revised in the last 30 days: CERT-FR edits a recent alert in place (a CVE added, "[MàJ]" before the title) without a new revision, so the index kept the first version and the CVE was never linked to the alert.
- Wrap long legend entries in the report charts: one entry naming several modules ("Shared: …") shrank the four charts of the summary row.

## [1.4.0] — 2026-11-28

- Close every HTML and Word report on a disclaimer, in the report language, and carry it in `findings.json` (`disclaimer`): an automated aid built from public data that may be incomplete or wrong, provided as is, without liability.
- Scan only the container images a project declares with `vigievuln scan <path> --images-only`: the report goes to `./vigievuln-report-images`, apart from the dependency report of a scan without the option.
- Acquire images whose index states the image config type as `artifactType` (cgr.dev: Wolfi, Chainguard); they were refused as "no runnable images".
- Ask a relay for one release of the Freexian tracker: the complete record of a kernel package exceeded the relay's answer limit, so a proxied scan of a Debian system lost that source.
- Stop requiring a second advisory source for components owned by an OS package: a proxied system scan reported them unassessed.
- Follow Maven dependencies whose version comes from `dependencyManagement`, a parent or a BOM in hosted project monitoring: `watch` exported them with an unknown relation, which excluded them (4 of 93 Maven dependencies of a multi-module project were followed, 54 now).
- Show why the service refused a project (`project request failed (HTTP 403): direct dependency limit exceeded (263/100 distinct coordinates)`) instead of the status alone.
- Count the reviewed VigieVuln advisories as a consulted source when OSV is disabled: a proxied scan run with `--no-osv` was cancelled as unassessed although they had answered.
- Treat a consultation made during the run as current under `--advisory-query-ttl 0`: the reviewed advisories just fetched were reported stale and not counted.
- Correct the `watch` help and the usage guide, which still named the removed `-s` option.
- Assess Wolfi and Chainguard OS systems from the security database of their package repositories.
- Assess Red Hat Enterprise Linux and UBI, CentOS Linux, Oracle Linux, SUSE Linux Enterprise, openSUSE Leap and Tumbleweed, Azure Linux and CBL-Mariner, Mageia and openEuler systems from their `os-release` identity, without any advisory configuration. On a Red Hat UBI 8.6 image every fixed advisory reported by Trivy (567) and Grype (587) is found.
- Report the vulnerabilities Red Hat states are present without a fix (affected, fix deferred, will not fix, out of support scope), from its OVAL data, for Red Hat Enterprise Linux 6 to 9 and the distributions rebuilt from it; one finding per source package names the packages concerned. Use Red Hat errata as a second source for AlmaLinux and Rocky Linux, whose own errata miss updates: on a Rocky Linux 8.6 image, 2 700 of the 2 705 fixed advisories reported by Grype are found (1 910 before) and 4 539 of its 4 593 unfixed ones.
- Match RubyGems dependencies, in projects and in images, against the Ruby advisory database (rubysec/ruby-advisory-db, the data `bundler-audit` reads), on by default: it carries advisories OSV does not have for gems. On Mastodon v4.0.2 it adds 27 advisories (net-ssh, puma, doorkeeper, sanitize…) and every finding of Trivy is now covered (526 of 526).
- Reorganise `lib/`: only command entry points and configuration remain at its root; each data source has its folder under `lib/providers/<name>/` holding its requests and its own code, and the other modules are grouped by theme (`cache`, `advisories`, `findings`, `scan`, `inventory`, `reports`, `images`, `applications`, `maintenance`, `service`). `lib/README.md` describes the layout. The `exports` map of `package.json` keeps the module paths used by the server working.
- Group system-scan advisories by project or CMS instance, with direct and transitive findings and their source paths.
- Keep CMS modules and themes under their instance. Group extension advisories by owner, give private extensions their own dependency breakdown, and collapse component inventories by default.
- Give the host its own inventory and findings for interpreters, services and system dependencies. Show the container images chapter when local image inspection was requested.

- Recognise Ghost and Redmine through the shared application plugins, read multi-document pnpm lockfiles, and attribute direct, indirect and development dependencies to the owning application.
- Report unique advisory identifiers alongside active occurrences, show distribution urgency beside CVSS, and distinguish security maintenance from end of life. Supply verified remediation versions for RubyGems, PyPI and stable Composer releases where the advisory establishes a safe boundary.
- Compare upstream language advisories for distribution-owned components and retain uncertain downstream applicability with its evidence. Identify the PrestaShop Docker installation template separately from the deployed tree.

- Run system work with `vigievuln system collect` and `vigievuln system scan`; they replace the `collect`, `analyse` and `image` commands. Scan a project with `vigievuln scan <path>`; the `-s`, `--src` and `--source` flags are rejected.
- Publish the reports of a scan with coverage gaps, marked incomplete: a banner and chapter 0 list each gap, `summary.scanReliable` is `false`, and the terminal names the checks that did not complete. A scan is cancelled only without any inventory or any assessing advisory source. `--fail-on-incomplete` restores cancellation for the listed capabilities.
- Scan images and systems that contain systemd: backslashes in file names are accepted on POSIX hosts. Clamp symbolic links that climb above the root, keep a symlink target when an opaque whiteout replaces the link, and read the dpkg `status.d` directory of distroless images.
- Treat the members of pnpm, npm and Yarn workspaces as covered by the root lockfile, and stop warning about manifests that declare no dependency. Report a Maven type or classifier variant only when it resolves to another version, and name the coordinates.
- Read every OSV severity entry, so a CVSS v4 vector listed first no longer hides a scorable v3 vector or the distribution rating. Take severity, score and vector from one source when merging, the highest rating first. Honour OSV `versions` lists beside ranges for system packages and Composer pre-release rules for Drupal advisories.
- Assess signed Debian and Ubuntu kernel images under the `linux` source. Match RPM errata for packages with an epoch, and apply a module-stream erratum only to packages of that stream. Version a Go application built from a checkout from its own linker flag (`-X main.Version=…`) or an unprefixed version label, once the Go module proxy records the same revision: the 80 advisories of Gitea 1.23.8 reported by other scanners are now found. Name Go applications whose main module still has no verifiable version.
- Record each package's CVEProject consultation in a project cache archive, so an air-gapped scan of a prepared project is no longer reported as lacking a second advisory source. Keep `cache prepare` free of finding gates.
- Assess WordPress plugins and themes by default, under their header or directory slug, and read plugin headers as WordPress does (Akismet was not inventoried). List private CMS extensions, including those the public catalogue does not know, with the private packages of the other ecosystems instead of marking the report incomplete.
- Consult the publisher advisories of a detected Drupal, PrestaShop, TYPO3 or SPIP installation in every online scan; the `--…-advisories-live` options are no longer needed.
- Let `--fail-on-incomplete` pass on a complete project that contains no CMS application. Stop warning about Composer, PyPI and NuGet manifests that declare no dependency.
- Report a distribution CVE once instead of once per advisory lane (`DEBIAN-CVE-x` and `CVE-x`), and fold a DSA or DLA announcement into the CVEs it covers. Detail an advisory once for all the packages built from one source package, naming the others in its row, and keep full detail for the 100 highest-priority advisories of each source or component; the others are counted in the HTML report and kept as compact entries in the JSON, SBOM, SARIF and CSAF exports. On a Debian 12 system with a kernel package the HTML report goes from 195 MB to 10 MB and `findings.json` from 278 MB to 39 MB.
- Read large batches of CVE records from the NVD mirror first, even with an API key, and request ENISA EUVD records only for detailed findings and CVEs still lacking a rating or a description: an online scan of a system with a kernel package goes from 92 minutes to 8 with an empty cache. Record the duration of each system-scan stage and report a stage or a collection that runs for more than 30 seconds on stderr.
- Read the source package and the epoch a CycloneDX or SPDX producer declares for a system package (package URL `upstream` and `epoch` qualifiers, VigieVuln, Trivy and Syft properties): a scanned SBOM of an Alpine image reported nothing, and a Trivy SBOM of Debian 12 now gives the same 242 findings as the image. Keep a distribution source that returns several hundred thousand assessments on a large host instead of losing it to a stack overflow.
- Keep the Freexian tracker data of every Debian system assessed on a cache: scanning or preparing a second system of the same release no longer left the first one with partial coverage when replayed offline.
- Report the unreadable paths of a collection run without root as one notice with their count, instead of one warning per path.
- Inventory single-file WordPress plugins placed directly in `plugins/` and assess them under the slug of their official `Plugin URI`.
- On AlmaLinux and Rocky Linux: no longer count an imported RPM signing key (`gpg-pubkey`) as a package without advisory coverage, state in the report that packages are assessed against published errata only, and report a CVE identifier that the record sources definitively do not hold as not published yet instead of marking the scan incomplete.
- Leave kernel, virtual, network and FUSE filesystems out of a live system collection, and add `--exclude-path` to `system collect` and `system scan`.
- Bind registry credentials to one host with `registry` in the `--registry-auth` file or `VIGIEVULN_REGISTRY_HOST`; bound credentials are never sent to another registry.
- Do not apply a malicious-package advisory to a same-named dependency that the lockfile resolves from a Git forge or a local path.
- Fail a project scan on a known-malicious package without `--fail-on`, as system scans do. Keep `cache import --force` a merge unless `--replace` is given. Warn that the advisory tracker of an end-of-life distribution is frozen.

## [1.3.4] — 2026-11-25

- Collect Linux filesystems, local container images and supported VM disks offline with `vigievuln collect`. Replay the portable inventory and generate reports on the auditor machine with `vigievuln analyse`.
- Identify CMS and framework instances, keep their evidence paths, and report installed libraries and other system dependencies separately. Add local Docker image selection from project declarations.
- Include a Linux x86_64 musl archive for Alpine alongside the glibc release.
- Show progress while processing CVEProject records during advisory preparation.

## [1.3.3] — 2026-11-22

- Identify interpreters, embedded runtimes and network services in container images with 75 product fingerprints. Extract versions from supported ELF binaries, Windows resources and installation metadata.
- Check supported upstream binary versions against NVD and retain distribution advisory handling for installed OS packages.
- Group interpreters and services in image details and CVE reports, including detection evidence, unknown versions and incomplete advisory checks.

## [1.3.2] — 2026-11-20

- Group image CVEs by installation source and show declared image references first; omit unaffected image sub-dependencies from report inventories.
- Add optional `--image-retire` inspection of deployed JavaScript, excluding package stores, with offline reassessment and explicit coverage limits.
- Reduce report size with compact JSON and shared identical HTML CVE details, retaining vulnerability evidence and occurrences.
- Assess vendor NGINX packages on Alpine using retained maintainer metadata; refresh older inventories online.
- Respect branch-specific NGINX fixes and accept CVE identifiers with or without their prefix in the official feed.
- Warn when image references are not pinned by digest, including numeric version tags, in source and registry image scans.

## [1.3.1] — 2026-11-18

- Summarize NVD/EUVD record availability in one warning, separate from discovery coverage.
- Separate source and image summaries and charts; rank vulnerable images with their most critical CVEs.
- Restore the documented scanner feature comparison on the project site.
- Inventory installed image libraries and nested CLI tools separately, without resolving their declared dependencies.
- Ignore npm metadata fragments and separate image warnings from project warnings.
