
# VigieVuln CLI repository

This Git repository contains the `vigievuln` npm CLI at its root. Run `npm ci`,
`npm test`, and `npm run pack:release` here. The package version is 1.6.3;
`package.json` is authoritative for the version and supported Node.js releases.
The independent server repository lives alongside this checkout at `../server-main`.
It consumes the CLI through its npm dependency. There is no parent repository.
The configuration directory is `~/.config/vigie-vuln/` (config.json, session/, templates/, watch/)
and the cache directory `~/.cache/vigie-vuln/` (`cache.sqlite`, proxy-scopes/, serve-cache/), with
the platform equivalents and overrides of `lib/cache/directory.js`; releases up to 1.5 used
`~/.vigie-vuln/`, moved at the first run (`lib/cache/migration.js`). Current advisories and cached
resources use SQLite (`cache.sqlite`). Legacy filesystem cache
archives are not imported into the current format. Some protocol and schema names retain
their historical `fad` prefix; do not infer cache-format compatibility from that prefix.

## Current implementation and audit limits

- Source-tree image discovery and analysis are off by default; opt in with `--images`.
  `vigievuln system scan` inspects OCI images, archives, root filesystems, VM disks,
  collected inventories and publisher SBOMs; `vigievuln system collect` writes the portable
  inventory. Coverage depends on the available content and supported formats.
- A Windows image or system drive is identified from its registry hives (base hive and
  layer delta hives, read with hivex compiled to WebAssembly; nothing is executed) and its
  `Windows/` directory is attributed to the system. Security updates are assessed against
  Microsoft MSRC guides using the full build and installation type. All missing CVEs
  belong to one direct OS component; cumulative updates have a compact table and one
  update action. A clean result names the dates and number of guides read. Guides that
  could not be read leave the build not checked (the report partial); an excluded source or a build the
  inventory does not establish is not checkable. Nano Server uses the same-build
  Server Core product with an explicit approximation notice. Cached guides support offline
  replay; no report limits the number of results, however large. The programs
  recorded in the registry (Programs and Features, .NET Framework, IIS) are direct
  components of the system; a program gets a verdict only from a lane that establishes
  its identity, and no identity is guessed from a display name. Unidentified native files
  of a Windows target are reported per software folder, never one row per file.
- On a live Windows host, `system collect` exports the registry hives with the system's
  own `reg.exe` (elevation required; without it the registry part says so and the
  inventory is incomplete) and reads them with the same reader (`lib/system-inventory/windows/live.js`).
  The host's own Windows PowerShell protects the staging directory, tells why an export was
  refused and walks the file system; both are run from `SystemRoot`, without a shell, and
  nothing else is executed.
- Android: an extracted root, a partition set or an image (`super`, ext4, EROFS, factory
  ZIP, full OTA) is identified from its build properties and assessed against the Android security bulletins by patch
  level; applications (APK) and factory APEX modules are software, the system's native
  files are not listed. `system collect --adb` asks a device through an ADB server that is
  already running (a loopback socket, the one network access outside `lib/providers/index.js`);
  the tool starts nothing and installs nothing. Incremental
  OTA, LZMA-compressed EROFS and F2FS are refused by name. No real device was tested.
- Rust (`Cargo.lock`/`Cargo.toml`) and a first C/C++ support (Conan, Meson wraps, git
  submodules) are codecs like the others; C/C++ coverage is limited to what those files
  declare. ConanCenter packages listed in a curated recipe-to-CPE table
  (`data/conancenter-cpe.json`) are assessed against NVD by product name and version, and
  against the CVE records' own affected entries from the local CVE list (exact CPE or declared
  CNA vendor/product pair only); recipe patches are not interpreted and packages outside the
  table are not assessed that way.
- The update-advice chapter, the JSON `remediation` collection and the XLSX sheet are
  three renderings of one model (`lib/findings/remediation-plan.js`): owners (projects,
  CMS instances, images, systems) with the direct changes to make, and explicit exceptions.
- The image advice never keeps an image on a branch its publisher ended (`lib/images/branches.js`): when the tag is the
  version of a catalogued program (`lifecycle` in `data/fingerprints`), it names the last version of its branch (advised
  only without a known vulnerability the newest branch lacks) and the last of the newest supported branch (with a warning).
  Only the program is assessed at those versions; sources that do not answer give "not checked", never "none".
- The binary codec uses hash lookups and also extracts bounded PE/ELF metadata and Go
  build information where available, including extensionless ELF executables. Metadata
  is evidence, not a guarantee of package identity. The function table of an ELF Go
  binary (Go 1.16 and later) decides the standard library advisories that name
  functions: one is reported only when the binary contains a function or package it names.
- A Go SBOM component whose package URL has a subpath is assessed under the module path
  the subpath designates (major version suffix, else the Go module proxy, cached);
  undetermined, its advisories stay undecidable (`lib/artifacts/go-module-paths.js`).
- Catalogued runtimes and services found outside the package manager are assessed against
  NVD CPE configurations and against the CVE records' own affected entries from the local
  CVE list (`lib/advisories/product-records.js`): exact CPE or declared vendor/product
  identity only; a statement that cannot be evaluated stays undetermined.
- Two concealment facts are reported in source scans, never as a malware verdict and never
  in the `--fail-on` gate: a native executable under a name that announces other content
  (`contentMismatch`, `lib/codecs/binary/`), and runs of at least 8 invisible Unicode
  characters in text files (`lib/hidden-text/`). There is no antivirus or signature lane.
- Gradle lockfiles record resolved versions for the configurations actually locked; the
  inventory can combine compile, runtime, test and tool configurations. Without a lock,
  the static POM walk is not Gradle resolution and may pick wrong versions or miss
  dependencies. See `docs/USAGE.md` and `docs/ARCHITECTURE.md`.
- Without a Python lockfile, requirements and project manifests are parsed best-effort;
  the scanner does not run pip or resolve a complete Python dependency graph.
- A `Gemfile` without `Gemfile.lock` is read as text, never executed: only gems pinned to
  one exact version are inventoried, and a `no-lockfile` note states what was read.
- `watch` / `system watch` (`lib/watch/`) run the ordinary scans in child processes and compare them by
  target, advisory and package; a finding is resolved unit by unit, only where its package was checked this time
  against data at least as recent as the check that established it (`lib/findings/diff.js` unitGap). `fad-system/1` sends only
  distribution and packages (`lib/inventory/system-descriptor.js`); the package-only refresh of a host
  re-reads the package databases, never the rest of the filesystem.
- CycloneDX exports retain each known version for Maven, npm and PyPI coordinate records;
  an export is limited by the evidence the scan collected.

## Working in this repository

- Install with `npm ci`; run `npm test` and focused fixture tests for changed behavior.
- Ordinary tests use local fixtures and fake providers. Network integration tests are opt-in.
- Code layout: [lib/README.md](lib/README.md). Only command entry points and configuration live at the root of
  `lib/`; code specific to one data source goes in `lib/providers/<name>/`, to one ecosystem in `lib/codecs/<name>/`.
- Register ecosystem parsers as codecs; see [architecture](docs/ARCHITECTURE.md).
- Preserve per-version manifest attribution and source evidence when merging findings.
- Keep dependency discovery, advisory applicability and CVE record enrichment distinct.
- Retain indeterminate verdicts; missing evidence must not become a clean result or a resolved baseline finding.
- Completeness has one rule (`lib/freshness/`, docs/USAGE.md "Freshness and completeness"): every (source, unit) to
  check carries the date of its last successful check ("nothing known" is a check); a unit is checked when one of
  its required sources (`requirements.js`, the matrix) has a check that counts under the run's policy (`policy.js`:
  strategies online/cached/offline/strict, refresh-after and max-age per family). The report is complete ("Complete
  as of <date>", the oldest counting check, online or offline) or partial: one statement of how many units were not
  checked, where and why (`verification.js`, `statement.js`). Age never removes data: it only decides whether a check
  counts. A source's silence is never a failure by itself (`from-scan.js` settleWarnings: a note); VigieVuln's own
  failures (unreadable file, crashed lane, required CMS/Windows/Android/product check) make the report partial where
  they happened. Not checkable units (version unknown, private, no source, excluded, no identity) never do. Lanes do
  not judge the age of what they read: they read it and pass its date (`onConsulted`, `lib/freshness/record.js`).
  The report is always written; exit 2 when nothing could be checked, under `--fail-on-incomplete`/`strict` when
  partial, under `--fail-on kev` when exploitation was not checked. Display caps: 3 terminal lines, 1 badge and at
  most 1 banner, 2 lines per alert, 1 per status entry; the JSON keeps every unit (`verification.units`).
- Keep source and image findings separate in executive summaries and charts.
- Follow [release instructions](docs/RELEASING.md) for packaging and publication.

[Usage](docs/USAGE.md) · [Images](docs/IMAGES.md) · [Contributing](CONTRIBUTING.md)
