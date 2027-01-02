# How the code is organised

`vigievuln.js` at the repository root is the executable. It routes each command to one of
the entry points below, and runs the project scan (`scan <path>`) itself.

## Where it starts: the files at the root of `lib/`

| File | What starts there |
|---|---|
| `cli-command-routing.js` | maps the command line (`scan`, `system`, `cache`, `account`…) to an entry point |
| `cli-image.js` | `system scan`: images, archives, root filesystems, inventories, SBOMs |
| `cli-collect.js` | `system collect`: inventory of a live system or a root filesystem |
| `cli-project-commands.js` | account and hosted-project commands |
| `cli-setup.js` | `setup`: interactive configuration |
| `cli-report.js` | `report`: report templates (list, validate, init) and `report render`, the HTML report of findings documents without scanning again |
| `cli-watch.js` | `watch` and `system watch`: named projects and systems under watch, with alerts |
| `cli-groups.js` | option groups and report formats (`-r html,json…`) |
| `options-env.js` | how an option is resolved: command line, environment, configuration file |
| `config.js` | the user configuration file (`config.json` of the configuration directory, `~/.config/vigie-vuln/` on Linux) |
| `source-input.js` | the scanned source: a directory or an archive |
| `ui.js` | terminal output: banner, sections, colours |

Nothing else lives at the root of `lib/`. A new module goes in the folder of its theme.

## Folders

| Folder | Content |
|---|---|
| `providers/` | One folder per data source. `providers/index.js` is the single entry point for every network lookup (cache, proxy or direct request). One exception, which is not a lookup of a data source: `system-inventory/android/adb.js` talks to the ADB server of the machine over a loopback socket. `providers/<name>/index.js` describes the source's requests; the other files of the folder are everything specific to that source: parsing, enrichment, matching rules. The other files at the root serve every source: the proxy throttle, the circuits and time budgets of a run (`source-circuit.js`), the probable cause and remedy of an unusable answer (`failure-cause.js`). |
| `codecs/` | One codec per ecosystem (Maven, Gradle, npm, Yarn, PyPI, Composer, Go, NuGet, Ruby, Cargo, binaries): manifests, lockfiles, registry metadata, version ordering. `codecs/maven/` holds the POM model, reactor, BOMs and transitive resolution. |
| `inventory/` | The dependency model shared by every codec (`dep-record.js`), descriptors (`project-descriptor.js` fad-deps/2, `system-descriptor.js` fad-system/1), package URLs, private and unmanaged components, directory walking. |
| `advisories/` | The advisory store and the matching of native CVE records against packages. |
| `findings/` | What happens to a match once found: merging sources, severity, priority, enrichment, evidence, attribution, suppression, CI gate, differential audit. |
| `scan/` | Facts about a run: coverage, reliability and the publication policy, diagnostics, source health, provenance, the network options and budgets of a run (`network-run.js`). |
| `freshness/` | The one freshness policy of a run and the verification of a report: families of data and their two durations, the four strategies and `decide()` (`policy.js`), which source must check each kind of unit (`requirements.js`), what was checked, when and by which source, and whether the report is complete (`verification.js`), and its one statement in every output (`statement.js`). |
| `reports/` | HTML report (`html/`: page, views, browser runtime; `model/`: the report model; `templates/`: brand templates), delta model (`delta/`) and alert texts (`text/`), watch status page (`status/`) and fleet view (`fleet/`); the previous HTML and Word report, JSON, CycloneDX, SARIF, CSAF and Excel exports, charts, localisation, the end-of-scan terminal summary shared by the project and system scans (`terminal.js`), the tool's own third-party notices (`--third-party-notices`). |
| `cache/` | SQLite cache, cache archives for air-gapped use, the proxy cache, the pull-through resource cache (`cache/resource/`); where VigieVuln keeps its files, the configuration and cache directories of each platform (`directory.js`), the move of the home dot-folders of earlier releases into them (`migration.js`) and the startup cleanup of the cache directory (`startup.js`). |
| `images/` | Image references in source trees, registry client, local Docker engine, extraction roots. |
| `artifacts/` | Acquisition and assessment of system targets: layers, disks, installed applications, binaries, SBOM input. |
| `system-inventory/` | Installed packages of a system and their assessment against distribution advisories. `system-inventory/windows/` identifies a Windows system from its registry hives, read with hivex compiled to WebAssembly (`hivex/`, rebuilt by `scripts/build-hivex-wasm.sh`). `system-inventory/android/image/` reads Android images in place, each layer being a bounded `{size, read(offset, length)}` source: file, sparse image, GPT, logical partitions, OTA payload, ZIP member, EROFS. |
| `applications/` | CMS and framework instances: inventory, layout, exports; `applications/plugins/` has one plugin per application type. |
| `maintenance/` | End of life, obsolete and outdated components, commercial support. |
| `certs/` | Certificates and keys found in a tree. |
| `hidden-text/` | Runs of invisible Unicode characters in the text files of a tree: the detection (`detect.js`) and the walk (`scan.js`). |
| `service/` | Client of the hosted account and project service. |
| `xml/` | The one XML reader and writer, over the `sax` parser: no external entity, no DTD, no entity expansion. |
| `watch/` | The watch engine, usable without the command line: entries and their state (`store.js`, state root settable), one check (`check.js`) running the ordinary scans in child processes (`runner.js`), the comparison with the last check (`compare.js`, on `findings/diff.js`), the alert (`alert.js`, schema `vigievuln-watch-alert/1`) and its delivery queue (`notify.js`), the hosted copy (`hosted.js`), the package-database refresh of a host (`packages.js`), systemd units and hooks (`schedule.js`), the aggregated `status.json` (`status.js`). |

## Rules

- Code specific to one data source goes in `providers/<name>/`, next to that source's
  request descriptor. A folder that serves several sources stays generic.
- Code specific to one ecosystem goes in `codecs/<ecosystem>/`.
- The server repository loads some of these modules by path (`vigievuln/lib/<name>`). The
  `exports` map of `package.json` keeps the paths it knows working when a file moves. After
  moving or removing a module, run `node scripts/check-server-modules.js ../server-main`.
