# Native images and Linux binaries

Image analysis inventories container contents and matches the observed components
against vulnerability data. It requires no Docker daemon, external scanner,
package manager or execution of the inspected files. The compiled executable
includes its parsers; the npm installation uses the supported Node runtime.

## Android

`system scan` and file-based `system collect` read an extracted Android root or
partition set supplied as a directory, a raw or sparse ext4 partition image accepted
by the embedded disk reader (`.img` or `.raw`), and the resulting saved inventory.
Side-by-side partition directories use their mount names (`system`, `vendor`,
`product`, `system_ext`, `odm`, and DLKM partitions) and form **one system**.
Fixed `build.prop`, `etc/build.prop` and vendor/ODM `default.prop` paths are read,
including `system/system/build.prop`, `system/product/etc/build.prop` and
`system/system_ext/etc/build.prop`. A standalone partition's `build.prop` or
`etc/build.prop` is mapped from its property namespace. Product-only input still
inventories APKs, but cannot establish a system release or system patch level.
Properties retain file hashes, partition provenance and conflicts. A fingerprint
that disagrees with release properties produces a warning; compatibility
fingerprints do not establish manufacturer or OS identity. A Linux root with
`os-release` stays Linux. Target symlinks are not followed by these readers.

The system is one component: known system directories (or the supplied standalone
partition), compiled/native files in them, `data/app`, the Dalvik cache and Android
installer material under `META-INF/com/google/android` are attributed to the system
through `metadata.systemDirectories`, just as the Windows directory is. Native
files outside those paths retain the existing inventory behavior. APKs are collected
separately as software, grouped by package and full version code, retaining every
manifest/path observation. Different version codes remain distinct; without a code,
version-name evidence is used. Missing/resource-valued version names stay unknown
unless another observation in the same version-code group supplies one; conflicting
names make that group's version unknown and coverage incomplete. File observations
do not prove installation, activation, user or signature coherence.

Factory `.apex` and `.capex` outer `apex_manifest.pb` metadata is retained under the
system's `distribution.android.factoryModules`, with package name, version code,
optional version name, manifest hash and path. Payloads and `original_apex` are not
unpacked. Active state and signatures remain unverified. These modules and native
files do not add one software row per system file. The readers bound directory
entries, manifest expansion and aggregate metadata; failures retain coverage gaps.
No APK library or application-CVE coverage is inferred from package identity.

The official SDK feed of the image's own SDK level is assessed for stable Android 9 to 17
(SDK 28 to 37), with coherent release, `REL` codename and valid system patch evidence. Other SDKs,
conflicting/missing evidence and source failures remain indeterminate. Fixes newer
than the declared system patch level are exposed as missing security-update
coverage with their CVEs, not confirmed exploitable vulnerabilities. Equality covers
the fixing level by declaration only. As with Windows missing updates, these CVEs
are findings of one direct OS component, with bulletin severity. They count in the
summary and `--fail-on`; HTML and Word use the normal 100-advisory detail limit.
The host/system part of the CVE chapter includes an **Android security updates**
block in English and French: declared patch level, newest level in the feed read,
observed bulletin interval, and one table row per missing fixing level with its
distinct CVE count, worst severity and bulletin link.

One system-update action targets the newest missing fixing level (or later), with
the declared level as installed. The ownership tree, JSON `remediation` collection
and XLSX sheet share that action; its detail refers to the CVE chapter instead of
repeating each CVE. Partial evidence keeps the target's correction unverified.
The existing `androidUpdates` evidence remains in JSON, including retrieval time,
hash, observed horizon and coverage gaps; cached projections replay offline.

Unavailable feeds, unsupported SDKs and indeterminate evidence are stated in the
block. An absence of missing system fixes is qualified by the feed interval read
and is only stated when the feed comparison completed without indeterminate CVEs.
Bulletin completeness is not established, so this assessment never certifies that
a device is up to date. Vendor/SoC, kernel and active Mainline fixes are unassessed,
including vendor/kernel groups also tagged `system` by the feed. The block states
these limits and explains that missing coverage proves neither exploitability nor
the absence of individual backports.

Factory/update ZIP, XZ-compressed images, super/logical partitions, OTA
`payload.bin`, EROFS and F2FS are **unsupported**, with format-specific refusals.
Decompress XZ or extract a ZIP's ordinary filesystem tree externally before scanning;
archives containing super or payload data still need an external qualified extractor.
A directory of partition image files is not an extracted partition set. No slot
reconstruction, AVB/signature validation, patch-byte verification or encrypted userdata
support is added. Disk extraction can read an ext4 filesystem with trailing bytes;
their authenticity and meaning are not established.

### Opt-in collection through an existing ADB server

```bash
# Start/configure ADB yourself, and authorise the computer on the device first.
vigievuln system collect --adb --output device-inventory.json
vigievuln system collect --adb SERIAL --output device-inventory.json
vigievuln system scan device-inventory.json --offline --report-output ./report
```

This explicit live mode executes only the observational commands below. File-based
inspection still executes nothing from the image. VigieVuln connects to the existing
server at `127.0.0.1:5037` using the documented
[ADB host smart-socket protocol](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/docs/dev/services.md).
It never executes an `adb` binary, starts/stops a server, installs software, handles
USB or keys, pairs, changes settings, roots, remounts or writes to the device. If no
server answers, the error asks you to run `adb start-server` and authorise the
computer. Several devices require an explicit serial; absent, offline and unauthorised
devices are refused. A transport ID pins the selected connection instance; shell-v2
is required to distinguish stdout, stderr and command exit status.

The exact allowlist is:

| Command | Purpose |
|---|---|
| `/system/bin/getprop <key>`, once for each key listed below | Runtime-declared release, SDK, codename, system/vendor patch levels, fingerprints and slot suffix. Other properties are not collected. |
| `/system/bin/cmd package list packages --show-versioncode -f --user 0` | Installed package IDs, long version codes and base APK paths for **user 0**. No `-u` uninstalled records. |
| `/system/bin/cmd package list packages --apex-only --show-versioncode` | Package Manager's reported active APEX package IDs and version codes, retained as `distribution.android.activeModules`. No factory/staged version inference. |

The property keys are exactly:

```text
ro.build.version.release
ro.build.version.sdk
ro.build.version.codename
ro.build.version.security_patch
ro.build.fingerprint
ro.system.build.version.release
ro.system.build.version.sdk
ro.system.build.version.codename
ro.system.build.version.security_patch
ro.system.build.fingerprint
ro.vendor.build.security_patch
ro.vendor.build.version.security_patch
ro.vendor.build.fingerprint
ro.boot.slot_suffix
```

All commands run twice; changed properties, package/module output or transport
identity abort collection. This detects some concurrent changes, not an atomic
snapshot. Each command retains its timestamp, exit/status, output byte counts and
SHA-256 hashes. Device properties use typed `adb-shell-v2` evidence, without invented
filesystem paths. The portable inventory records `acquisition.kind: adb-server`,
endpoint, serial, transport ID and user scope; it contains device identifiers and
package metadata. Raw stderr and unrelated properties are not saved. Command failures
or unrecognized package output leave their scope unknown; disconnects, invalid
protocol frames, invalid property text, output limits and deadlines abort export.
Limits are 4 MiB per command/session, 16 MiB per collection, 10,000 package records,
100,000 shell frames per command and 15 seconds per connection. Collection does not
contact advisory services; offline assessment needs a separately prepared feed cache.

Compared with an image, this supplies runtime declarations, installed user-0 apps
and updates, and reported active APEX versions. App versions here are **version codes**,
with `versionName: null` and `versionKind: version-code`. No APKs or app data are
pulled. Other users/work profiles, split paths, version names, enabled/running state,
kernel state, signatures, active-module fixes and general application vulnerabilities
remain explicit gaps. ADB declarations can be spoofed; they are not attestation.
Older devices lacking shell-v2 or these package options have no legacy-shell fallback.

Validation is limited to the retained community Android 14 GSI and Replicant 6.0.1
roots, the GSI's raw ext4 image and a generated sparse encoding of those real contents,
and synthetic protocol/format fixtures. The eleven study scans retain incomplete
coverage: the GSI is 590 application/version records plus one system (594 APK
observations and 39 factory module manifests); Replicant is 88 applications plus one
system. A product-only GSI partition is 499 application/version records plus one
partial system (503 APK observations, unknown system SPL). ADB is tested against a
local fake server, **not a real device**. No real EROFS/super/payload support, real-device
compatibility, cross-platform host or compiled Bun qualification is claimed.

## Scan project images with `--images` / `-a images`

The usual workflow is to include images in a project scan. Add `--images` or
`-a images` to discover Dockerfile, Containerfile and YAML image references and
inspect eligible registry images alongside the project's dependencies:

```bash
vigievuln scan ./code --images
# Equivalent ecosystem-selection syntax
vigievuln scan ./code -a images
```

Image analysis is **off by default**; configuration can also enable it with
`"images": true`. The report keeps project and image findings, charts and
coverage warnings separate. A Dockerfile `FROM` identifies a build-stage base;
this scan does not build the application's final image.

An enabled source-tree scan resolves an eligible registry tag while acquiring the
image; the report links the declaration to the digest resolved during that scan.
Repeated declarations are grouped while their local file locations remain visible.
`--no-images` (or `-d images`) disables source-image discovery and acquisition.
Source scans use the declared platform, otherwise `--image-platform` (default
`linux/amd64`); the selected platform travels with the anonymized descriptor.

For an air-gapped source scan, `--images --export-anonymized` transfers eligible image
references and requested platforms alongside dependency coordinates, not Dockerfiles,
build contexts, paths or credentials. Review the descriptor: registry hostnames and
repository names may be private. `vigievuln cache prepare <descriptor> --images --output <archive>`
acquires eligible registry images online and prepares their cache for the subsequent
offline source scan (also enable `--images` there). Dockerfiles remain in the isolated environment and their images
cannot be built during online preparation. An absent or invalid required inventory
prevents a successful image-cache preparation; other incomplete advisory coverage is
reported separately.

## Collect a live Windows host

Run `vigievuln system collect` from an elevated terminal (Run as administrator).
With no input, Windows uses the volume containing `%SystemRoot%`, even when the
current directory is on another drive. An explicit input equal to that volume
also selects live collection; an extracted image continues to use its hive files.

```powershell
vigievuln system collect -o C:\Audit\inventory.json
vigievuln system collect C:\ --root C:\Apps --include-users -o C:\Audit\inventory.json
```

Live collection runs the host's `%SystemRoot%\System32\reg.exe save` for
`HKLM\SOFTWARE` and `HKLM\SYSTEM`. With `--include-users` it queries HKU and saves
the hives of loaded user profiles; service accounts and unloaded profiles are
excluded. It does not load profile hives. The existing image hive reader reads
the exported SOFTWARE file. No native addon or read of an in-use hive is needed.
The executable is invoked by its absolute path with argument arrays and no shell.
Windows PowerShell, also by absolute system path and without profiles, creates the
private staging directory with a current-user-only DACL, enumerates filesystem
attributes, and checks elevation when a registry command is refused. No inspected
application or script is executed and no host settings are changed.

The temporary directory must be outside all selected application roots. Choose
`TEMP` and `TMP` accordingly, especially when including Users (the usual user
TEMP lies inside Users). For example, create `C:\AuditTemp` and set both variables
to it before collecting. Exports contain sensitive registry data: they stay local
and are deleted at the end, including when export or collection fails. Forced
process termination can prevent cleanup. Only the derived inventory is transferred.
Its `metadata.windowsCollection.registry` records `live-export`, start/end times,
exported hive labels and completeness, without SIDs or temporary filenames.
A failed user export leaves successful machine evidence usable and collection
incomplete. An elevation refusal produces one instruction to run elevated; file
collection continues without falling back to locked hives or guessing identity.

Default file roots are `Program Files`, `Program Files (x86)` and `ProgramData`.
`--root` adds directories on the same volume; `--projects` adds its directory and
limits image-declaration discovery. `--include-users` adds Users. Other volumes
and network shares are not traversed. The actual SystemRoot directory, collector
installation, output file and `--exclude-path` entries are excluded. All walkers
share the attribute inventory: reparse points (including junctions, symbolic links
and mount points), offline/recall placeholders, known sync directories immediately
under user profiles and sync roots identified by OneDrive environment variables
are skipped before content reads. A directory merely named Nextcloud or Box inside
an application remains eligible. Skips, unreadable paths and existing depth/entry
limits are counted; gaps are retained in coverage and produce exit code 2.
If the attribute helper fails, file collection is skipped and reported incomplete.

These are sequential live observations, not a registry/filesystem snapshot.
They do not prove running patch state or reboot status; files may change during
collection. Registry-installed program lists, unloaded users and software within
SystemRoot are not inventoried. Native Windows tests cover real exports when
elevated and filesystem attributes; Linux fixtures cannot prove cloud-filter
behavior or eliminate races with concurrent filesystem changes.

## Collect evidence on a production Linux host

On Alpine x86_64, extract the full `vigievuln-linux-x64-musl-v<VERSION>.tar.gz` archive
and run `./vigievuln` beside its supplied `lib/` directory. The executable needs the musl
library of an updated system: the documented tests reported a successful run on
Alpine 3.16.9 (`musl-1.2.3-r3`)
and a segmentation fault at startup on an unupdated Alpine 3.16.0
(`musl-1.2.3-r0`); these observations do not establish compatibility with every
later release. For such a host, inventory a copy of its root filesystem, an archive or
a disk image from another machine with `vigievuln system collect <root>`.
On the audited host, supply a filesystem root and the destination of the inventory.
For a workstation without containers:

```bash
vigievuln system collect / --output /mnt/audit/workstation.json
```

The primary input may also be a local Docker/OCI archive, an OCI layout, an
extracted root, or a standalone VM disk. Use the same command for each input.

```bash
vigievuln system collect ./server.vhdx --output ./server.json
vigievuln system collect ./store.tar --output ./store.json
vigievuln system collect / --images --projects /srv/apps --output /mnt/audit/server.json
```

On a running system the collector never enters kernel or virtual filesystems (procfs,
sysfs, devtmpfs, debugfs, tracefs, cgroup, pstore, configfs…), network and FUSE mounts
(NFS, CIFS, 9p, sshfs…) or the container engine stores: their type is read from
`/proc/self/mountinfo`. It reads regular files only. Leave out anything else with
`--exclude-path`, absolute or relative to the collected root; the option also applies to
`system scan <root>`:

```bash
vigievuln system collect / --exclude-path opt/collection-kit --exclude-path srv/data --output /mnt/audit/server.json
```

A collection running for more than 30 seconds reports its progress on stderr every
30 seconds (elapsed time, files examined, current directory). `system scan` reports the
stage in progress the same way, and records the duration of each stage in
`provenance.stageTimings`.

The CVE chapter starts with **Host system**. It identifies the disk, partition or
archive, lists host interpreters and services with their advisory results, and
shows findings on other system dependencies. Each subsequent section covers one
project, CMS or framework instance, identified
by target and project root. HTML and Word reports show paths from the root of the
inspected filesystem, for example `/var/www/html/composer.lock` or `/usr/local/bin/php`.
Each section shows findings for direct dependencies,
then transitive dependencies, with the paths that establish each occurrence.
Uncertain relationships are labelled explicitly. A project's installed libraries
stay attributable to that project.
The final **Images** section appears when local container inspection was requested
with `--images`, `--docker` or an additional `--image` input.

With `--images`, the collector inspects locally available images referenced in
the project's Dockerfiles and YAML. An additional `--image` can supply an archive
for a declaration. The collector can also export a matching image from a local
Docker Engine. Each additional image has its own ordinary image inventory.
An unresolved or missing reference remains visible and returns exit code 2.

On the auditor machine, `system scan` uses the project report layout, including
the maintenance, licenses, remediation and scan-context chapters. CMS modules,
themes and plugins belong to their CMS instance. A nested module manifest supplies
ownership and version evidence. Its dependencies appear under that module in the
instance report. The collapsed project component inventory lists the affected
occurrences and their advisory IDs. The module inventory lists the extensions
installed in the CMS. **Outdated** compares their installed versions against
identified public catalogues and shows how many could be checked. Each update
identifies the package descriptor when available and the file containing the
observed installed version when they differ. A missing
catalogue record or an unverified identity counts as unchecked.
Collection records Composer ownership evidence and metadata for
certificates and keys in project directories. The JSON contains paths and
fingerprints without key material. Earlier inventories can still be replayed.

Use `vigievuln system scan server.json --lang fr` for the default assessment, including versions
past active support. `--no-eol-support` limits lifecycle findings to fully end-of-life
versions. Add `--licenses` to assess licenses. Add `--offline` to use only the auditor’s cache
and supplied advisory snapshots. Missing lifecycle data is recorded in coverage.

On a Docker server, add `--docker` to inventory all images in the local Engine
cache, including untagged images. `--docker-socket` selects a local Unix socket
(default `/var/run/docker.sock`). Optionally supply existing Docker save, OCI or
rootfs archives, OCI layouts or extracted directories with `--image`. For example:

```bash
vigievuln system collect / --docker --projects /srv/apps --image /srv/exports/app.tar --output /mnt/audit/server.json
```

The collector reads files locally and does not initialise a user cache, consult
advisory databases, contact a registry or execute an image. Archive and Engine
layer extraction use the system temporary directory, serially per input. Allow space for the expanded filesystem and layer processing. A target with a small tmpfs can select another approved temporary directory with `TMPDIR=/mnt/audit/tmp vigievuln system collect ...`. Normal
completion and handled failures remove temporary files. The JSON is replaced
atomically in the chosen destination directory. The collecting account needs
permission to connect to the local Docker socket. An inaccessible Engine or failed image
acquisition is recorded in the partial inventory and returns exit code 2.

The inventory retains installed package versions, supported binary identities,
paths to package metadata, and lockfile evidence for Composer, npm, pnpm, Yarn,
RubyGems, Poetry, uv, PDM, Pipenv, Gradle and NuGet.
Locked versions are labelled `lockfile`. Dockerfile and YAML declarations keep
their paths and locations. `--projects` narrows declaration discovery within
the root. Matching a local tag is recorded as a candidate. A declaration alone
does not establish which image is running. Virtual system directories and
standard container storage directories are excluded from the host filesystem walk.
Unreadable files, active RPM database journals and unsupported components can
limit coverage.

### Standalone Linux VM disks

The CLI embeds the 7-Zip WebAssembly reader. Tested standalone files include
RAW/IMG, QCOW2, VHD, VHDX, VMDK and VDI with ext4, directly or inside an MBR or
GPT partition table. Each readable partition becomes a separate target. Supply a
self-contained disk. LVM, encrypted volumes, external backing chains, multi-file
VMDK and non-ext filesystems are outside this reader's supported scope. A mixed
disk can produce a partial inventory (exit 2). If no readable partition is
found, collection fails and preserves any existing output.

Decoding uses the system temporary directory. Set `TMPDIR` to a writable
filesystem with sufficient space. Compressed QCOW disks are decoded once into a temporary
RAW disk before filesystem traversal when twice the virtual size fits the remaining expansion
budget; otherwise they use the streaming reader. This avoids repeated cluster decompression
on random reads when staging space permits, without requiring a full decoded copy for thin disks.
The reader accesses raw partitions by offset, stages partitions from other wrapped disks when
necessary, extracts regular files and skips links and special files. Approved subtrees use
compact extraction selectors, while every output file still has its own path and size check.
Expansion is limited to 20 GiB or 80% of the initially available space, whichever is smaller.
Extracted files and staged partitions consume this budget cumulatively. A temporary decoded
QCOW disk also consumes it while present; its charge is released after deletion. It limits the
reader process to 15 minutes per disk by default. For `system scan`, set
`artifactLimits.maxDiskReadMs` in the `--limits` JSON resource policy to change this
timeout, in milliseconds, up to a hard ceiling of 7,200,000 ms (two hours).
`system collect` has no `--limits` option and retains the fixed 15-minute disk timeout;
collect from an extracted filesystem root if disk decoding exceeds that limit.
A timeout names the last stage and reports
cumulative bytes read/written, entries listed and files created. These counters include
staging IO and repeated reads, and update at stage boundaries and at most every five
seconds during IO; they are not unique input bytes or an estimate of completeness.
Files over 512 MiB are omitted with a coverage warning. A directly readable filesystem root avoids disk extraction.
The distribution includes the reader's notices. [7z-wasm source](https://github.com/use-strict/7z-wasm)

#### Synthetic disk measurements (2026-12-13)

Generated ext4 partitions contain 300 dpkg packages, os-release, npm/Python
metadata, two deliberate inventory warnings, 20,000/40,000 small files in
indexed directories and four/eight 256 MiB data files. Extracted content is
1.44/2.87 GB; virtual sizes are 1.5/3 GiB. The compressed QCOW2 files are
341/681 MiB (64 KiB clusters). No downloaded disk was used.

Linux, Node 24.22.2, 7z-wasm 1.2.0; sequential warm-cache runs with IO timing and
V8 CPU sampling. The table shows one full-collector comparison, not a cold-disk
or statistical throughput guarantee. Earlier runs varied materially with host load.
Seconds below include WASM initialization in each operation. “Write IO” is the
measured host write time **within** decode/extract, not an additional stage.
The old nested decoder opens the container and lists ext4 in the same call;
its decompression is interleaved with extraction and has no separate wall timer.
The new QCOW decode stage includes writing the temporary RAW disk.

| Virtual disk / format | Revision | Container open | Ext4 list | QCOW decode | File extraction | Write IO (subset) | Full inventory | Reader total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1536 MiB RAW | before | in list | 0.380 | — | 3.692 | 0.458 | 0.293 | 4.076 |
| 1536 MiB RAW | after | in list | 0.307 | — | 1.980 | 0.375 | 0.230 | 2.289 |
| 1536 MiB QCOW2 | before | in list | 0.402 | inline | 9.734 | 0.559 | 0.294 | 10.139 |
| 1536 MiB QCOW2 | after | 0.021 | 0.330 | 3.158 | 2.290 | 0.817 | 0.249 | 5.975 |
| 3072 MiB RAW | before | in list | 0.706 | — | 10.188 | 0.920 | 0.532 | 10.898 |
| 3072 MiB RAW | after | in list | 0.569 | — | 4.221 | 0.751 | 0.471 | 4.794 |
| 3072 MiB QCOW2 | before | in list | 0.776 | inline | 20.879 | 1.004 | 0.426 | 21.663 |
| 3072 MiB QCOW2 | after | 0.021 | 0.709 | 6.439 | 4.452 | 1.638 | 0.451 | 11.995 |

| Virtual disk / format | Reader seconds, before → after | Virtual MB/s, before → after | Files/s, before → after |
| --- | ---: | ---: | ---: |
| 1536 MiB RAW | 4.08 → 2.29 | 395 → 704 | 4910 → 8742 |
| 1536 MiB QCOW2 | 10.14 → 5.98 | 159 → 270 | 1974 → 3349 |
| 3072 MiB RAW | 10.90 → 4.79 | 296 → 672 | 3672 → 8348 |
| 3072 MiB QCOW2 | 21.66 → 12.00 | 149 → 269 | 1847 → 3336 |

Throughput divides virtual bytes (decimal MB) or extracted file count by reader
time, excluding inventory and parent startup/cleanup. Sampled decoder CPU time
fell from about 5.23/10.16 s to 2.58/5.27 s. Compressed source reads during
extraction fell from 681/1,362 MB to 357/713 MB. The file-selector hot function
fell from about 1.1/4.6 s to below 0.002 s after subtree compaction. These isolate
repeated decompression and selector matching; they do not justify dropping file
contents, which application, binary and optional collectors can inspect throughout
the tree. Package collection needs os-release, dpkg status/status.d and ownership
lists, or APK/RPM databases. Application and binary collectors walk from the root
with default source exclusions disabled. System collection additionally excludes
proc/sys/dev/run and container-storage roots; it is not restricted to /usr or /etc.

All four before/after full inventories compare equal: 300 packages, 303 components,
two application records and two warnings, including their evidence and coverage.
The small regression fixture also includes an ELF component (304 components).
The 901-second failure on the Ubuntu cloud image was **not reproduced or measured**.
Separate generated single-/multi-partition GPT probes worked; the table uses raw
ext4 partitions with deliberately indexed directories to exercise random reads.

Decoding once adds temporary IO and space and can cost more on a filesystem whose
reads are already sequential. The streaming fallback preserves the content budget when
the decoded copy would leave insufficient room. Bun standalone builds and real cloud disks remain
unmeasured here. A maintainer's hardened-container comparison is still needed.

Reproduce in an empty scratch directory using
`node test/helpers/disk-benchmark.cjs generate <work-dir>`, then
`node test/helpers/disk-benchmark.cjs measure <work-dir> <tag> <image> [reader-source]`.
The optional source is a saved earlier `lib/artifacts/disk.js`; only that module is
loaded with instrumentation. Use an isolated `HOME`, set `TMPDIR` inside the scratch
area, and add `--cpu-prof --cpu-prof-dir=<work-dir>` before the script for CPU samples.
The helper saves stage counters and complete comparable inventories; it performs no
advisory lookup. Generated media require mke2fs/e2fsck and qemu-img.

### Auditor-side report

Transfer the JSON to the auditor and run the existing inventory assessment
there. This step consults the auditor's configured sources and writes the reports.

```bash
vigievuln system scan ./server.json --report-output ./server-report
```

Use `--offline` for auditor-side replay with a prepared cache. CMS-specific
advisories use cached snapshots or explicit local feeds such as
`--wordfence-feed <file>` and `--prestashop-advisories <file>`. A missing source
is recorded in coverage. WordPress core file integrity requires file contents
and is outside the scope of inventory replay.

The existing `vigievuln system scan --inventory ./server.json` accepts the same report and offline options.

For a trusted inventory above the default 128 MiB input limit, set
`maxSnapshotBytes` in a JSON file and pass it with `vigievuln system scan <inventory.json> --inventory --limits <file>`
on the auditor's machine.

## Scan a standalone image with `vigievuln system scan`

Use the dedicated command for a Docker/OCI archive, registry reference, root
filesystem or publisher SBOM. It scans the supplied input directly, without
requiring a project scan or `--images`.

```bash
# Docker save, OCI archive, docker export/rootfs tar, OCI layout or rootfs directory
vigievuln system scan ./image.tar --offline
vigievuln system scan ./rootfs --offline

# Native registry HTTP client; no Docker daemon or credential helper
vigievuln system scan alpine:3.20 --registry --platform linux/amd64

# Try the publisher inventory first; fall back to image layers if unusable
vigievuln system scan alpine:3.20 --registry --platform linux/amd64 --prefer-sbom

# An existing publisher document
vigievuln system scan ./publisher.spdx.json --sbom --offline
```

Without `--platform`, all image platforms available in the input are inspected
as separate targets. The selector accepts `os/arch[/variant]` and containerd's
`os(osversion)/arch[/variant]` form: `--platform 'windows(10.0.17763)/amd64'`
selects `10.0.17763` and `10.0.17763.9625`, but never `10.0.177630.1`.
A complete four-component version matches exactly. Quote selectors containing
parentheses in the shell. `--platform windows/amd64` inspects every Windows version
as its own target, labelled for example `windows(10.0.17763.9625)/amd64`;
Linux labels such as `linux/arm/v7` are unchanged. Invalid selectors are rejected.
A partial set of publisher SBOMs does not silently drop the
other platforms. Registry references are resolved to immutable digests; the
resolution time is retained. Pin `name@sha256:…` when reproducing an exact image.

Local archives support tar, gzip and zstd, ordered layers, whiteouts and opaque
directories. OCI descriptor digests and declared uncompressed layer digests are
checked. Missing integrity metadata is reported. Archive traversal, unsafe links
and invalid descriptors fail the acquisition. Devices and FIFOs are never created.
`docker export` archives have no image-layer history and may omit mounted volumes;
VV only assesses the supplied filesystem.

### Associate source declarations

Use `--definitions <directory>` to include Dockerfile, Containerfile and YAML
image declarations in the report and exported inventory:

```bash
vigievuln system scan ./image.tar --offline --definitions ./source
```

A declaration is associated with an image only when it explicitly names an
`@digest` that matches the scanned image manifest or its resolved registry
index. Tags and matching filenames do not prove which content was scanned;
unresolved references remain visible as unbound declarations. A Dockerfile
`FROM` identifies a build-stage base, not the final built image. Locations,
line numbers where available and the original declaration survive inventory
export and offline replay. Without a source directory, the report states that
no source declaration was supplied.

## Image update suggestions

For an image with a usable registry reference and known platform, VV can list
registry tags and suggest the highest comparable patch tag on the same numeric
major/minor branch and exact variant. It accepts branch tags such as `1.24`,
full patch tags such as `1.24.0`, and a tag followed by an immutable digest.
It does not order arbitrary tags, infer a variant, or cross a branch boundary.
VV verifies the candidate's platform using its manifest and image configuration,
without downloading its layers. Windows versions must belong to the same build
family (the first three numbers). A matching mutable tag with a different platform
manifest digest is identified as a rebuilt tag. A newer tag or rebuilt image is
an update candidate; it does **not** prove that any particular CVE is fixed.

The report includes the registry observation time and candidate digest when
available. A normal registry acquisition retains its original reference and
resolved digest. For an image acquired from an OCI layout or archive, an
inventory can also record `metadata.registryReference` with `reference`,
`indexDigest`, `platformDigest` and `verifiedAt`. VV uses that reference only
when its platform digest exactly matches the inventoried image digest or its
resolved acquisition digest. This separate binding does not change the recorded
acquisition method; it must come from an actual registry verification, not a
matching filename or tag alone.

The tag list and platform-manifest observations are cached with their collection
time for offline replay. Offline suggestions describe that saved observation;
they cannot establish the registry's current state. When a reference, comparable
tag, platform proof or cached observation is unavailable, the report advises
updating the image or affected package or binary without inventing a version.

## Advisory reuse and proxy limits

Individual advisory records whose last source modification is at least 365 days
old are reused by default. `--no-reuse-stable-advisories` restores normal cache
lifetimes; `--reuse-stable-advisories` explicitly enables reuse. Set a different threshold with
`--stable-advisory-age-days <days>` (1–36500). Missing or future modification
dates do not qualify. Package consultations and catalogues keep their own refresh
policies, and KEV and EPSS are refreshed independently. Reuse does not mean that
an advisory or its risk can never change.

`--force-update` overrides stable reuse and requests online revalidation; it
cannot be combined with `--offline`. Offline scans use available saved evidence
without network access. `--proxy-rate-limit-wait-ms <milliseconds>` controls how
long each request may wait for proxy retries (default 45000 ms of cumulative
retry delays per request, excluding ordinary scanning). Cooldowns are coordinated
across concurrent requests; retry allowances remain independent.

Registry image inventories are persisted in the local SQLite cache and included
in prepared air-gap archives. Online scans re-resolve a mutable tag's manifest:
when its digest and requested platform are unchanged, the saved content inventory
is reused without downloading layers or extracting the image again. A cached
immutable digest needs no registry check. Changed digests, invalid inventories,
and `--force-update` rebuild the inventory. Publisher SBOMs are checked separately
because they can change independently of the image. Vulnerability assessment is
rerun using the available advisory data; the inventory cache does not freeze CVEs.
Image layers and extracted files remain temporary and are removed after collection.

## Prepare online, assess offline

Use the same default local cache for the scan and cache export:

```bash
# Connected machine: inventory exact content and prepare vulnerability data
vigievuln system scan alpine:3.20 --registry --platform linux/amd64 \
  --export-inventory alpine.inventory.json --report-output online-report
vigievuln cache export image-cache.tar.gz

# Transfer the inventory and cache archive to the disconnected machine
vigievuln cache import image-cache.tar.gz
vigievuln system scan alpine.inventory.json --inventory --offline \
  --report-output offline-report --lang fr
```

The inventory contains components and evidence, not the image files. This permits
later reassessment without transferring the full image. Its SHA-256 checks detect
corruption; they are not a publisher signature. An updated vulnerability cache may
produce new findings for the same inventory.

When a saved image inventory does not establish the current filesystem scope, an
offline scan retains its component observations and reports the scope limitation.
Reacquiring the image online can establish the current inventory.

Alternatively, transfer the Docker/OCI archive and inspect it directly offline.
An offline registry request uses only a previously cached inventory for that exact
reference and selection; it cannot establish what a mutable tag currently means.
Missing cached data produces coverage notices, not a clean verdict.

`--cache-dir <directory>` selects a separate cache for image operations and
`cache export/import`. Use the same selection for preparing and exporting data.

An inventory collected offline can also be used to prepare the cache online:

```bash
vigievuln cache prepare alpine.inventory.json --output image-cache.tar.gz
```

Preparation exports the data this assessment consulted, not the rest of the local cache, and
reports any incomplete coverage. Add
`--fail-on-incomplete advisories,sources` to enforce a stricter result; the archive
still retains the successfully prepared data.

### Fleet and servers

`system scan` loads the same configuration layers and source profiles as source scans.
`--no-publisher-advisories` disables publisher advisory feeds independently.
`--prepare-cache <archive>` warms and exports the advisory cache online for an
inventory input (`--inventory`, or a recognised inventory schema).
`-r, --reports <formats>` selects report formats; source scans use the singular
`--report` spelling.
Use `--proxy-cache <url>` and, when required, `--proxy-cache-token`; the official
service is selectable with `--vigievuln-proxy`. Explicit HTTP consent is required
for an insecure service (`--allow-insecure-http`). Advisory requests use that
proxy only, with caches isolated by proxy origin; direct cache data is not silently
treated as proxy-confirmed evidence. The explicit registry acquisition remains a
separate access to the OCI registry. `--proxy` configures a forward network proxy.

```bash
vigievuln system scan ./image.tar --proxy-cache https://scanner.example \
  --source-profile proxy --cache-dir ./client-cache
vigievuln cache export image-cache.tar.gz --proxy-cache https://scanner.example \
  --source-profile proxy --cache-dir ./client-cache
vigievuln cache import image-cache.tar.gz --proxy-cache https://scanner.example \
  --source-profile proxy --cache-dir ./airgap-cache
vigievuln system scan ./image.tar --offline --proxy-cache https://scanner.example \
  --source-profile proxy --cache-dir ./airgap-cache
```

Hosted services use targeted distribution/package/version OSV consultations
instead of requesting prohibited full database archives. The resulting cache
proves coverage for consulted versions only. See the
[measured pathway and image comparisons](BENCHMARK-IMAGES.md).

## Installed components and vulnerability sources

The OS inventory reads dpkg, APK and RPM databases. RPM storage adapters handle
SQLite, NDB and Berkeley DB. Distribution identity comes from `os-release` and
retains its actual release. File ownership links binaries and installed
application metadata to their OS packages, including merged `/usr` aliases.
OS package inventory is separate from the application and binary file walk.

Image filesystem inspection distinguishes the image's own components from
libraries and tools identified by available installed metadata, including
descriptors in `node_modules`, `vendor` or other dependency directories. It reads
metadata and binaries statically; a package listed in installed metadata is not
proof that every file exists or that the package executes at runtime. The scanner
does not resolve dependency graphs or download dependencies declared in project
manifests to infer image contents. Package fragments that do not establish a
package identity are not treated as installed packages. Go build information and
nested JARs can identify components present within a binary or archive. An absent
finding does not establish that every component was identified or assessed.

The CVE chapter groups each image by installation source: OS packages (APT/dpkg,
APK, RPM), global installations (first-level npm global packages, Python,
RubyGems, Composer in recognized shared/user prefixes), applications with their
own root descriptor outside package stores, bundled JavaScript (RetireJS), and
other components/sub-dependencies. Nested npm dependencies remain in the last
group, including those bundled in npm itself. OS file ownership takes precedence.
Unknown/custom prefixes remain in the last group. A shared Python/Ruby environment
does not establish which packages were explicitly requested by the installer.
Classification does not prove execution at runtime.

The Images chapter starts with declared image references. Its component details
and the JSON report omit sub-dependencies without vulnerability findings; the
complete inventory stays in acquisition snapshots for advisory reassessment.
Catalogued interpreters and services, direct application roots and global installs remain visible, while other OS packages
and native binaries are detailed only when an advisory is associated with them.
The total component count continues to describe the full collected inventory.

### Interpreter and service fingerprints

The image details and CVE chapter group catalogued interpreters, runtime engines
and network services separately. The detection table records the path, observed
version, evidence and advisory check. An ELF dependency may reference a shared
library whose file was not observed. The report lists these references, unidentified native files and the
catalogued products without observed evidence. Static contents cannot establish
which process is running or which port is reachable.

Each built-in fingerprint is a JSON file under `data/fingerprints/interpreters/`
or `data/fingerprints/services/`, grouped by family. To add one, register its
literal import in `data/fingerprints/index.js`. Schema version 1 records an ID,
label, category and anchored executable and OS package patterns. Optional fields
describe an ELF banner with version captures, a library name, a structured ELF
reader, a Go main module, PE VERSIONINFO identity fields, an upstream CPE and the
vendor/product pairs (`cveProduct`) under which the product's CNA names it in CVE
records. A pair is declared only when real records show it, never with a
placeholder vendor such as `n/a`.
These rules use product evidence independently of executable hashes. An exact
filename alone is shown as a candidate with unknown version.

The ELF readers recognize build banners (for `redis-server` built from source, the
build-id literal that starts with the version and a host name, read only when the
host name starts with a letter), CPython's exported `Py_Version`,
supported constant-return WebKitGTK/JavaScriptCore version APIs, Node's inspector
and release metadata, and Bun standalone module graphs (appended and ELF section
formats). A Bun application's own version is independent of its embedded engine.
PE readers use matching product and publisher/original-filename fields from the
same version resource. Java and Tcl installations can also provide prefix-local release metadata.
The PE readers also inspect directly embedded PE files in ordinary,
uncompressed RCDATA, one level deep. Custom wrappers, stripped builds, packed
resources and other architectures can leave the exact runtime unknown.

For OS packages the scanner uses distribution advisories. For identified upstream
executables with a supported version and CPE it asks NVD for every record naming
the product (one request per product CPE and scan, whatever the number of versions
found), then checks the vulnerable CPE and version constraints at each version. A
query that carries the version returns the records pinning it but not those whose
configuration is a version range covering it, which is why the product is asked
whole. A criterion naming another release is not applicable, whatever its update
field; a version or bound the scanner does not read, and platform constraints it
cannot establish, remain indeterminate. An answer larger than one NVD page (2000
records) gives no verdict. Offline scans replay prior consultations. A proxy needs
support for the typed `nvd/image-product` operation with the `image` catalog. A missing
consultation, unsupported fingerprint or disabled source cannot establish absence
of CVEs. Reacquire inventories made before this collector to obtain binary evidence.

NVD no longer writes CPE configurations for most recent CVEs, so the same products
are also assessed against what the CVE records themselves state as affected, read
from the local CVE list (collector `cve-record-image-product`). An `affected` entry
of the CNA or of an ADP (CISA Vulnrichment and others) concerns the product only
through an exact identity: a CPE 2.3 name of its `cpes` whose part, vendor and
product equal the catalogued CPE or an alias, or its vendor/product pair equal to
a declared `cveProduct` pair, compared without case. A product name alone, or under
another vendor, never matches. Version statements follow the CVE record format:
`version` with `lessThan` or `lessThanOrEqual`, branch wildcards such as `4.*`,
`status`, `changes` and `defaultStatus` (missing means unknown). Bounds are dotted
numbers, optionally with a pre-release marker (`3.15.0a6`, `7.4-rc1`); GitHub's
constraint lists (`>= 7.0.0, < 7.2.6`) are read as written. A statement the scanner
cannot evaluate gives no finding and leaves the CVE undetermined, never clean, and
so do three ambiguous shapes met in real records: an inclusive upper bound equal to
the lower bound (below that release), a default status `affected` while a range of
the record ends at or below the version, and a status change to the status already
in force (before that change). Platforms named by an entry are kept in the evidence;
like NVD platform conditions, they do not decide applicability.

Both checks add up: one finding per CVE and component, whose evidence
(`applicabilityEvidence`, kind `product-applicability`) names the check(s) that
established it, the CNA or ADP container, and a disagreement when one check
evaluates the version as not affected. The product row says how many records
concern the product, how many establish it affected or not, and how many stay
undetermined. The check reads the local CVE list. When that list is missing, was
indexed by an older version or is older than the advisory TTL, an online scan
refreshes it once (stage "CVE list preparation"; not offline). Through a hosted
relay there is no local list: the relay is asked for the records naming the identities
of the products to assess (`github/cve-product-records`), kept as a list scoped to those
products. When it is still missing, outdated, partial or stale (offline, or the
refresh failed), the check says so and the product is not presented as assessed
by it. A prepared project archive carries the list's rows for the products its
preparation read: offline, those products get the online verdicts, others stay
partial. `--no-nvd` leaves this check in place;
the `eu` source profile excludes it, as it excludes CVEProject data elsewhere.
Products with a CPE but no declared pair (PostgreSQL, whose CNA writes the vendor
`n/a`, Bash, Lua, LuaJIT, Julia, Guile, Fish, Zsh, Tcl, Racket, PowerShell, WPE
WebKit) are matched by CVE record `cpes` only.

### Optional RetireJS image scan

```bash
vigievuln scan ./code --images --image-retire
vigievuln system scan nginx:stable-alpine --registry --image-retire
vigievuln system scan ./rootfs --image-retire --offline
```

`--image-retire` is off by default; `--no-image-retire` disables it even when enabled
in configuration. It is independent of the source-tree RetireJS
option. It inspects regular `.js`, `.mjs` and `.cjs` files without executing them
or following symlinks. Package stores (`node_modules`, `vendor`, Python stores,
package caches, `usr/share/nodejs`, etc.) are excluded; deployed `dist` and `build`
directories are included. Files attributed to installed OS packages are excluded
to avoid overriding distribution backport assessments. The default limits are 16 MiB per file, 128 MiB of JS
and 10,000 files per image; limits or unreadable files produce incomplete coverage.
The image `--limits` file accepts `maxImageJsFileBytes`, `maxImageJsBytes` and
`maxImageJsFiles`. The scan uses RetireJS filename/content/hash signatures; it
does not unpack arbitrary JavaScript bundles or infer dependency graphs.

Offline use requires cached signatures and image contents or an inventory acquired
with this option. Saved JS identities are reassessed against the available
signatures, not saved vulnerability verdicts. Online image acquisition with this
option re-inspects contents, including when an earlier inventory exists, and takes
precedence over `--prefer-sbom`. An explicit SBOM or an older snapshot cannot supply
the missing JS scan and is reported as incomplete when this option is requested.

HTML stores identical CVE detail panels once and restores their copies locally in
the browser for viewing, copying and printing. Word remains fully expanded.
`findings.json` uses compact JSON whitespace and retains the existing schema and
finding identities. Compact entries beyond the detail limit omit advisory text and
detailed evidence (see [Large reports](USAGE.md#large-reports)); formatting with
`jq . findings.json` changes whitespace only.

The image filesystem policy does not change source-tree scans. An explicitly
supplied publisher SBOM is a separate inventory input, rather than a filesystem
walk; its listed components and any limitations remain visible as SBOM evidence.

OS packages are assessed with distribution-specific OSV data and Debian, RPM or
APK version ordering. Distribution patches are not judged solely by the upstream
version number. An unknown distribution, repository scope, source version or
comparison remains indeterminate. Collecting RPM packages does not itself prove
that suitable advisories exist for that distribution.

### Supported distributions

The distribution is read from `os-release`; nothing has to be declared.

| Distribution | Advisory sources | Vulnerabilities without a fix |
| --- | --- | --- |
| Debian | OSV Debian records, Debian security tracker; Freexian tracker and ELA for extended LTS | listed |
| Ubuntu | OSV Ubuntu records | listed |
| Alpine | OSV Alpine records, Alpine security tracker | listed |
| Red Hat Enterprise Linux, UBI | Red Hat errata; Red Hat OVAL for releases 6 to 9 | listed for 6 to 9, with Red Hat's state; not for 10 |
| AlmaLinux, Rocky Linux | their own errata, completed by the Red Hat errata and OVAL of the release they rebuild | listed for 8 and 9, as stated by Red Hat |
| CentOS Linux, Oracle Linux | Red Hat errata and OVAL of the release they rebuild | listed for 6 to 9, as stated by Red Hat |
| SUSE Linux Enterprise, SLE Micro | SUSE errata of the product and its modules | not listed |
| openSUSE Leap, Tumbleweed | openSUSE errata | not listed |
| Azure Linux, CBL-Mariner | Azure Linux records (OSV) and Microsoft's OVAL file of the release | listed |
| Mageia, openEuler | their errata | not listed |
| Wolfi, Chainguard OS | security database of their package repositories | not listed |

When a source only publishes fixes, the report says that vulnerabilities the distribution
has not fixed are not listed.

Not supported: **Amazon Linux, Fedora, CentOS Stream, Photon OS, Arch, Gentoo, NixOS** and
other Linux distributions outside the table. Packages readable by the dpkg, APK and
RPM collectors are inventoried; unsupported package databases and missing advisory
coverage remain explicit limitations. `--advisory-config` (below) can supply a compatible
dataset.

### Windows images

A Windows image is recognised from its configuration (`os: windows`) and identified from
its registry, read as files: the `SOFTWARE` hive of the base layer and the delta hive of
each later layer, merged as a container sees them. Nothing of the image is executed. The
report names the product, the installation type (Server Core, Nano Server…) and the full
version, update revision included (`10.0.17763.9625`). Microsoft ships a base image and
an update layer: the revision of the update is only in that layer's delta hive.

- **Layers.** `Files/` is extracted as the system drive: paths read
  `Windows/System32/…`, `Program Files/…`. `UtilityVM/`, the copy of Windows used for
  Hyper-V isolation, is left out.
- **Scope.** The `Windows/` directory belongs to the operating system: its files are not
  listed as components, nor are the files elsewhere on the drive that are hard links to
  its component store (`Windows/WinSxS`). Applications, runtimes and libraries elsewhere on the drive are
  inventoried and assessed as in any image.
- **Security updates.** The full build, installation type and architecture are compared
  with Microsoft's MSRC Security Update Guide (CVRF API), through the configured
  direct or proxy/relay route. All missing CVEs belong to one direct operating-system
  component. The report starts with the installed build, the newest build found in the
  guides read and one row per missing cumulative update: linked KB, fixed build, date,
  CVE count, Microsoft severity and exploitation count. The update-advice chapter gives
  one action: install the newest cumulative update or rebuild on a base image at that
  build; it includes the earlier fixes. CVSS determines CVE severity when supplied;
  Microsoft's severity and exploitation statements remain visible separately from CISA KEV.
- **Meaning of “up to date”.** No missing security update was found in the guides read;
  the report states their month range and count. It is not a claim about guides that were
  not read. Failed reads, partial guides and indeterminate servicing fixes are blocking
  gaps with their actual reason, even when definite missing updates are also listed.
  Disabled distribution sources, an incomplete identity or a publisher SBOM are labelled
  “not assessed”, a limit stated with what was assessed that does not mark the report
  incomplete. Microsoft is a US operator and is excluded by an EU-only source profile.
- **Nano Server.** Microsoft publishes no separate list for Nano Server. The fixes of
  the Server Core product at the same build are used, with a notice naming that product;
  a fix may concern a component that Nano Server does not contain.
- **Lifecycle.** With `system scan` (as for Linux distributions, not for images scanned from a project), Maintenance / EOL checks endoflife.date using the registry build family and, for clients, release and edition (Home/Pro, Enterprise/Education/IoT, LTSC separately); cached data works offline. Desktop Experience excludes SAC, resolving build 17763 to Server 2019 LTSC. Missing data, unknown builds/editions/releases, previews, Nano Server’s separate schedule and unresolved Server Core LTSC/SAC builds yield one notice (“End of support not established”) and no verdict; like a distribution release absent from the lifecycle data, that notice does not mark the scan incomplete. An out-of-support system does: the guides no longer provide its standard security fixes, and “no missing update” then says so in the same sentence. Paid ESU dates are shown without assuming subscription. Container releases retain their [channel-specific lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-semiannual-channel); no lifecycle is inferred from an image tag or a stale product name.
- **Offline and volume.** MSRC indexes and projected guides are cached in the selected
  cache directory. Prepare the cache online, then use `--offline` with the image or a
  saved inventory; an absent guide is a gap, never evidence of a current system. Forced
  refresh reconsults the source online. A system a few months behind can have thousands
  of missing CVEs: the normal [large-report limits](USAGE.md#large-reports) apply, while
  exports retain every finding.
- **Installed software.** The same merged registry supplies Programs and Features
  entries from both `Microsoft\Windows\CurrentVersion\Uninstall` views, including
  `WOW6432Node`. Each visible entry is one direct component, with its display name,
  version (if present), publisher, install location, hive, key and view. Entries without
  `DisplayName`, with `SystemComponent = 1`, or with `ParentKeyName` are counted as
  hidden in inventory coverage, not listed as separate programs. Equal names in the
  two views remain separate installations. A source read failure preserves the other
  sources and the Windows identity, with a warning for the failed source.
- **Software assessments.** The Windows software assessment model defines five states, naming their
  sources: known vulnerability; no known vulnerability in the consulted sources (only
  with established source identity and a complete version comparison); unknown to the
  consulted sources (a completed identity lookup found none); not assessed, with the
  reason; assessment incomplete, with the reason. Current sources produce known
  vulnerability, not assessed, or assessment incomplete. No current source establishes
  product identity for “no known vulnerability” or completes an identity lookup for
  “unknown to the consulted sources”. These two outcomes await an identity-establishing source.
  An empty NVD version query does not establish product identity. No CPE or package coordinate is inferred from a registry
  display name: such programs currently say “not assessed: no source identifies this
  program by its registry name”. IIS (`InetStp`) is a role of Windows, fixed by the Windows cumulative
  updates: it is covered by the system's Windows security-update assessment when that
  assessment completed, and otherwise shows its not-assessed or incomplete state and reason.
  `.NET Framework` (`NDP\v4\Full`, including `Release`) is listed with its version, but it
  receives its own security updates, separate from the Windows cumulative updates: they are
  not compared, and the row says "not assessed".
- **Native file presentation.** Unidentified Windows native files have one HTML/Word
  row per software folder. The longest containing registry install location wins;
  otherwise the folder is the first directory below the drive root, or below
  `Program Files`, `Program Files (x86)` or `ProgramData`. A row shows its file count,
  up to 32 distinct declared product/version pairs (strings bounded to 512 characters),
  and any registry program at that location. Environment-variable and UNC install
  locations are not resolved. Root-relative image paths use the system drive (`C:`
  unless the target source names another drive). Files declaring “Microsoft Windows
  Operating System” outside system directories share one separate row; this declaration
  does not authenticate their origin. Notices count software folders and native files
  separately. Per-file hashes and metadata remain in JSON (`artifacts[].nativeFiles`,
  and `unmanaged` for hosts) and acquisition snapshots. Hash lookups were not performed
  for image/system files. Linux file rows and counts are unchanged.
- **Other inputs.** A directory or archive of a Windows system drive (it holds
  `Windows/System32/config/SOFTWARE`) is identified the same way, from that hive alone.
- **Several Windows versions under one tag**: see `--platform` above.
- **Temporary space.** Windows images are large. A previously reported Server Core
  scan used 14 GB under `TMPDIR` and three minutes for a 3.4 GB compressed image;
  space and runtime depend on the image and host.

The registry is read with [hivex](https://libguestfs.org/hivex.3.html) (Red Hat,
LGPL-2.1), compiled to WebAssembly and shipped with VigieVuln
(`scripts/build-hivex-wasm.sh`).

### Limits of system and image scans

- **What is assessed is what the sources state.** A distribution package is judged by its
  distribution's advisories, never by the upstream version number alone: a patched
  package keeps its old upstream version.
- **Red Hat statements applied to rebuilds.** AlmaLinux, Rocky Linux, CentOS Linux and
  Oracle Linux packages built for the same major release (`.el8`, `.el9`) take Red Hat's
  errata and unfixed statements, since a rebuilt package keeps the version of the package
  it rebuilds. When AlmaLinux's or Rocky's own errata mention a CVE for a package, their
  record decides. Module packages are compared within their stream only; module build
  numbers of two distributions are not compared. Oracle's UEK kernel has no Red Hat
  equivalent and is not assessed.
- **Unfixed vulnerabilities, Red Hat family.** One finding per source package states the
  vulnerability, Red Hat's state (affected, fix deferred, will not fix, out of support
  scope) and the installed packages concerned. A kernel carries several thousand of them.
  "Under investigation" is listed as an observation, not as a finding. The OVAL data is
  refreshed once a day: a fix published since is reflected at the next refresh.
- **Errata granularity.** An erratum lists the CVEs of an update for all its packages and
  all the releases it covers. Where the distribution also publishes a record per CVE (Ubuntu,
  Debian), an erratum's finding lists only the CVEs those records state for the package and
  release (USN-8702-1 on Ubuntu 24.04 leaves out CVE-2026-3184, which "only affected Ubuntu
  26.04 LTS"); the JSON report names the others under `upstreamOmitted`. Without such records
  a CVE can be shown on a package of the same update that it does not concern.
- **End-of-life release.** Its security tracker is frozen. The report says so and is
  marked incomplete: vulnerabilities published after the end-of-life date are not
  recorded for its packages. There is no fallback on upstream versions.
- **Debian and Ubuntu kernels.** A signed kernel image (`linux-image-<version>`,
  source `linux-signed-…`) is assessed under the kernel source it was built from
  (`linux`), at the image's own version. Debian's records cannot say where a kernel flaw
  came into a stable branch ("introduced 0"); a Debian kernel is the upstream release its
  version names (`6.1.153-1` is 6.1.153), so a kernel CVE whose kernel CNA record places that
  release outside every affected window of its branch, or after the branch's fix, is listed as
  an observation, not as a finding. The record decides only when its release statements
  account for every git window it lists; otherwise, and without a local CVE list, Debian's
  verdict stands. Ubuntu's kernels (`6.8.0-147.147`) take code from later branches and keep
  Ubuntu's verdict.
- **RPM epochs.** A package built at its source's own version-release shares the source
  epoch. A subpackage carrying its own version leaves the source version unknown.
  Azure Linux and CBL-Mariner records never state an epoch (their OVAL files write `0:` for
  every bound), also for builds Microsoft publishes with one: there a bound takes the
  installed package's epoch, so krb5 `1:1.19.4-4.cm2` is before the fix `1.19.4-5`.
- **Azure Linux and CBL-Mariner release tags.** Microsoft's records name a build by its
  version-release without the tag the build carries: `last_affected 2.38-21` states glibc
  `2.38-21.azl3`, the build Microsoft ships, affected without a fix (the CBL-Mariner 2.0 OVAL
  file writes the same statements with the tag, `0:0.112-32.cm2`). Bounds are compared without
  the release's tag (`.cm2`, `.azl3`), when OSV is asked per package too, and such a finding
  carries the distribution status "No patch available". When another record of the CVE names a
  fix for the package, the status is not claimed; when Microsoft's OVAL file names one, the
  finding names that fix instead. When the OVAL file states the installed build fixed, by a
  fix it already includes, the OVAL file is followed: the finding is withdrawn and listed among
  the additional advisory evidence ("Fixed according to source") with both statements. A
  definition that cannot be evaluated, or another one stating the build affected, leaves the
  OSV verdict.
- **RPM package names in advisories.** An installed package is read under its source
  package's name and its own. Azure Linux, CBL-Mariner, SUSE, openSUSE, Mageia and openEuler
  file their OSV records under the source package (`ncurses`, not `ncurses-libs`): when OSV is
  asked per package (through a hosted relay, or after the archive when it leaves a package
  undetermined), it is asked that name only. AlmaLinux and Rocky Linux are asked both names.
  A package whose source is not recorded stays undetermined.
- **RPM module streams.** An erratum built for a module stream (`php:7.4`) applies to
  packages of that stream, identified by their modularity label. It is not applied to
  a non-modular package of the same name or to another stream.
- **RPM signing keys.** `gpg-pubkey` entries of the RPM database are keys, not packages.
- **Distroless images.** The dpkg `status.d/` directory is read like `status`.
- **Language packages owned by a distribution package** (`python3-requests`,
  `/usr/lib/python3/site-packages`) are covered by that package's advisories, not by
  upstream advisories for the library.
- **Application gems, modules and libraries** installed outside the package manager are
  assessed like project dependencies (OSV, native CVE records, the Ruby advisory database).
- **Go binaries.** Embedded modules and the standard library are assessed. The application
  itself is assessed when its version is proven (see below); otherwise it is named in the
  notices. A standard library advisory names the packages and functions with the
  vulnerable code (and sometimes the systems concerned); it is reported only when the
  binary contains one of them, as its own function table shows (Go 1.16 and later,
  inlined functions included). The others are listed in the notices. Without a readable
  table, the version alone decides.
- **Go components of an SBOM** whose package URL puts part of the module path in a
  subpath (`pkg:golang/golang.org/x/crypto@v0.0.0-…#x509roots/fallback`) are assessed
  under the module that subpath designates: the one a major version suffix leaves, or the
  longest path the Go module proxy knows at that version (its answers are cached and
  replayed offline). When neither decides, what advisories say of each possible module is
  listed as undecidable, not reported as a finding.
- **Multi-platform registry images.** Without `--platform`, every platform of the image is
  acquired and assessed, each as its own target. `--platform windows/amd64` includes
  every Windows version; use `--platform 'windows(10.0.17763)/amd64'` to select a build
  family. Target labels include the full OS version when available.
- **Large systems.** A source package or a component keeps full detail for its 100
  highest-priority advisories; see [Large reports](USAGE.md#large-reports). Memory use
  depends on the system and advisory set.
- **Collection without root** cannot read every directory: the report gives the number of
  unreadable paths and is marked incomplete.
- **Windows.** The system is identified and its own directory left out of application
  inventory. Security updates are assessed from MSRC guides; registry programs are
  inventoried as direct software components (see [Windows images](#windows-images)).

Installed application and binary collectors inspect supported metadata without
executing the inspected code. The scanner also consults native CVEProject and GCVE records
in the shared SQLite advisory store. This matching runs independently of OSV and
NVD: a verified native package/version match can produce a finding when those
sources are disabled or unavailable. The source name remains attached to the
finding. The native matcher requires an explicit package identity and a version
rule it can evaluate; unsupported ranges, conflicting source statements and
missing evidence remain indeterminate. A product name alone is not a package
identity. For distribution packages, an explicit PURL must also establish the
package-manager type, distribution and exact release, plus source or binary
architecture; source package version and architecture must be known where needed.
No advisory is applied merely because package names happen to match.

A complete native source corpus is not implied by consulting local records.
Coverage records and notices distinguish missing, stale, partial and failed
sources; no match in incomplete data is not a clean verdict.
`--fail-on-incomplete sources` can enforce a source coverage
requirement; ordinary vulnerability severity gates do not fail solely because a
source is incomplete.

On a direct online scan, preparing a missing or expired CVEProject source can
fetch its full cvelistV5 archive (hundreds of MB compressed and substantial
unpacked temporary storage) and index native records. GCVE refresh verifies its
signed directory and downloads allowed GNA feeds. This preparation is shared
across the image targets in one scan.
A shared or hosted proxy may offer only targeted native operations and cannot be
assumed to provide a complete distribution corpus; the report marks this
limitation. `--offline` reads only existing caches and never refreshes sources.
The `eu` and `us` source profiles exclude sources outside their region, and a
source excluded by a profile cannot be used through a different source name.
Prepare the auditor cache against the same inventory before offline replay, including the distribution release and language ecosystems found on the target. A Debian snapshot cannot cover Alpine APK packages. See the cache preparation example above.

EUVD and CERT-FR supply contextual information for identifiers they actually
cite. Their identifier-level references, descriptions or scores alone do not
prove an installed package/version is affected and are not used as independent
package detectors. The separate GCVE native matcher can detect findings only when
its own record provides the required explicit package and version evidence.

NVD, KEV, EPSS, EUVD and CERT-FR enrich findings by default; derived GCVE aliases are also retained separately from native GCVE evidence. `--enrich kev,epss` selects only
KEV and EPSS; `--enrich none` disables enrichment. NVD enrichment does not replace the OS
distribution's vulnerability verdict. An EUVD detail record is requested for the findings reported in full detail and for any CVE still lacking a score, a severity or a description; each CVE retains its own source evidence. Only missing display metadata is filled, and a score is never combined with another source's CVSS vector. Confirmed EUVD details and CERT-FR lookups are cached for offline replay. Missing offline enrichment or failed detail retrieval remains visible.

Explicit OS data preparation/import is also available:

```bash
vigievuln system scan --sync-advisories --distribution debian:12
vigievuln system scan --import-advisories ./advisories.zip \
  --distribution debian:12 --snapshot-complete --offline
```

Import accepts OSV JSON, JSONL or ZIP. Only use `--snapshot-complete` for a complete
dataset covering the stated release: a few selected CVEs cannot establish absence
of other vulnerabilities. A partial import cannot silently replace a complete
snapshot.

`--advisory-config` overrides the automatic scope for one release, or supplies a
compatible dataset for a distribution that has none. For example, to restrict a RHEL
system to one extended-support repository:

```json
{
  "distribution": { "id": "rhel", "versionId": "9.6" },
  "base": "Red Hat",
  "ecosystem": "Red Hat:rhel_eus:9.6::appstream",
  "versionScheme": "rpm"
}
```

This example covers the specified repository only. An optional `sourceUrl` points to a
compatible dataset mirror.

## Publisher SBOMs and free data

VV can discover OCI referrers and BuildKit SBOM attestations, and read SPDX 2 or
CycloneDX JSON, including supported in-toto/DSSE envelopes. It verifies available
subject/digest bindings. Publisher signature verification is not implemented:
the report labels that evidence and retains incomplete inventory coverage.
`--expected-digest sha256:…` checks a locally supplied document's image subject.

System source-package names and versions must also be available for the current
distribution assessor. Missing source identity causes `--prefer-sbom` to fall
back to image layers. A direct `--sbom` import remains possible, with explicit
incomplete advisory coverage rather than inferred source identities.

There is no assumed universal image-name-to-CVE database. Registry metadata gives
the exact image and possibly its inventory; OSV and distribution feeds provide
package vulnerability records. Availability varies by publisher and image.

- [BuildKit attestations](https://docs.docker.com/build/metadata/attestations/)
  can be read without downloading the image layers when the publisher includes them.
- [Chainguard's public directory](https://www.chainguard.dev/docs/get-started/onboard-your-teams)
  exposes image metadata and SBOMs; registry access depends on the particular image.
- [OSV downloadable data](https://google.github.io/osv.dev/data/) and
  [Ubuntu OSV publication](https://documentation.ubuntu.com/security/security-updates/osv/)
  support local preparation of vulnerability information.

Reading an existing publisher inventory does not require installing the software
that generated it.

## Linux binaries and evidence limits

ELF detection uses file signatures, including executables with no extension.
Bounded ELF readers cover 32/64-bit layouts, both byte orders, interpreter,
dynamic dependencies, SONAME and GNU build ID. Go buildinfo contributes concrete
module versions, replacements and supported stable toolchain versions.

A SONAME or build ID is not a software version. Arbitrary stripped or statically
linked C/C++ binaries cannot always be attributed to exact packages from their
bytes. Such binaries remain inventoried with incomplete advisory coverage.
Installed-package metadata and publisher SBOMs are additional evidence, not proof
that every embedded component has been identified.

With image analysis enabled, source-tree scans discover Dockerfile and YAML image
references. Declarations alone do not establish the contents of the final build;
unacquired images remain visible as incomplete coverage in HTML/Word and JSON.

## Reports and CI

HTML and JSON are generated by default. `-r html,json,doc,xlsx,sbom,csaf,sarif`
selects all report formats. Artifact identity, platform, inventory origin and
coverage are included in HTML/Word and JSON; component locations and identities
are retained in machine-readable finding exports. Inventory totals describe the
acquired inventory; system components and binaries are detailed when associated
with an advisory or CVE. Image warnings are grouped separately from project
warnings; CVE-record enrichment has one shared summary.

```bash
vigievuln system scan ./image.tar --offline --lang fr \
  --fail-on high --fail-on-incomplete inventory,advisories,sources
```

Warnings identify failed operations or applicable components and data that could not be assessed. A source deliberately excluded by configuration, a CVE-only lookup with no CVE identifier, or reuse of a prepared offline snapshot is not an alert. These observations remain in scan context and do not fail coverage gates. Source-wide corpus limitations remain distinct from whether a consultation ran. Unavailable inventory or advisory discovery can affect coverage gates; NVD/EUVD per-CVE enrichment failures are summarized separately without marking inventory incomplete. An archive covered by its verified, assessed OS package does not also require a Maven identity; corrupt or unowned archives remain gaps.

Exit `0` means no selected gate failed, `1` means a finding gate failed or a
known-malicious package was found, and `2` means the scan was cancelled or the command
failed. If no finding gate or command/output error fails, a nonfatal incomplete scan without
the strict coverage gate exits `0` and publishes reports marked incomplete (banner, chapter 0, `summary.scanReliable: false`). It is
cancelled only when it has no inventory or when no advisory source assessed any package.
`--fail-on kev` also requires the advisory and relevant KEV coverage needed to
make that decision. `--no-report` suppresses report files, not assessment or gates.

## Configuration and extension contracts

`--registry-auth credentials.json` accepts `username`, `password`, `token` and
optional trusted `authOrigins`. Environment alternatives are
`VIGIEVULN_REGISTRY_USER`, `VIGIEVULN_REGISTRY_PASSWORD` and
`VIGIEVULN_REGISTRY_TOKEN`. Set `registry` in the file, or `VIGIEVULN_REGISTRY_HOST`, to the
host the credentials belong to (`registry.example.com`, `ghcr.io`, `docker.io`): they are then
sent to that registry only. Without it they are offered to whichever registry the scanned
reference names, so bind them wherever public images are scanned too.
Credentials are not obtained through Docker helpers.
`--insecure` explicitly permits HTTP registries.

Resource policies are configurable through `--limits policy.json`, for example:

```json
{
  "artifactLimits": {
    "maxBytes": 21474836480,
    "maxFileBytes": 8589934592,
    "maxEntries": 1000000,
    "maxMetadataBytes": 16777216,
    "maxDepth": 256,
    "maxDiskReadMs": 900000
  },
  "registryLimits": {
    "maxTagPages": 100,
    "maxTags": 100000
  },
  "imageUpdateTtlMs": 14400000,
  "maxSystemMetadataBytes": 67108864,
  "maxSnapshotBytes": 134217728
}
```

Limit exhaustion is an explicit error or incomplete collector result. These
limits control resources rather than silently truncating the inventory.
The image update TTL is a positive integer in milliseconds; tag pagination and
tag-count bounds are positive integers. A registry lookup that reaches a bound
does not establish the newest tag.

The JavaScript API exposes independent extension points:

| Subsystem | Extension |
| --- | --- |
| Artifact sources | `openArtifact(input, {sources})`; adapters implement `probe/open`, return targets and cleanup |
| Compression and integrity | `compressions` (`probe/create`) and `digestAlgorithms` |
| OS inventory | `collectors`; RPM `rpmStorageAdapters` |
| Installed applications | `handlers` and `archiveCollectors` |
| Binary metadata | `lib/codecs/binary/metadata.js` extractor registry |
| Publisher inventory | `purlAdapters` and `distributionAdapters` |
| OS advisory scope | `adapters` with `resolveScope`, including version comparison |
| Risk enrichment | `enrichmentAdapters` and `europeanAdapters` with `id/run` |
| Native source preparation | `nativeSourceAdapters` with explicit source coverage; package matching requires typed native records |
| Declared image references | `discoverImageReferences(root, {extractors})` |

Format constants and distribution scope mappings live in their adapters. The
orchestrator does not identify software from a catalogue of binary names. See
the subsystem tests for contracts, failure states and extension examples.

## Independent distribution and vendor sources

The image assessment also consults independent source adapters, even when OSV is
excluded. `--no-distro-advisories` excludes this group explicitly; regional source
profiles exclude operators whose region is not established. Each source retains
its own version semantics, consultation status and evidence.

For a retired Debian release with an exact codename, VV can prepare a pinned
historical tracker snapshot and assess release-specific CVE/DSA/DLA fixes. It does
not apply unstable-release fixes to stable packages. See
[historical Debian scope and cache preparation](HISTORICAL-DEBIAN.md). A successful
historical consultation does not cover advisories published after the cutoff.

Alpine tracker candidates are shown as additional evidence when their repository
or installed-version bounds do not establish an affected verdict. NGINX vendor
ranges apply only to coherently declared vendor packages; generic distro builds
are not matched against upstream ranges because distro backports differ. Package
signatures and runtime configuration are not inferred from these declarations.

An erratum can cite a CVE identifier that is reserved but not published; when NVD
answers that it holds no such record, the report says so without treating it as a
coverage gap. Supported distributions and what each source covers are listed under
[Supported distributions](#supported-distributions).

A Go binary whose `(devel)` main module cannot be given a verified version is listed in
the scan notices: advisories for the application itself are then not assessed, while its
embedded module dependencies and standard library are.

Go binaries with a `(devel)` main module acquire a version when the module proxy
records that a proposed version was cut from the exact revision embedded in the
binary, itself built from an unmodified checkout. The version is proposed by the
image's declared source and version labels (`1.23.8` and `v1.23.8` are the same
version) or by the build's own linker flag (`-ldflags -X main.Version=1.23.8`), which
also covers a module served from a vanity path (`code.gitea.io/gitea`) and a binary
on a plain filesystem. Neither a label nor a linker flag binds a version without that
proof. Only the necessary standard OCI labels are retained. Resolution is cached and exportable; offline assessment uses
that evidence without executing the binary or contacting a service. Conflicting
metadata does not produce an identity. A cached proof reused after a failed
refresh is explicitly marked stale.

All these snapshots and identity proofs use the regular SQLite cache archive.
They work through the fleet and hosted resource operations as well as direct
HTTP. Additional evidence remains separate from confirmed CVE counters, and
source-specific coverage is considered when comparing scan deltas.

The executive summary ranks vulnerable images separately from project dependencies,
with up to three critical CVEs per image. Project and image charts use separate rows;
each row appears only when its inventory is present. NVD/EUVD record availability
and update failures share one enrichment summary without changing inventory coverage.

### Mutable image tags

Source scans with `--images` and registry image scans warn about references without a digest, including `latest`, `stable-alpine`, numeric tags such as `1.30.7`, and an omitted tag. Pin the declaration as `nginx:1.30.7@sha256:<digest>` to keep the same image content between scanning, building and deployment. A digest resolved and recorded by the scanner does not pin the original declaration. This warning does not mean image analysis failed.
