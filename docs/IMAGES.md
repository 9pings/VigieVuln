# Images and systems

`vigievuln system scan` audits a container image, an image archive, a root filesystem, a VM
disk, a publisher SBOM or a saved inventory. `vigievuln system collect` writes a portable
inventory of a host (Linux, Windows, an Android device) that you assess on another machine.
Neither needs Docker, a package manager or an external scanner, and nothing from the
inspected system is executed.

Options shared with source scans (sources, offline and cache, reports, CI gates, proxies)
are described in [Usage](USAGE.md). This page covers what is specific to images and systems.

## What can be audited

| Input | Accepted forms | Command |
| --- | --- | --- |
| Image reference | `nginx:1.27`, `ghcr.io/org/app@sha256:…`, Linux or Windows | `system scan <reference>` |
| Image archive | `docker save` tar, OCI archive or layout, `docker export` tar (tar, gzip, zstd layers) | `system scan <path>` |
| Root filesystem | extracted root, mounted disk, `/` of the running host | `system scan <dir>`, `system collect <dir>` |
| VM disk | RAW/IMG, QCOW2, VHD, VHDX, VMDK, VDI with ext4, bare or in an MBR/GPT table | `system scan <disk>`, `system collect <disk>` |
| Publisher SBOM | SPDX 2 or CycloneDX JSON, in-toto/DSSE; or attached to a registry image | `system scan <file>`, `--prefer-sbom` |
| Inventory | JSON from `system collect` or `--export-inventory` | `system scan <file>` |
| Windows | container image; system drive (directory, archive or VM disk); live host | `system scan`; live: `system collect` |
| Android | extracted root or partition directories; disk, `super` or partition image, raw or sparse, in ext4 or EROFS; factory ZIP; full OTA (ZIP or `payload.bin`); directory of `.img` files; device through ADB | `system scan`; device: `system collect --adb` |
| Images a project declares | Dockerfile, Containerfile, Compose, Kubernetes YAML | `scan <path> --images` |

JSON inputs are recognised by their content: `--inventory` and `--sbom` are only needed to
force the type. Formats that are refused are listed under [Limits](#limits).

## How to run each

### Container images

```bash
vigievuln system scan nginx:1.27                       # local Docker Engine first, else the registry
vigievuln system scan nginx:1.27 --registry --platform linux/amd64
vigievuln system scan registry.example.com/team/app@sha256:<digest> --registry --registry-auth creds.json
vigievuln system scan mcr.microsoft.com/windows/servercore:ltsc2019 --registry \
  --platform 'windows(10.0.17763)/amd64'
```

- A reference that is not a local path is looked up in the local Docker Engine, then
  downloaded from its registry (the scan says so). `--registry` goes to the registry directly.
- Without `--platform`, every platform of the image is assessed as its own target. The
  selector is `os/arch[/variant]` or `os(osversion)/arch`: `windows(10.0.17763)/amd64` selects
  that build family, a full four-part version matches exactly. Quote it in the shell.
- A tag is resolved to a digest, recorded in the report. Pin `name@sha256:…` to reproduce it.
- Credentials: `--registry-auth <file>` (JSON with `registry`, `username`, `password`,
  `token`, `authOrigins`) or `VIGIEVULN_REGISTRY_USER`, `VIGIEVULN_REGISTRY_PASSWORD`,
  `VIGIEVULN_REGISTRY_TOKEN`, `VIGIEVULN_REGISTRY_HOST`. Set the registry host so they are
  sent to that registry only. Docker credential helpers are never called.
- Layers are extracted under `TMPDIR`. A Windows image can need more than 10 GB there.

### Archives, root filesystems and VM disks

```bash
vigievuln system scan ./image.tar                      # docker save, OCI archive or docker export
vigievuln system scan ./oci-layout/
vigievuln system scan ./rootfs/ --exclude-path srv/data
vigievuln system scan ./server.qcow2
```

- A `docker export` archive has no layer history and leaves out mounted volumes: only the
  supplied filesystem is assessed.
- Each readable partition of a VM disk is a separate target. Decoding uses `TMPDIR`, within
  20 GiB or 80% of its free space, whichever is smaller. Files over 512 MiB are skipped with a
  warning. A disk read stops after 15 minutes; raise it for `system scan` with
  `artifactLimits.maxDiskReadMs` in a `--limits` file (at most two hours). `system collect`
  keeps the 15-minute limit: collect from a mounted root instead when a disk is too slow.

### Publisher SBOMs

```bash
vigievuln system scan ./publisher.spdx.json --expected-digest sha256:<image digest>
vigievuln system scan alpine:3.20 --registry --prefer-sbom
```

- `--prefer-sbom` reads the SBOM attached to the image (OCI referrers, BuildKit attestations)
  and falls back to the image layers when it does not give the source packages the
  distribution assessment needs.
- `--expected-digest` checks that a supplied document describes that image. Publisher
  signatures are not verified; the report says so.
- `--distribution <id:release>` gives the distribution when the SBOM does not.

### Images declared by a project

```bash
vigievuln scan ./code --images                         # same as -a images
vigievuln scan ./code --images-only                    # the images alone, into ./vigievuln-report-images
vigievuln system scan ./image.tar --definitions ./code # link declarations to a scanned image
```

- Image analysis in source scans is off by default (`"images": true` in a configuration
  file turns it on). Project and image findings stay in separate sections and charts.
- A Dockerfile `FROM` names a build-stage base, not the image you finally build. The platform
  is the declared one, else `--image-platform` (default `linux/amd64`).
- With `--definitions`, a declaration is linked to a scanned image only when it names the
  image's `@sha256:` digest; a tag proves nothing about the content scanned.

### Linux hosts

On a connected host, one command assesses the running system:

```bash
sudo vigievuln system scan / -o ./host-report
```

To audit from another machine, collect an inventory on the host and assess it there:

```bash
# On the host: reads files only, contacts no service
sudo vigievuln system collect / -o /mnt/audit/server.json
sudo vigievuln system collect / --docker --projects /srv/apps -o /mnt/audit/server.json

# On the auditor's machine
vigievuln system scan server.json -o ./server-report
```

- The walk skips kernel and virtual filesystems, network and FUSE mounts and container
  engine stores (read from `/proc/self/mountinfo`). Leave out anything else with
  `--exclude-path`, absolute or relative to the root.
- Run as root: unreadable paths are counted and make the inventory incomplete.
- Projects, CMS instances, language packages and binaries found on the host are inventoried
  with the OS packages. `--docker` adds every image of the local Docker Engine, `--images`
  the local images that the host's Dockerfiles and YAML declare (`--projects` limits where to
  look), `--image <path>` an image archive or directory.
- Extraction uses `TMPDIR` (`TMPDIR=/mnt/audit/tmp vigievuln system collect …` on a host with
  a small tmpfs). A collection running longer than 30 seconds reports its progress on
  stderr. It exits with code 2 when part of the input could not be collected.
- The same command collects a disk, an archive or an extracted root:
  `vigievuln system collect ./server.vhdx -o server.json`.

#### Collect without Node.js (shell collector)

On a host where VigieVuln is not installed, `scripts/vigievuln-collect.sh` (shipped in the
npm package) copies the files `system scan` reads into a small archive. It is a POSIX `sh`
script (dash, busybox ash, bash) that uses only standard utilities.

```bash
# On the host, as root
sh vigievuln-collect.sh -o /mnt/audit/server.tar.gz
sh vigievuln-collect.sh -o /mnt/audit/server.tar.gz -p /srv/app,/opt/api   # with projects
sh vigievuln-collect.sh -d /mnt/audit/server                              # a directory, no tar

# From the auditor's machine, nothing copied to the host (sudo must not prompt)
ssh host sudo sh -s -- -o - < vigievuln-collect.sh > server.tar.gz

# On the auditor's machine
vigievuln system scan server.tar.gz -o ./server-report
```

- It reads only the files in the table below, contacts no network and runs no package
  manager. It writes the output (`-o FILE`, `-o -` for stdout, or `-d DIR`), which must not
  exist and must not lie inside a collected directory. A tar.gz is assembled in a staging
  directory beside `FILE` (in `TMPDIR` for `-o -`), removed at the end.
- Files are copied under their absolute path (`./etc/os-release`…); a system file that is
  a symbolic link is copied as the content it points to. The archive is read as a root
  filesystem archive.
- `vigievuln-collect.txt` at the root of the output records the collector version, the UTC
  date (the inventory's collection date in reports and watch), `uname -m`, and each file
  collected or absent. The host name is recorded only with `--hostname`, and then names the
  target in reports.
- `-p`/`--projects` takes absolute directories (comma-separated, repeatable). They are
  searched `--max-depth` levels deep (default 6), without following symbolic links and
  without entering `node_modules`, `vendor`, `.git` or other package stores. The runtime
  version files of their parent directories, up to `/`, are copied too, never through a
  symbolic link. Project files below `--max-depth` are not collected; the collector says so on
  stderr and notes their count in `vigievuln-collect.txt` (project files it would have collected,
  not directories: a deep source tree without them is no limit); `system scan` of the collected tree
  then reports the inventory incomplete and says why.
- A non-empty `rpmdb.sqlite-wal` or `-journal` is copied and reported: an RPM transaction
  was in progress, and `system scan` refuses that database as inconsistent. Collect again
  once no `rpm`, `dnf`, `yum` or `zypper` command runs.
- Exit codes: 0 done, 1 error (an unreadable file: run as root; nothing is left behind),
  2 usage error or nothing to assess (no os-release and no package database).
- Hosts without `tar` (minimal SUSE images) can only use `-d`.
- `ssh host sh -s -- -o -` is the basis of the coming SSH collection.

Files read per distribution:

| System | Files |
| --- | --- |
| Every system | `/etc/os-release`, `/usr/lib/os-release` (identity); also, for the reader, `/etc/debian_version`, `/etc/alpine-release`, `/etc/redhat-release`, `/etc/system-release` |
| Debian, Ubuntu | `/var/lib/dpkg/status` |
| Distroless (dpkg) | every file of `/var/lib/dpkg/status.d/` except `*.md5sums` |
| Alpine, Wolfi (APK) | `/lib/apk/db/installed` |
| RHEL family, Fedora, SUSE (RPM) | the first present of `rpmdb.sqlite`, `Packages.db`, `Packages` in `/usr/lib/sysimage/rpm`, then `/var/lib/rpm`; its `-wal`/`-journal` when not empty |
| Running kernel | `/proc/sys/kernel/osrelease`, `/proc/version` |
| Projects (`-p`) | lock files: `Gemfile.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `composer.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `go.mod`, `go.sum`, `go.work`, `Cargo.lock`, `packages.lock.json`, `project.assets.json`, `gradle.lockfile`, `conan.lock`; manifests: `Gemfile`, `package.json`, `composer.json`, `Pipfile`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, `pom.xml`, `build.gradle(.kts)`, `settings.gradle(.kts)`, `*.versions.toml`, `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`, `Directory.Packages.props`, `conanfile.txt`, `conanfile.py`, `.gitmodules`, `subprojects/*.wrap`; runtime versions: `.ruby-version`, `.node-version`, `.nvmrc`, `.tool-versions`, `.python-version`, `runtime.txt` |

### Collect a live Windows host

Run from an elevated terminal (Run as administrator):

```powershell
vigievuln system collect -o C:\Audit\inventory.json
vigievuln system collect C:\ --root C:\Apps --include-users -o C:\Audit\inventory.json
```

Then assess the JSON anywhere with `vigievuln system scan inventory.json`.

- The registry hives `HKLM\SOFTWARE` and `HKLM\SYSTEM` are exported with the system's own
  `reg.exe save` into a private temporary directory, read with the same reader as an image,
  and deleted at the end, also when collection fails. Without elevation the export is
  refused: the inventory says so and is incomplete.
- Files are read under `Program Files`, `Program Files (x86)` and `ProgramData`, plus the
  directories given with `--root` or `--projects` (on the system volume).
  `--include-users` adds `Users` and exports the hives of the loaded user profiles. Other
  volumes and network shares are not walked.
- Reparse points (junctions, symbolic links, mount points), cloud placeholders and sync
  folders (OneDrive and others) are skipped and counted.
- `TEMP` and `TMP` must point outside the collected directories: with `--include-users`,
  set both to a directory such as `C:\AuditTemp` first.
- The inventory records the export under `metadata.windowsCollection.registry` (method
  `live-export`, times, hives exported, completeness), without SIDs or file names.
- Besides `reg.exe`, only Windows PowerShell runs (from `SystemRoot`, without a shell) to
  protect the temporary directory and walk the file system. No setting is changed.

### Android

```bash
vigievuln system scan ./android-root/                  # extracted root or partition directories
vigievuln system scan ./system.img                     # disk, super or partition image, raw or sparse
vigievuln system scan ./husky-factory.zip              # factory ZIP, or a ZIP of partition images
vigievuln system scan ./akita-ota.zip                  # full OTA, or its payload.bin
vigievuln system scan ./images/                        # directory of .img files

# A device: start ADB yourself and authorise this computer on the device first
vigievuln system collect --adb -o device.json
vigievuln system collect --adb <serial> -o device.json # several devices connected
vigievuln system scan device.json
```

- Side-by-side partition directories named after their mount points form one system. A
  product partition alone lists its applications but cannot establish the system's patch
  level.
- An image is recognised by its content: a GPT disk that holds a `super` partition (the official
  emulator images), `super` alone, or one partition. The logical partitions of `super` (system,
  system_ext, product, vendor, odm…) are assembled into one system. When both slots (A and B)
  hold a system, each one is assessed. Nothing is mounted or executed, and no root is needed.
- Applications are read inside the image, with their SHA-256; nothing of the size of a partition is
  written to the temporary directory (ext4 partitions: the applications, up to 1 GB at a time).
  The 2.3 GB image of the Android 16 emulator takes about 7 seconds.
- In a ZIP or a directory of images, the image that holds a partition first gives it (`super`
  before the others); the images that were not read are listed. A ZIP compresses its images:
  they are written to the temporary directory one at a time, a few GB each. If it is too small,
  set `TMPDIR` or extract the ZIP and scan its directory.
- One archive is one device. Two systems in it (two sets of images, a `payload.bin` and images of
  another build, a factory archive beside either) are refused: extract it and scan one. The
  partitions extracted from a `payload.bin` may lie beside it. ZIP archives named `image-*.zip` that
  hold no Android image are listed as not read.
- The root of an installed Linux or Windows system stays that system: image files lying in it are
  not read. Scan the image file itself.
- Integrity: every ZIP member that is read has its whole CRC checked first, compressed or not, and a
  damaged archive is refused (about 0.5 s per GB). The first bytes of the other images, which say
  whether they are a filesystem, are not checked. The checksums of `super` metadata are verified.
  A partition image given on its own is read as it is. These checks find damage, not a
  forgery: signatures are not verified.
- Only a full OTA holds a system. An incremental or partial OTA is refused by name: it needs the
  system it updates. The partitions of `payload.bin` are decoded in memory, not written out (the
  ext4 applications are, as above). The hash that the payload declares for an operation is verified
  when that operation is read. The others (boot, firmware, files that are not opened) are not
  verified one by one: in an OTA ZIP the CRC covers them, in a `payload.bin` alone nothing does.
  A 1.5 GB OTA takes about 35 seconds and 400 MB of memory.
- EROFS is read with LZ4, DEFLATE or Zstandard compression, in every layout of `mkfs.erofs` 1.9
  except 48-bit addresses, a separate metadata box and additional devices. LZMA is not read. A
  partition that cannot be read is named in the report, which is then partly checked; when it is
  the system partition, the image is refused.
- The applications inside APEX modules are not listed; the module itself is.
- `--adb` talks to the ADB server already running on `127.0.0.1:5037`. It starts nothing,
  installs nothing and writes nothing to the device. It runs only `/system/bin/getprop` for
  fourteen properties (release, SDK, codename, patch levels, fingerprints, boot slot), and
  `cmd package list packages` for the installed packages of user 0 and the active APEX
  modules, each twice to detect changes during collection. Once each, `dumpsys package
  packages` gives the version name and what installed each application, and `sha256sum`, run
  by the device, the hash of every APK file, splits included. No root is needed.
- No APK or application data is pulled. Hashing takes a few seconds to a few minutes,
  depending on the size of the applications.

### Offline and air-gapped audits

```bash
# Connected machine: inventory the image, then prepare the data its assessment needs
vigievuln system scan alpine:3.20 --registry --export-inventory alpine.json
vigievuln cache prepare alpine.json --output alpine-cache.tar.gz

# Disconnected machine
vigievuln cache import alpine-cache.tar.gz
vigievuln system scan alpine.json --offline
```

- `cache prepare` works the same with an inventory from `system collect`. The archive holds
  the data that assessment consulted, not the whole cache. An inventory holds components and
  evidence, not files: reassessing it later can give new findings.
- Offline, a registry reference uses only the inventory cached for that reference and
  platform; the tag is not resolved again.
- A project's images travel in its anonymized descriptor (`--images --export-anonymized`,
  then `cache prepare <descriptor> --images --output <archive>`). Image names and registry
  hosts can be private: review the descriptor before transfer.
- A distribution's advisories can also be prepared alone
  (`system scan --sync-advisories --distribution debian:12`) or imported from an OSV dataset
  (`--import-advisories <file> --distribution debian:12`; add `--snapshot-complete` only for a
  complete dataset).

## How a system is assessed

The operating system is identified from `os-release` (Linux), the registry hives (Windows) or
the build properties (Android). Nothing has to be declared.

- Installed packages come from the dpkg (including distroless `status.d`), APK and RPM
  databases. A distribution package is judged by its distribution's advisories, never by its
  upstream version alone: a patched package keeps its old upstream version.
- Language packages owned by a distribution package (`python3-requests`) take that package's
  advisories. Other language packages, applications, CMS instances and embedded JARs are
  assessed like project dependencies: OSV, and for Composer and Ruby packages the Packagist
  advisories and the Ruby advisory database (`-d packagist-audit`, `-d ruby-advisories`).
- Go binaries: embedded modules and the standard library are assessed; a standard-library
  advisory naming functions counts only when the binary contains one (Go 1.16 and later). A
  `(devel)` main module gets a version only when the Go module proxy proves it was cut from
  the revision built.
- Runtimes and services outside the package manager (Python, Node.js, Java, PostgreSQL,
  Redis, nginx, OpenSSH…, see `data/fingerprints/`) are identified from version evidence in
  their files and assessed against NVD CPE configurations and the CVE records' affected
  entries (exact CPE or declared vendor/product only).
- With `--image-retire`, bundled JavaScript outside package stores is scanned with RetireJS.

### Supported distributions

| Distribution | Advisory sources | Vulnerabilities without a fix |
| --- | --- | --- |
| Debian | OSV Debian records, Debian security tracker; Freexian tracker and ELA for extended LTS | listed |
| Ubuntu | OSV Ubuntu records | listed |
| Alpine | OSV Alpine records (its security database), Alpine security tracker | not listed; on a branch past its end of life, those a later branch fixes are listed |
| Red Hat Enterprise Linux, UBI | Red Hat errata; Red Hat OVAL for releases 6 to 9 | listed for 6 to 9, with Red Hat's state; not for 10 |
| AlmaLinux, Rocky Linux | their own errata, completed by the Red Hat errata and OVAL of the release they rebuild | listed for 8 and 9, as stated by Red Hat |
| CentOS Linux, Oracle Linux | Red Hat errata and OVAL of the release they rebuild | listed for 6 to 9, as stated by Red Hat |
| SUSE Linux Enterprise, SLE Micro | SUSE errata of the product and its modules | not listed |
| openSUSE Leap, Tumbleweed | openSUSE errata | not listed |
| Azure Linux, CBL-Mariner | Azure Linux records (OSV) and Microsoft's OVAL file of the release | listed |
| Mageia, openEuler | their errata | not listed |
| Wolfi, Chainguard OS | security database of their package repositories, with the fixes filed under a renamed package of the same software; Chainguard's OSV records | listed as Chainguard states them (pending upstream fix, fix not planned, affected); not those only detected |

Where a source only publishes fixes, the report says that vulnerabilities without a fix are
not listed.

- Wolfi publishes some software as one package per release line (`openssl-4.0` beside `openssl`,
  `glibc-2.43` and `glibc-2.44` instead of `glibc`) and records later fixes under those names only.
  A CVE fixed under `<origin>-X.Y` is reported for an installed package whose origin states nothing
  for it (no fix, no "not affected"), when the CVE record's affected range covers the installed
  upstream version (another line's "not affected" speaks of that line only; an affected entry
  restricted to another platform does not count, one whose platform cannot be placed decides nothing). Its status reads "Fixed in the renamed
  package openssl-4.0 4.0.2-r0": no update of the installed package closes it, the update advice
  says to install the renamed package. A record the local CVE list lacks makes the scan refresh the
  list once (online, without a relay); one it cannot evaluate is listed as undetermined, never reported.
- Chainguard's OSV records (OSV.dev, ecosystems Wolfi and Chainguard) are asked package by package
  (`-d chainguard-osv` leaves them out): a vulnerability Chainguard states "pending upstream fix",
  "fix not planned" or confirmed affected is reported without a fix; one its scanners only detected
  is counted in a note; one the security database states (a fix, or not affected) is left to it.
- Alpine's records list fixes only. On a branch past its end of life (endoflife.date), a CVE a later
  branch fixes for the same source package above the installed version, that the branch states
  nothing for, is reported "No fix in v3.20 (end of life)" when the CVE record's affected range
  covers the installed upstream version; the gesture is the branch upgrade. A maintained branch is
  not read so. Through a hosted relay (per-package consultations) this is not done.

- Rebuilds (AlmaLinux, Rocky Linux, CentOS Linux, Oracle Linux) take Red Hat's statements for
  packages of the same major release. When AlmaLinux's or Rocky's own errata mention a CVE for
  a package, their record decides. Oracle's UEK kernel has no Red Hat equivalent and is not
  assessed.
- Red Hat's unfixed vulnerabilities give one finding per source package with Red Hat's state
  (affected, fix deferred, will not fix, out of support scope); "under investigation" is an
  observation, not a finding.
- An erratum lists CVEs for all its packages and releases. Where the distribution also
  publishes per-CVE records (Ubuntu, Debian), a finding keeps only the CVEs those records state
  for the package and release; the others are named under `upstreamOmitted` in the JSON.
- A release past its end of life has a frozen tracker: vulnerabilities published since are not
  recorded for its packages. The report states it under "What was assessed".
- Not supported: Amazon Linux, Fedora, CentOS Stream, Photon OS, Arch, Gentoo, NixOS and
  other distributions outside the table. Their packages are inventoried and the report says
  they were not assessed. `--advisory-config` can supply a compatible OSV dataset, or narrow
  the scope of a supported release, for example to one RHEL extended-support repository:

```json
{
  "distribution": { "id": "rhel", "versionId": "9.6" },
  "base": "Red Hat",
  "ecosystem": "Red Hat:rhel_eus:9.6::appstream",
  "versionScheme": "rpm"
}
```

An optional `sourceUrl` (HTTPS) points to a mirror of a compatible dataset.

### Running kernel, closing gestures and end of life

A package database lists the kernels installed, not the one running. The running kernel is read
from the system's own files: `/proc/sys/kernel/osrelease` and `/proc/version` on a live host (and
in their copies, which `system collect` and the shell collector take), or a file
`vigievuln-running-kernel` dropped at the root of a tree rebuilt from copied files, holding the
output of `uname -r` or `uname -a`. It is matched to the installed kernel image
(`linux-image-<release>`, RPM `kernel-core` `<version>.<arch>`, APK `linux-<flavour>`). Without
that evidence (an image, a disk, an inventory without `/proc`), the newest installed kernel image,
the one the machine boots, is assessed as the running one, and one line says so with the remedy
(collect the live host, or copy `/proc/version` or `uname -r` into the tree); the kernels installed
are never all listed.

- **Fix installed, reboot required**: the running kernel is affected and a newer kernel image of
  the same flavour that reaches the fixed version is installed. A reboot onto it closes the
  vulnerability; the finding stays until then.
- **Older kernels installed, not running**: an image that does not run, and every package of the
  kernel sources named after its release (headers, modules, `linux-kbuild-<release>`, the release's
  tools; RPM `kernel-devel`, `kernel-modules` of that version), are no exposure: none of their vulnerabilities is counted, alerted
  or gated. One note says how many occurrences were set aside, and the update advice has one change
  per system, "Remove the older kernels, which do not run", listing the packages
  (`summary.systems[].runningKernel.notRunningImages`); the HTML report shows it as one Maintenance
  item, every package with its version and the command that removes them (`apt purge`, `dnf remove`,
  `apk del`). The findings stay in `findings.json`, flagged
  `suppressionStatus: "kernel-not-running"`.
- **Newer kernel installed, not yet running**: an image newer than the running one, and the packages
  of its release, are the kernel the next reboot loads: never set aside nor listed for removal, their
  vulnerabilities are counted (kernel role `installed-next-boot`), and one note names them
  (`summary.systems[].runningKernel.nextBootImages`, code `running-kernel-next-boot`). Packages of the kernel sources that carry no release (`linux-libc-dev`, `linux-perf`,
  `bpftool`, `usbip`) are userspace and stay counted.
- The running release is not an installed package any more (removed since boot), or runs an older
  build than its package (upgraded in place, seen from Debian's `/proc/version`): a reboot is
  pending, stated under "What was assessed".

**What the distribution dismisses.** A CVE the distribution itself rates as without security impact
— Debian and Freexian urgency "unimportant", Ubuntu priority "negligible" —
is not counted, alerted or gated by default: one note per scan gives their number (the systems with
their own counts under `targets`), and `--include-minor` shows them. Always counted, whatever the
distribution's rating: a CVE with a published fix for the installed version, and a CVE CISA lists as known
exploited (KEV). The KEV catalogue read in the run decides, fresh or saved and whatever its age (it only
adds entries: an old copy lacks only the latest). A scan without any KEV data (`--no-kev`, `--enrich`
without `kev`, KEV unreachable without a saved copy) still sets those CVEs aside, and the note says that
known exploitation was not checked in this run; a watched finding known exploited stays followed through
such a check, and is no new alert when KEV is back. "no-dsa" and "not yet assigned" stay: Debian states them affected, without a
published fix. Red Hat's "Will not fix" stays counted too: it is a support decision on a product Red Hat
states affected, not an absence of impact; the finding says "will not fix" where its fix would be.
Set aside, the findings stay in `findings.json`, flagged `suppressionStatus:
"distribution-dismissed"`, in the SBOM and the CSAF export.

**Packages from another origin.** A distribution's record decides only the versions its release
status describes. A package installed from backports (`~bpo`), from another vendor's repository, or at
a version above every archive version the tracker knows for the release (NVIDIA's CUDA repository
drivers on Debian) is not judged by an open record without a fixed version. A version carrying the
release's own suffix (`+deb13u5`, `~deb13u1`, `ubuntu0.24.04.1`, `.el9_4`) is the release's update, newer
than the saved tracker data: never another origin, its release record decides. A version whose upstream
version is the archive's (a backport of the same upstream release) is decided by the distribution's
record, never by upstream ranges. For the others, the NVD record's ranges on
the upstream version decide where they name its product (FreeRDP 3.34.1 from backports is past
"before 3.32.0": not affected; inside a range: counted); where they do not, the finding is set aside
(`suppressionStatus` `other-origin-not-affected` / `other-origin-undecided`), said once per scan,
never alerted, and the completeness statement is not affected. A KEV entry stays shown; a vendor's
own feed (nginx.org for its packages) keeps its verdict.

**Counted per vulnerability and source package.** A distribution's binary packages built from one
source package are one finding per vulnerability (an OpenSSL CVE on `libssl3` and `openssl`, a
driver CVE on its many binary packages): the headlines, the badges, the terminal and the alerts count
these pairs (`summary.cve.total`); every occurrence stays in the detail and the JSON
(`summary.cve.occurrences`, `cve[]`). The terminal lists one line per pair (`+2 package(s) of the same
source`), with the tracker's urgency or no-DSA decision and the kernel role next to it. The image and
system charts of the report count the same pairs. What is set aside is one line of the report's
synthesis ("Not counted: …"), never a limit, and the notes are written in English in `findings.json`
and translated where a report shows them. No system package update is proposed for findings without
a published fix: without one, the report says there is no update to make. The platforms of one image
reference (a multi-platform tag) are one image: `summary.cve`, the report's synthesis, its charts and the
watch alerts count each pair once across them (their union), each platform keeping its own counts in
`summary.systems`.

Measured on a Debian 13 workstation with seven kernel images installed (offline, the same saved
data): 39 124 occurrences, 7 692 pairs before. The six older images and the 15 packages of their
releases set aside 25 871 occurrences; 607 CVEs the distribution rates "unimportant" 2 101 more; three
packages from another origin (FreeRDP and one other package from backports, the NVIDIA driver from
NVIDIA's repository) 4 938 more, 985 of them settled "not affected" by the upstream ranges: 1 726 pairs
remain, the 4 KEV entries among them. Nothing with a fixed version on the running kernel or on a
package of the release archive was set aside; with or without `/proc` the result is the same.

A system on a release past its end of life has the state **end of life**, kept apart from "no
known vulnerability": its security tracker no longer records vulnerabilities, so the absence of
findings proves nothing. `--fail-on eol` exits 1 for it (and for an end-of-life runtime, framework
or CMS found), exit 2 when the end of life could not be established. The update advice ranks the
migration to the newest supported release after exploited and critical changes.

Services that keep an old library mapped after an update (what `needrestart` reads in
`/proc/<pid>/maps`) are not covered: neither an inventory nor a copy of files establishes them.

### Windows images

The same assessment applies to Windows container images, to a system drive given as a
directory, archive or VM disk, and to a live host collected with `system collect`.

- **Identity.** The registry hives are read as files (hivex compiled to WebAssembly), the
  delta hives of an image's layers merged as a container sees them. The report names the
  product, the installation type (Server Core, Nano Server…) and the full build with its update
  revision (`10.0.17763.9625`). Files under `Windows/` belong to the system and are not listed.
- **Security updates.** The full build, installation type and architecture are compared with
  Microsoft's MSRC Security Update Guide. All missing CVEs belong to one direct operating-system
  component. The report shows the installed build, the newest build in the guides read and one
  row per missing cumulative update (KB, fixed build, date, CVE count, Microsoft severity,
  exploitation); the update advice is one action: install the newest cumulative update, or
  rebuild on a base image at that build.
- **"No missing update"** means none was found in the guides read; the report names their
  month range and count. A guide that could not be read leaves the build not checked: the report is partial.
- **Not assessed**, stated under "What was assessed": with `--no-distro-advisories`, with
  the `eu` source profile (Microsoft is a US operator), for a publisher SBOM, or when the
  registry does not give the update revision.
- **Nano Server** has no list of its own: the fixes of Server Core at the same build are used,
  with a notice.
- **Lifecycle.** `system scan` checks end of support on endoflife.date from the build family
  and edition. A system out of support no longer receives standard fixes in the guides; the
  report says so with the result.
- **Installed programs.** Programs and Features entries (both registry views, including
  `WOW6432Node`), .NET Framework and IIS are direct components of the system, with name,
  version, publisher and install location. Hidden entries (no display name, system
  components, updates of another entry) are counted, not listed.
  IIS is a role of Windows, covered by the security-update assessment. .NET Framework gets its
  own updates, which are not compared ("not assessed"). A program gets a verdict only from a
  source that establishes its identity, never from its display name: today it says "not
  assessed: no source identifies this program by its registry name". Of the five possible
  states (known vulnerability, no known vulnerability in the consulted sources, unknown to the
  consulted sources, not assessed, assessment incomplete), the second and third need such a
  source. These two outcomes await an identity-establishing source.
- **Other files.** Unidentified native files are shown as one row per software folder; the
  per-file details stay in the JSON report.
- **Offline.** MSRC guides are cached. Prepare the cache online, then replay the image or the
  inventory with `--offline`; a missing guide is a gap, never evidence of an up-to-date system.

### Android systems

- **Identity.** Release, SDK level and security patch level come from the `build.prop` files.
  Conflicting or missing evidence leaves the system undetermined.
- **Security updates.** Stable Android 9 to 17 (SDK 28 to 37) is compared with the Android
  security bulletins (the Android feed published on OSV for that SDK). Each fixing level newer
  than the declared patch level is a missing update; its CVEs are findings of one direct
  operating-system component, with the bulletin severity. The report shows the declared and
  newest patch levels, one row per missing level with its bulletin link, and one update action.
- **Outside the bulletins**, and stated in every report: vendor and SoC fixes, the kernel and
  its drivers beyond the patch level, and the active state of Mainline modules. The patch level is declared by the system, not verified:
  the report never certifies that a device is up to date.
- **Vulnerabilities of applications.** About 70 applications (Chrome, WebView, Firefox, WhatsApp,
  Signal, Telegram, Zoom, Teams, Outlook, Samsung's own...) are compared with the CVE records of
  their publishers. They are recognised by their exact package name and read by their version
  name (`data/android-app-products.json`, each entry with its evidence). One action per
  application: update it from its store. The report counts the applications assessed; the others,
  and the libraries embedded in applications, are not. A record that cannot be decided for
  Android (fixed versions given for desktop alone, text and ranges that disagree) is counted in a
  note, not reported as a finding. An application without a version name, or a beta, is not
  compared. Browsers built on Chromium (Edge, Brave, Samsung Internet) are compared with their
  own publisher's records, not with Chromium's.
- **Origin of each application** (`system collect --adb`). What Android recorded: factory,
  factory and updated since, Google Play, another known official store, an alternative store
  (F-Droid…), ADB, a file, another application. When a store is named as the installer but
  something else started the installation (`adb install -i`), the report says exactly that.
  The applications with no official store established are listed with this evidence. It is information: no
  finding, and it never fails the build. Android 10 and earlier do not record what started an
  installation; the files of an image say nothing of it.
- **Known malicious applications.** The SHA-256 of every installed APK (device, image or
  extracted root) is compared with four published lists: Echap (stalkerware), Amnesty
  International, MVT and ESET. The same file is a finding that always blocks. A monitoring
  application that does not hide (watchware) and a package name that is in a list are only
  shown, to be checked: a name can be reused. No match means "not in the lists consulted", with
  their dates, never that an application is harmless.
- **Google applications** (device). Their files are compared with Google's public, signed log of
  the applications it releases: the same files are a version published by Google, whatever
  installed them. The signature and the completeness of the copy are verified. The log does not
  hold every version, above all factory versions and those before May 2026: absence proves nothing.
- **Software.** Applications (APK) are listed by package and version code; factory APEX
  modules by their manifest. The system's own native files are not listed one by one.

## What the report says

- **Host system or image first.** The CVE chapter opens with what was inspected (disk,
  partition, archive, image, platform), its runtimes and services, then findings grouped by
  origin: OS packages, global installs, applications with their own descriptor, bundled
  JavaScript, other components. Projects and CMS instances found on a host get their own
  sections, with paths from the root of the inspected filesystem.
- **Image updates.** For a registry image, the report suggests the highest patch tag on the
  same major.minor branch and variant, after checking its platform manifest. A newer tag is a
  candidate; it does not prove that a CVE is fixed.
- **Unpinned references.** Declarations without a digest (`latest`, `1.30.7`) are flagged:
  pin them as `nginx:1.30.7@sha256:<digest>`.
- **What was assessed** (chapter 0) states the limits of the input and of the sources: no
  update revision, unsupported distribution, release past its end of life, excluded source,
  saved data read offline. A report is **partly checked** only when units it must check were
  not checked (a required source without a check that counts, data absent from the saved cache)
  or VigieVuln could not read part of the input ([freshness](USAGE.md#freshness-and-completeness)).
- **Large systems.** Every finding is listed, in every format; an advisory shared by the
  packages of one source package is written once.

## Options for images and systems

`system scan` also takes the source, offline, proxy, report and CI options of `scan`
(`--offline`, `--source-profile`, `--proxy-cache`, `--fail-on`, `--lang`, `-o`,
`--report-<format>`, `--no-osv`…), described in [Usage](USAGE.md); it selects formats with
`-r, --reports`.

| Option | What it does | Default |
| --- | --- | --- |
| **`system scan`: input** | | |
| `--registry` | read the reference from its registry (offline: its cached inventory) | Docker Engine, then registry |
| `--platform <os[(version)]/arch[/variant]>` | select one platform or Windows build family | every platform |
| `--prefer-sbom` | use the SBOM attached to a registry image, else the layers | off |
| `--expected-digest <digest>` | require a supplied SBOM to describe this image | |
| `--registry-auth <file>` | registry credentials (JSON) | environment variables |
| `--insecure` | allow an HTTP registry | off |
| `--docker-socket <path>` | Docker Engine socket (also `system collect`) | `/var/run/docker.sock` |
| `--exclude-path <path...>` | directories to leave out of a root (also `system collect`) | |
| `--definitions <directory>` | declarations to link to the image by digest | |
| `--limits <file>` | resource limits (JSON, below) | |
| **`system scan`: assessment** | | |
| `--distribution <id:release>` | distribution for an SBOM or imported advisories | from `os-release` |
| `--advisory-config <file>` | custom advisory scope or dataset | |
| `--sync-advisories` | prepare a distribution's advisories online | |
| `--import-advisories <file>` | import an OSV JSON, JSONL or ZIP dataset | |
| `--snapshot-complete` | declare that dataset complete for the release | off |
| `--no-distro-advisories` | skip distribution sources other than OSV, and MSRC | on |
| `-d <sources>` | leave out sources by name, e.g. `-d freexian` or `-d nvd,epss` ([list](USAGE.md#system-scan)) | |
| `--no-publisher-advisories` | skip publisher feeds (GitHub advisories of Go applications) | on |
| `--enrich <sources>` | `nvd,kev,epss,gcve,euvd,certfr` or `none` | all |
| `--image-retire`, `--no-image-retire` | scan bundled JavaScript with RetireJS (also `scan`) | off |
| `--cache-dir <directory>` | use another cache directory | the cache directory (`~/.cache/vigie-vuln` on Linux; `VIGIEVULN_CACHE_DIR`) |
| `--export-inventory <file>` | save the portable inventory | |
| `--prepare-cache <file>` | for an inventory: export the advisory data it needs | |
| **`system collect`** | | |
| `-o, --output <file>` | inventory to write (required) | |
| `--docker` | add every image of the local Docker Engine | off |
| `--images` | add the local images the collected projects declare | off |
| `--projects <directory>` | where to look for image declarations | the whole root |
| `--image <path...>` | add image archives, OCI layouts or extracted directories | |
| `--root <path...>` | live Windows: more directories on the system volume | |
| `--include-users` | live Windows: add `Users` and the loaded user hives | off |
| `--adb [serial]` | collect an Android device through the running ADB server | |
| **`scan`** | | |
| `--images` (`-a images`), `--no-images` (`-d images`) | assess the images the project declares | off |
| `--images-only` | assess only those images | off |
| `--image-platform <os/arch[/variant]>` | platform when none is declared | `linux/amd64` |

`--limits` accepts (values shown are the defaults):

```json
{
  "artifactLimits": { "maxBytes": 21474836480, "maxFileBytes": 8589934592, "maxEntries": 1000000,
                      "maxMetadataBytes": 16777216, "maxDepth": 256, "maxDiskReadMs": 900000 },
  "registryLimits": { "maxTagPages": 100, "maxTags": 100000 },
  "imageUpdateTtlMs": 14400000,
  "maxSystemMetadataBytes": 67108864,
  "maxSnapshotBytes": 134217728,
  "maxImageJsFileBytes": 16777216, "maxImageJsBytes": 134217728, "maxImageJsFiles": 10000
}
```

`maxSnapshotBytes` bounds an inventory given to `system scan`. A limit reached is reported,
never a silent truncation.

## Limits

- **VigieVuln is not an antivirus.** On Linux, Windows and Android alike, it compares the software
  and versions it can detect with known vulnerabilities. It does not search for hidden malicious
  programs, and software it could not detect is not in the report: a report without findings does
  not mean that the system is clean. Every system report says so.
- Inspection is static: it cannot tell which process runs or which port is reachable, and an
  installed package is not proof that it executes.
- Disks: LVM, encrypted volumes, backing chains, multi-file VMDK and filesystems other than
  ext4 (and EROFS, for Android) are not read.
- Android: incremental and partial OTA, older OTA archives (`system.new.dat`), split sparse images
  (`super.img_sparsechunk.0`), XZ-compressed images and F2FS are refused by name; unpack them first. Signatures and
  encrypted user data are not checked. Images have been tested on the official emulator, AOSP
  builds and a LineageOS OTA for a Pixel, not on a Google factory archive. ADB collection has been tested on the official
  Android 16 emulator, not on a real device.
- Stripped or statically linked C/C++ binaries cannot always be tied to a package; they stay
  in the inventory without a verdict.
- Live collections (Linux, Windows, ADB) are successive reads, not a snapshot. On Linux the
  running kernel is recorded (see [Running kernel](#running-kernel-closing-gestures-and-end-of-life));
  services still running an old library after an update, and a pending reboot on Windows, are not
  established.
- Publisher SBOM signatures are not verified.
- Distributions outside the [table](#supported-distributions) are inventoried, not assessed.
