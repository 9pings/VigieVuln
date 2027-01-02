# HTML report samples

Real scans with **VigieVuln 1.6.3** on **2027-01-02**, online against public sources, without a hosted proxy or NVD API key; the standalone HTML files are the ones the scans wrote. Each report states its own source dates, exclusions and limits, and closes on the disclaimer every VigieVuln report carries. Counts describe this snapshot, not the current upstream releases.

| Sample | Source and scope | What to explore | 1.6.2 (2026-12-30) |
| --- | --- | --- | --- |
| [Dubbo](dubbo.html) | Apache Dubbo **2.7.8**, commit `0be2a1bbbf9168490acecaf1eed1bd16cb8db402`; **105 Maven descriptors**, **400 dependencies** | 685 production and 134 dev/test findings for 456 distinct advisories, 8 KEV, 4 end-of-life frameworks; per-POM ownership, evidence, priority and remediation | identical |
| [Multi-instance CMS/frameworks](multi-cms-frameworks.html) | **4 applications**, **272 application components**, **1 242 dependencies** (npm, Yarn, Composer) | 757 production and 277 dev findings for 757 distinct advisories, 9 KEV, one known-malicious package, 6 end-of-life entries; per-instance ownership, CMS advisories, vendored JavaScript and certificate inventory | 694 + 265, 689 advisories, 9 KEV |
| [Traefik image](traefik-image.html) | `traefik:v2.11.0`, linux/amd64, Alpine 3.19.1; **328 components** | 268 vulnerabilities (298 occurrences) for 257 distinct advisories; Go modules of the binary, Alpine packages, the ended 2.11 branch and the supported one to move to, the distribution's end of life | identical |
| [NGINX image](nginx-image.html) | `nginx:1.24.0`, linux/amd64, Debian 11; **907 components** | 389 vulnerabilities (593 occurrences in 55 source packages) for 383 distinct advisories, 2 KEV; 81 CVEs Debian rates "unimportant" set aside; Debian tracker, Freexian Extended LTS evidence, the ended 1.24 branch | identical |
| [Android 16 device](android-device.html) | official Android 16 emulator with Google Play, patch level 2025-07-05; **250 applications** | 6 117 findings for 4 334 distinct advisories, 28 exploited (17 distinct), all covered by 3 updates; origin of each application, comparison with four public lists | new |

All five reports are **complete as of 2027-01-02**: every package to check was checked by a required source, and the date is that of the oldest check that counts (the badge "Complete as of" and the *What was assessed* chapter). A report is partial only when VigieVuln itself, or a source it needed, failed; it then says how many packages were not checked, where and why. What the input leaves open (a manifest without a lockfile, a distribution past its support) is stated under *What was assessed*.

**What changed since the 1.6.2 samples.** The Android report is new. In the CMS sample, 64 WordPress advisories fixed in 6.4.15 were added by WPVulnerability between the two dates, and `ws` and `js-yaml` advisories published on 2026-12-30 and 31 add 12 development findings. Dubbo, Traefik and NGINX give the same findings; the two images now report the end of life of the program itself.

Images count **one vulnerability per CVE and source package**; the occurrences are still listed. CVEs a distribution rates without security impact (Debian "unimportant", Ubuntu "negligible") are not counted, gated or alerted, and stay visible, with their reason, in the report and `findings.json`; `--include-minor` counts them (a KEV entry or a CVE with a published fix always counts).

## Source corpus

### Apache Dubbo 2.7.8

[Sources at commit `0be2a1b`](https://github.com/apache/dubbo/tree/0be2a1bbbf9168490acecaf1eed1bd16cb8db402). The README report screenshot (`docs/assets/report.png`) is captured from this HTML sample. 388 packages were checked; Dubbo's own 73 modules are the project itself, listed as not checkable (private), not as a gap.

### Multi-instance CMS and frameworks

- [WordPress 6.4.2](https://wordpress.org/wordpress-6.4.2.tar.gz) (the release archive, as the zip), under `wp/`.
- [Drupal 8.5.0](https://ftp.drupal.org/files/projects/drupal-8.5.0.tar.gz), under `drupal/`.
- [Symfony Demo v2.6.0](https://github.com/symfony/demo/tree/v2.6.0), under `symfony-demo/`; its lockfile resolves `symfony/framework-bundle` **7.1.1**.
- [BookStack v24.10](https://github.com/BookStackApp/BookStack/tree/v24.10), under `bookstack/`; its lockfile resolves `laravel/framework` **10.48.22**.

The corpus holds source trees and their existing lockfiles; no package was installed and no application code was run. It demonstrates several independent applications in one directory, not a deployed service.

Every ecosystem found is assessed (584 npm, 407 Yarn and 251 Composer dependencies; 1 586 packages checked), WordPress against WPVulnerability and Drupal against its security advisories; Symfony and Laravel through the advisories of their packages.

- **What was assessed.** Manifests without a lockfile (Drupal core ships a `composer.json` per module, and one `package.json`) have their version ranges unresolved, so their dependencies are not assessed; chapter 0 lists them under *What was assessed*. Nothing failed: the report is complete.
- **The known-malicious package** is `fsevents` 1.1.1, a development dependency in `drupal/core/yarn.lock` (advisory `MAL-2023-462`). It is a real advisory on a real lockfile entry of that 2018 release.
- Retire.js reports 734 occurrences across 169 affected JavaScript files, with 50 distinct advisory identifiers. The instance tabs group copies by library and version. These figures are separate from the production and development totals.
- The 146 certificates are WordPress's bundled CA trust store: public certificates, not leaked private keys.
- Test directories are excluded on the command line; default exclusions are recorded in the report.
- 135 production findings carry no severity, all of them WPVulnerability advisories on WordPress core for which no source gives a rating: the report shows them as unrated rather than guessing.

### Container images

Both images were acquired from Docker Hub by the CLI's own registry client, for linux/amd64, and inventoried without being run.

- `traefik:v2.11.0`, manifest `sha256:903f89ddacc3059657565d3e5b3b8e8dcba4cc3b8af08183dad6fdc415459111`. Alpine 3.19 left support on 2025-11-01: its security tracker no longer records fixes, which the report states as a coverage limit. Traefik 2.11 itself ended on 2026-09-07, and 11 vulnerabilities of Traefik remain in its last version, `v2.11.67`: the report advises the newest supported branch, `v3.8.3`, where none is known. Only Traefik is assessed at those versions, not the rest of the image.
- `nginx:1.24.0`, manifest `sha256:2e26275ed7a47e8e93f264d39a09ca4bc3f4058c904c75087e237f4ea883f2a1`. Debian 11 left support on 2026-08-31; fixes published since then come from the public Freexian Extended LTS data. The `nginx` package itself is built by nginx.org, not by Debian: it is assessed against nginx.org's own security advisories with NVD (36 vulnerabilities), not against Debian's ranges. NGINX 1.24 ended on 2024-04-23; the newest branch, `1.31.11`, keeps one of them, CVE-2009-4487, which nginx.org lists for all versions.

Both tags are mutable: the digests above identify what was scanned.

The reports of the November 2026 image benchmark (VigieVuln 1.2.1, same two images, compared with Trivy and Grype) are kept with their evidence under `benchmark-evidence/2026-11-06-images/reports/` of the [evidence archive](https://www.vigievuln.fr/downloads/vigievuln-benchmark-evidence-2026-11.zip); the figures of [`BENCHMARK-IMAGES.md`](../BENCHMARK-IMAGES.md) refer to those, not to the samples above.

### Android 16 emulator

The official Android 16 (SDK 36) emulator image with Google Play, `google sdk_gphone64_x86_64`, security patch level 2025-07-05, started once and inventoried through ADB. It is an emulator, not a phone: no real device has been tested. It shows an installation that was never updated, which is why the count is so high.

- **3 updates cover every finding**: Google Chrome (3 926), Android System WebView (1 783) and the Android security update (408). Chrome and WebView share most of their advisories, hence 6 117 findings for 4 334 distinct ones.
- **250 applications**: 245 as shipped in the system image, 4 system applications updated since, and 1 installed through ADB, the only one that came from neither the system image nor a store. The SHA-256 of their files is compared with four public lists of stalkerware and malware; none matches.
- **Only 3 applications of 250 are checked for CVEs** (Chrome, WebView, the Google app): the ones whose publisher's CVE records name them. The others, and the libraries inside applications, are not assessed, and the report says so. VigieVuln is not an antivirus: a list that does not know an application proves nothing about it.
- 388 Chrome and 2 531 WebView records do not say whether this version is affected; they are stated, not counted.

## Reproduce

Arrange the CMS directories above under `multi-cms-frameworks/`, keeping the upstream lockfiles, then:

```sh
vigievuln scan ./dubbo -a licenses -r html,json -o ./sample-dubbo

vigievuln scan ./multi-cms-frameworks -a licenses \
  --exclude-path '**/tests/**' '**/test/**' '**/Tests/**' '**/Test/**' \
  -r html,json -o ./sample-cms

vigievuln system scan traefik:v2.11.0 --registry --platform linux/amd64 -r html,json -o ./sample-traefik
vigievuln system scan nginx:1.24.0 --registry --platform linux/amd64 -r html,json -o ./sample-nginx

# With an ADB server already running and one authorised device or emulator
vigievuln system collect --adb -o ./android-16-emulator.json
vigievuln system scan ./android-16-emulator.json -r html,json -o ./sample-android
```

Copy each `cve-report.html` to its filename here. The HTML opens locally, without a server or a network connection. Findings change as the sources, the registry tags and the tool evolve: this directory keeps a dated demonstration, not an archive of every upstream feed. The scans ran without an NVD API key, with a cache already filled by earlier scans (a first run takes longer), each in a hardened container of the comparison bench (`tools/bench/container.js`: read-only root, no capability, not root, network only through the bench's egress proxy), the sources mounted read-only on `/srv/<name>` so that no local path reaches a report.

`SHA256SUMS` covers the five published HTML files.
