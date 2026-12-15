# HTML report samples

The Dubbo and multi-instance CMS samples were generated with **VigieVuln 1.5.0** on **2026-12-15**, the two image samples with **VigieVuln 1.4.0** on **2026-11-29**, from real scans, online, against the public sources (no hosted proxy). These are complete, standalone HTML exports, copied unchanged from the scans. No finding or score was added for the demo. Each report states its own source dates, exclusions, coverage gaps and limits, and closes on the disclaimer every VigieVuln report carries. Counts describe this snapshot, not the current upstream releases; one advisory affecting several dependencies produces several findings.

| Sample | Source and scope | What to explore |
| --- | --- | --- |
| [Dubbo](dubbo.html) | Apache Dubbo **2.7.8**, commit `0be2a1bbbf9168490acecaf1eed1bd16cb8db402`; **105 Maven descriptors**, **400 dependencies** | 674 production findings and 128 dev/test findings for 449 distinct advisories, 7 KEV matches, 4 end-of-life frameworks; per-POM ownership, evidence, priority and remediation |
| [Multi-instance CMS/frameworks](multi-cms-frameworks.html) | **4 applications**, **272 application components**, **1 242 dependencies** (npm, Yarn, Composer) | 515 production findings and 252 dev findings for 562 distinct advisories, 8 KEV matches, one known-malicious package; per-instance ownership, CMS advisories, vendored JavaScript and certificate inventory |
| [Traefik image](traefik-image.html) | `traefik:v2.11.0`, linux/amd64, Alpine 3.19.1; **328 components** | 281 findings for 248 distinct advisories; Go modules of the binary, Alpine packages, update candidate on the same branch; marked incomplete (distribution out of support) |
| [NGINX image](nginx-image.html) | `nginx:1.24.0`, linux/amd64, Debian 11; **907 components** | 704 findings for 452 distinct advisories, 2 KEV matches; Debian tracker, Freexian Extended LTS evidence; marked incomplete |

A report is **marked incomplete** only when VigieVuln itself, or a source it needed, failed; it then publishes what it established, with a banner and a chapter 0 naming each failure. What the input or the sources leave open (a manifest without a lockfile, a distribution past its support) is stated under *What was assessed*. The two image samples, generated with 1.4.0, predate this rule and are marked incomplete for such limits.

## Source corpus

### Apache Dubbo 2.7.8

[Sources at commit `0be2a1b`](https://github.com/apache/dubbo/tree/0be2a1bbbf9168490acecaf1eed1bd16cb8db402). The README report screenshot (`docs/assets/report.png`) is captured from this HTML sample. Two parent POMs and five coordinates are absent from the public Maven repositories: the report lists them as possibly private, and the dependencies they would bring are not assessed.

### Multi-instance CMS and frameworks

- [WordPress 6.4.2](https://wordpress.org/wordpress-6.4.2.zip), under `wp/`.
- [Drupal 8.5.0](https://ftp.drupal.org/files/projects/drupal-8.5.0.tar.gz), under `drupal/`.
- [Symfony Demo v2.6.0](https://github.com/symfony/demo/tree/v2.6.0), under `symfony-demo/`; its lockfile resolves `symfony/framework-bundle` **7.1.1**.
- [BookStack v24.10](https://github.com/BookStackApp/BookStack/tree/v24.10), under `bookstack/`; its lockfile resolves `laravel/framework` **10.48.22**.

The corpus holds source trees and their existing lockfiles; no package was installed and no application code was run. It demonstrates several independent applications in one directory, not a deployed service.

Unlike the previous sample, the scan is not restricted to Composer: every ecosystem found is assessed (584 npm, 407 Yarn and 251 Composer dependencies), WordPress is consulted against WPVulnerability and Drupal against its security advisories; Symfony and Laravel are assessed through the advisories of their packages.

- **What was assessed.** Manifests without a lockfile (Drupal core ships a `composer.json` per module, and one `package.json`) have their version ranges unresolved, so their dependencies are not assessed; chapter 0 lists them under *What was assessed*. Nothing failed: the report is complete.
- **The known-malicious package** is `fsevents` 1.1.1, a development dependency in `drupal/core/yarn.lock` (advisory `MAL-2023-462`). It is a real advisory on a real lockfile entry of that 2018 release.
- The 146 certificates are WordPress's bundled CA trust store: public certificates, not leaked private keys.
- Test directories are excluded on the command line; default exclusions are recorded in the report.
- 55 findings carry no severity, 54 of them WPVulnerability advisories on WordPress core for which no source gives a rating: the report shows them as unrated rather than guessing.

### Container images

Both images were acquired from Docker Hub by the CLI's own registry client, for linux/amd64, and inventoried without being run.

- `traefik:v2.11.0`, manifest `sha256:903f89ddacc3059657565d3e5b3b8e8dcba4cc3b8af08183dad6fdc415459111`. Alpine 3.19 left support on 2025-11-01: its security tracker no longer records fixes, which the report states as a coverage limit. The registry lists `v2.11.64` on the same branch; the report presents it as an update candidate, not as a verified fix.
- `nginx:1.24.0`, manifest `sha256:2e26275ed7a47e8e93f264d39a09ca4bc3f4058c904c75087e237f4ea883f2a1`. Debian 11 left support on 2026-08-31; fixes published since then come from the public Freexian Extended LTS data. The `nginx` package itself is built by nginx.org, not by Debian: distribution advisory ranges do not establish applicability for it, and the report marks that package as lacking a second source.

Both tags are mutable: the digests above identify what was scanned.

The reports of the November 2026 image benchmark (VigieVuln 1.2.1, same two images, compared with Trivy and Grype) are kept with their evidence under `benchmark-evidence/2026-11-06-images/reports/` of the [evidence archive](https://www.vigievuln.fr/downloads/vigievuln-benchmark-evidence-2026-11.zip); the figures of [`BENCHMARK-IMAGES.md`](../BENCHMARK-IMAGES.md) refer to those, not to the samples above.

## Reproduce

Arrange the CMS directories above under `multi-cms-frameworks/`, keeping the upstream lockfiles, then:

```sh
vigievuln scan ./dubbo -a licenses -r html,json -o ./sample-dubbo

vigievuln scan ./multi-cms-frameworks -a licenses \
  --exclude-path '**/tests/**' '**/test/**' '**/Tests/**' '**/Test/**' \
  -r html,json -o ./sample-cms

vigievuln system scan traefik:v2.11.0 --registry --platform linux/amd64 -r html,json -o ./sample-traefik
vigievuln system scan nginx:1.24.0 --registry --platform linux/amd64 -r html,json -o ./sample-nginx
```

Copy each `cve-report.html` to its filename here. The HTML opens locally, without a server or a network connection. Findings change as the sources, the registry tags and the tool evolve: this directory keeps a dated demonstration, not an archive of every upstream feed. The scans ran with an NVD API key and a cache already filled by earlier scans; a first run takes longer.

`SHA256SUMS` covers the four published HTML files.
