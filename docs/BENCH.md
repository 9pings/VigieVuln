# Bench summary

Run 2026-12-13T17-54-14-642Z-1509827 (2026-12-13), VigieVuln at commit `4ebc64f83997`.
Tools: vigievuln 1.4.4, trivy 0.76.2, grype 0.122.1, osv-scanner 2.7.1. Isolation: containers (vigievuln-bench:c75abbd0c2b9f9c7).
Inputs: 85 of the 85 in the corpus. Lane shown: `recommended`; the other lanes are in the run's report.md.

## Verdict: fail, 7 points to look at

| Point | Where | What |
| --- | --- | --- |
| Perimeter not proven | VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI) | ubuntu-minimal-qcow2: scan failed (failed); ubuntu-server-qcow2-old: scan failed (failed) |
| Perimeter not proven | Android system images | no input: 2 more required |
| Expectation not met | cms-redmine-703 | incomplete: expected true, got false (recommended, offline) |
| Expectation not met | cms-redmine-601 | incomplete: expected true, got false (recommended, offline) |
| Absent from VigieVuln, reported by every reference that read the input | cms-prestashop-921 | CVE-2026-24765 on phpunit/phpunit 7.3.2, reported by trivy, grype, osv-scanner |
| Absent from VigieVuln, reported by every reference that read the input | drogon-conan-unlocked | 43 advisories on openssl 1.1.1t, zlib 1.2.13, reported by grype |
| Absent from VigieVuln, reported by every reference that read the input | caddy-sbom-old | CVE-2026-81870 on go.opentelemetry.io/otel/exporters 1.37.0, reported by trivy, grype, osv-scanner |

Each point is one line here and one entry per lane and advisory in verdict.json (100 entries).

## Reading the figures

A finding is a component, its version and a vulnerability identifier, after reconciling the names the tools give to the same advisory. A row of the perimeter is proven when enough of its inputs were scanned to the end by VigieVuln with a non-empty inventory.

- **Common**: reported by VigieVuln and by at least one reference tool.
- **VigieVuln only**: reported by VigieVuln and by no reference.
- **Absent from VigieVuln**: reported by at least one reference and not among VigieVuln's findings, in three parts:
  - **noted**: VigieVuln read the advisory and its report states why it is not a finding (a kernel advisory attached to a package of header files, a status the distribution has not decided);
  - **one reference**: one reference alone reports it, the others that read the input do not;
  - **several**: two references or more report it.
- **†**: VigieVuln's report says it is incomplete (an unlocked project, an end-of-life system, a source it could not reach).

These are differences to look at, not verdicts on who is right. A tool that could not read an input is named as such, never counted as zero.

## By perimeter

| Perimeter | Proven | Inputs scanned | Components | Findings | Common | VigieVuln only | Absent: noted | one reference | several | Since previous run |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Java · Maven | yes | 3/3 (2†) | 1552 | 618 | 464 | 154 | 0 | 0 | 0 | unchanged |
| Java/JVM · Gradle (locked and unlocked) | yes | 2/2 (1†) | 235 | 191 | 7 | 0 | 0 | 0 | 0 | unchanged |
| JavaScript · npm (package-lock) | yes | 4/4 (1†) | 5635 | 1537 | 1330 | 207 | 0 | 4 | 0 | unchanged |
| JavaScript · Yarn | yes | 2/2 (1†) | 2238 | 782 | 750 | 32 | 0 | 13 | 0 | unchanged |
| JavaScript · pnpm | yes | 2/2 (1†) | 1868 | 480 | 330 | 150 | 0 | 0 | 0 | unchanged |
| PHP · Composer | yes | 2/2 (1†) | 1717 | 376 | 343 | 33 | 0 | 1 | 0 | unchanged |
| Python · PyPI (Poetry, Pipenv, uv, requirements) | yes | 4/4 (3†) | 614 | 559 | 541 | 18 | 0 | 66 | 0 | unchanged |
| C# / F# / VB · NuGet | yes | 3/3 (2†) | 96 | 7 | 4 | 0 | 0 | 0 | 0 | unchanged |
| Go modules | yes | 3/3 (1†) | 1810 | 441 | 412 | 29 | 0 | 0 | 0 | unchanged |
| Ruby · Bundler | yes | 2/2 | 2225 | 754 | 725 | 29 | 0 | 0 | 0 | unchanged |
| Rust · Cargo | yes | 2/2 (1†) | 135 | 5 | 5 | 0 | 0 | 0 | 0 | unchanged |
| C/C++ · Conan / Meson wraps / git submodules | yes | 3/3 (3†) | 106 | 12 | 0 | 12 | 0 | 268 | 0 | unchanged |
| Native binaries / embedded Java archives in a tree or image | yes | 2/2 (1†) | 34 | 46 | 41 | 5 | 0 | 13 | 0 | −0 / +1 |
| WordPress | yes | 3/3 (3†) | 5027 | 1206 | 831 | 375 | 0 | 2 | 0 | unchanged |
| Drupal (including 7) | yes | 2/2 (2†) | 1418 | 243 | 212 | 31 | 0 | 0 | 0 | unchanged |
| Symfony | yes | 3/3 (1†) | 1267 | 395 | 358 | 37 | 0 | 3 | 0 | unchanged |
| Laravel | yes | 4/4 (2†) | 1634 | 313 | 221 | 92 | 0 | 1 | 0 | unchanged |
| PrestaShop | yes | 2/2 (2†) | 6793 | 3168 | 2468 | 693 | 7639 | 27 | 1 | unchanged |
| TYPO3 | yes | 2/2 (2†) | 356 | 148 | 60 | 88 | 0 | 0 | 0 | unchanged |
| SPIP | yes | 2/2 (2†) | 3773 | 4856 | 4826 | 17 | 9149 | 144 | 0 | unchanged |
| Joomla | yes | 2/2 (2†) | 2482 | 406 | 183 | 223 | 0 | 0 | 0 | unchanged |
| Magento (Adobe Commerce) | yes | 2/2 (2†) | 2046 | 621 | 365 | 256 | 0 | 2 | 0 | no earlier run at these pins |
| Ghost | yes | 2/2 (2†) | 5008 | 899 | 651 | 248 | 4 | 182 | 0 | unchanged |
| Redmine | yes | 2/2 | 280 | 79 | 69 | 10 | 0 | 0 | 0 | unchanged |
| Debian images | yes | 2/2 | 1562 | 561 | 557 | 0 | 0 | 0 | 0 | unchanged |
| Ubuntu images | yes | 2/2 | 1626 | 461 | 445 | 3 | 0 | 6 | 0 | unchanged |
| Alpine images (maintained and end-of-life) | yes | 2/2 (1†) | 63 | 57 | 57 | 0 | 72 | 18 | 0 | unchanged |
| AlmaLinux / Rocky Linux images | yes | 2/2 | 930 | 739 | 739 | 0 | 0 | 207 | 1 | unchanged |
| RHEL family images (UBI, CentOS Linux, Oracle Linux) | yes | 2/2 | 464 | 613 | 613 | 0 | 1 | 187 | 0 | unchanged |
| SUSE / openSUSE / Mageia / openEuler images | yes | 2/2 | 1328 | 133 | 84 | 48 | 0 | 0 | 0 | unchanged |
| Azure Linux / CBL-Mariner images | yes | 2/2 | 870 | 164 | 120 | 44 | 0 | 1 | 2 | unchanged |
| Wolfi / Chainguard OS images | yes | 2/2 | 93 | 126 | 126 | 0 | 0 | 201 | 0 | unchanged |
| Distroless images | yes | 3/3 (1†) | 577 | 118 | 109 | 0 | 0 | 76 | 32 | unchanged |
| Images carrying interpreters, servers and databases outside the package manager (official language and service images) | yes | 3/3 (2†) | 1171 | 667 | 663 | 4 | 6 | 218 | 0 | unchanged |
| Images declared in a project (Dockerfile, Compose, Kubernetes manifests) | yes | 2/2 (1†) | 2536 | 854 | 367 | 487 | 0 | 7 | 0 | unchanged |
| VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI) | **no**: ubuntu-minimal-qcow2: scan failed (failed); ubuntu-server-qcow2-old: scan failed (failed) | 0/2 | — | — | — | — | — | — | — | no earlier run at these pins |
| Windows images: identity, installed software, security updates | yes | 3/3 (1†) | 24 | 4967 | — | — | — | — | — | unchanged |
| Android system images | **no**: no input | 0/0 | — | — | — | — | — | — | — | no earlier run at these pins |
| Publisher SBOMs and collected inventories | yes | 2/2 (2†) | 274 | 192 | 166 | 26 | 0 | 274 | 90 | no earlier run at these pins |

37 of 39 rows proven.

## By project

One line per input, under each row of the perimeter it proves. The four columns after the components are what each tool reported on that input.

| Project | Pinned at | Components | VigieVuln | Trivy | Grype | OSV-Scanner | Common | VigieVuln only | Absent: noted | one reference | several |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Java · Maven** | | | | | | | | | | | |
| webgoat | WebGoat/WebGoat @ 3fd66ee9d94a | 203 | 219 | failed | 55 | 193 | 193 | 26 | 0 | 0 | 0 |
| maven-private-parent | WebGoat/WebGoat @ 3fd66ee9d94a | 3 | 2† | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 |
| nacos | alibaba/nacos @ 38faeea58dfc | 1346 | 397† | failed | 79 | 269 | 269 | 128 | 0 | 0 | 0 |
| **Java/JVM · Gradle (locked and unlocked)** | | | | | | | | | | | |
| traccar-unlocked | traccar/traccar @ 3ba077b00024 | 232 | 184† | not supported | not supported | not supported | — | — | — | — | — |
| gradle-locked | gradle/gradle @ 415adb9e06a5 | 3 | 7 | 7 | 7 | 7 | 7 | 0 | 0 | 0 | 0 |
| **JavaScript · npm (package-lock)** | | | | | | | | | | | |
| nodegoat | OWASP/NodeGoat @ c5cb68a7084e | 1091 | 380 | 106 | 104 | 363 | 363 | 17 | 0 | 3 | 0 |
| matomo | matomo-org/matomo @ f073b69fd6e1 | 1716 | 376 | 74 | 67 | 337 | 343 | 33 | 0 | 1 | 0 |
| prometheus | prometheus/prometheus @ c08d76b363f0 | 1482 | 384 | 169 | 175 | 355 | 355 | 29 | 0 | 0 | 0 |
| nacos | alibaba/nacos @ 38faeea58dfc | 1346 | 397† | failed | 79 | 269 | 269 | 128 | 0 | 0 | 0 |
| **JavaScript · Yarn** | | | | | | | | | | | |
| mastodon | mastodon/mastodon @ 03b0f3ac83ed | 1922 | 590 | 562 | 458 | 533 | 562 | 28 | 0 | 0 | 0 |
| defectdojo | DefectDojo/django-DefectDojo @ d1e69f735f6c | 316 | 192† | 168 | 170 | 200 | 188 | 4 | 0 | 13 | 0 |
| **JavaScript · pnpm** | | | | | | | | | | | |
| vite | vitejs/vite @ 566d4c7bb51c | 1075 | 280† | nothing read | 114 | 263 | 263 | 17 | 0 | 0 | 0 |
| svelte-pnpm-fixed | sveltejs/vite-plugin-svelte @ cf1ef58ff0fd | 793 | 200 | 67 | 44 | nothing read | 67 | 133 | 0 | 0 | 0 |
| **PHP · Composer** | | | | | | | | | | | |
| matomo | matomo-org/matomo @ f073b69fd6e1 | 1716 | 376 | 74 | 67 | 337 | 343 | 33 | 0 | 1 | 0 |
| laravel | laravel/laravel @ acd0f29ac769 | 1 | 0† | nothing read | nothing read | nothing read | — | — | — | — | — |
| **Python · PyPI (Poetry, Pipenv, uv, requirements)** | | | | | | | | | | | |
| poetry | python-poetry/poetry @ 6e61c8b25f03 | 99 | 145† | 130 | 140 | 141 | 141 | 4 | 0 | 2 | 0 |
| pipenv | pypa/pipenv @ afde9b4773b0 | 125 | 121† | 18 | 20 | 164 | 115 | 6 | 0 | 51 | 0 |
| uv | astral-sh/uv @ c91ee82a82f4 | 74 | 101 | 95 | 96 | 97 | 97 | 4 | 0 | 0 | 0 |
| defectdojo | DefectDojo/django-DefectDojo @ d1e69f735f6c | 316 | 192† | 168 | 170 | 200 | 188 | 4 | 0 | 13 | 0 |
| **C# / F# / VB · NuGet** | | | | | | | | | | | |
| jellyfin | jellyfin/jellyfin @ 93941f97281e | 77 | 4† | nothing read | 0 | 4 | 4 | 0 | 0 | 0 | 0 |
| sharex-nuget-fixed | ShareX/ShareX @ 2f22ca018deb | 4 | 3† | nothing read | nothing read | nothing read | — | — | — | — | — |
| ilspy-nuget-locked | icsharpcode/ILSpy @ cc0abfc2bc21 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Go modules** | | | | | | | | | | | |
| prometheus | prometheus/prometheus @ c08d76b363f0 | 1482 | 384 | 169 | 175 | 355 | 355 | 29 | 0 | 0 | 0 |
| gin-go-fixed | gin-gonic/gin @ ea03e1038450 | 27 | 53 | 51 | 53 | 53 | 53 | 0 | 0 | 0 | 0 |
| etcd-go-workspace | etcd-io/etcd @ df0962b32bcf | 301 | 4† | 4 | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| **Ruby · Bundler** | | | | | | | | | | | |
| mastodon | mastodon/mastodon @ 03b0f3ac83ed | 1922 | 590 | 562 | 458 | 533 | 562 | 28 | 0 | 0 | 0 |
| huginn-ruby-fixed | huginn/huginn @ e95438fe02e9 | 303 | 164 | 162 | 139 | 139 | 163 | 1 | 0 | 0 | 0 |
| **Rust · Cargo** | | | | | | | | | | | |
| fd-cargo-fixed | sharkdp/fd @ b19136871310 | 113 | 5 | 1 | 1 | 5 | 5 | 0 | 0 | 0 | 0 |
| regex-cargo-unlocked | rust-lang/regex @ 3d79fe92666a | 22 | 0† | nothing read | 0 | nothing read | 0 | 0 | 0 | 0 | 0 |
| **C/C++ · Conan / Meson wraps / git submodules** | | | | | | | | | | | |
| drogon-conan-unlocked | drogonframework/drogon @ 3b258b4c6769 | 8 | 0† | nothing read | 43 | nothing read | 0 | 0 | 0 | 43 | 0 |
| conan-tflite-locked | conan-io/examples2 @ 1cdfab695459 | 90 | 12† | 1 | 224 | 0 | 0 | 12 | 0 | 225 | 0 |
| glib-wraps-fixed | GNOME/glib @ 763cc3b23839 | 8 | 0† | nothing read | nothing read | nothing read | — | — | — | — | — |
| **Native binaries / embedded Java archives in a tree or image** | | | | | | | | | | | |
| jffi-committed-jars | jnr/jffi @ 9d665fe28fa5 | 5 | 1† | failed | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| cassandra-jars-fixed | apache/cassandra @ c4de752758c3 | 29 | 45 | 0 | 53 | nothing read | 40 | 5 | 0 | 13 | 0 |
| **WordPress** | | | | | | | | | | | |
| wordpress | WordPress/WordPress @ 50caeb6e61ad | 1548 | 391† | nothing read | nothing read | 211 | 211 | 180 | 0 | 0 | 0 |
| cms-wordpress-714 | WordPress/WordPress @ db96f5eaa77a | 1770 | 381† | nothing read | 1 | 318 | 318 | 63 | 0 | 1 | 0 |
| cms-wordpress-671 | WordPress/WordPress @ bb644a4ddf34 | 1709 | 434† | nothing read | 1 | 302 | 302 | 132 | 0 | 1 | 0 |
| **Drupal (including 7)** | | | | | | | | | | | |
| cms-drupal-11412 | drupal/drupal @ aa556ff13046 | 1283 | 243† | 41 | 179 | 195 | 212 | 31 | 0 | 0 | 0 |
| cms-drupal7-7101 | drupal/drupal @ 9b6d1490829f | 135 | 0† | nothing read | nothing read | nothing read | — | — | — | — | — |
| **Symfony** | | | | | | | | | | | |
| cms-symfony-demo | symfony/demo @ fc100d409a4e | 155 | 58 | 54 | 12 | 11 | 54 | 4 | 0 | 1 | 0 |
| cms-symfony-wallabag | wallabag/wallabag @ 89db5690a0df | 1110 | 337 | 113 | 91 | 281 | 304 | 33 | 0 | 2 | 0 |
| cms-symfony-sylius-unlocked | Sylius/Sylius @ 9336bb771261 | 2 | 0† | nothing read | nothing read | nothing read | — | — | — | — | — |
| **Laravel** | | | | | | | | | | | |
| laravel | laravel/laravel @ acd0f29ac769 | 1 | 0† | nothing read | nothing read | nothing read | — | — | — | — | — |
| cms-laravel-skeleton | laravel/laravel @ a255d7688770 | 1 | 0† | nothing read | nothing read | nothing read | — | — | — | — | — |
| cms-laravel-bookstack | BookStackApp/BookStack @ bf680915b6db | 829 | 84 | 27 | 22 | 43 | 48 | 36 | 0 | 0 | 0 |
| cms-laravel-bookstack-old | BookStackApp/BookStack @ 268e35343160 | 803 | 229 | 107 | 101 | 165 | 173 | 56 | 0 | 1 | 0 |
| **PrestaShop** | | | | | | | | | | | |
| cms-prestashop-921 | PrestaShop/PrestaShop @ 384f714c3fc1 | 2255 | 529† | 309 | 266 | 408 | 453 | 76 | 0 | 2 | 1 |
| cms-prestashop-821-image | prestashop/prestashop @ sha256:8502e0c92a6d | 4538 | 2639† | 9698 | 2018 | failed | 2015 | 617 | 7639 | 25 | 0 |
| **TYPO3** | | | | | | | | | | | |
| cms-typo3-13439 | TYPO3/typo3 @ 080493d0a2ab | 180 | 25† | 6 | 0 | 0 | 6 | 19 | 0 | 0 | 0 |
| cms-typo3-1342 | TYPO3/typo3 @ 33350b167fe9 | 176 | 123† | 43 | 35 | 46 | 54 | 69 | 0 | 0 | 0 |
| **SPIP** | | | | | | | | | | | |
| cms-spip-4429-image | ipeos/spip @ sha256:30aa06c5fd3a | 1805 | 1334† | 1420 | 1345 | 1333 | 1329 | 1 | 0 | 29 | 0 |
| cms-spip-434-image | ipeos/spip @ sha256:90f1cd034037 | 1968 | 3522† | 12722 | 3611 | failed | 3497 | 16 | 9149 | 115 | 0 |
| **Joomla** | | | | | | | | | | | |
| cms-joomla-620 | joomla/joomla-cms @ d7b2268f9184 | 1258 | 158† | 16 | 11 | 38 | 43 | 115 | 0 | 0 | 0 |
| cms-joomla-522 | joomla/joomla-cms @ ebb9e1292ad9 | 1224 | 248† | 48 | 46 | 138 | 140 | 108 | 0 | 0 | 0 |
| **Magento (Adobe Commerce)** | | | | | | | | | | | |
| cms-magento-2410-alpha | magento/magento2 @ 929d88025af6 | 1036 | 311† | 57 | 140 | 171 | 181 | 130 | 0 | 2 | 0 |
| cms-magento-247p3 | magento/magento2 @ ccc675d091d1 | 1010 | 310† | 52 | 138 | 179 | 184 | 126 | 0 | 0 | 0 |
| **Ghost** | | | | | | | | | | | |
| cms-ghost-workspace | TryGhost/Ghost @ 273faf0d3468 | 2716 | 139† | 23 | 0 | 32 | 32 | 107 | 0 | 0 | 0 |
| cms-ghost-5100-image | library/ghost @ sha256:c00e07514586 | 2292 | 760† | 619 | 544 | 152 | 619 | 141 | 4 | 182 | 0 |
| **Redmine** | | | | | | | | | | | |
| cms-redmine-703 | redmine/redmine @ 2600f7fb584b | 109 | 38 | 0 | 0 | 34 | 34 | 4 | 0 | 0 | 0 |
| cms-redmine-601 | redmine/redmine @ feeadfcf266c | 171 | 41 | 0 | 0 | 35 | 35 | 6 | 0 | 0 | 0 |
| **Debian images** | | | | | | | | | | | |
| debian | library/debian:bookworm-slim @ sha256:311f7a192fd9 | 781 | 247 | 258 | 242 | 243 | 247 | 0 | 0 | 0 | 0 |
| debian-old | library/debian:bookworm-20251117-slim @ sha256:72ceb30c8c49 | 781 | 314 | 326 | 305 | 310 | 310 | 0 | 0 | 0 | 0 |
| **Ubuntu images** | | | | | | | | | | | |
| ubuntu | library/ubuntu:24.04 @ sha256:b7521181b30c | 813 | 103 | 70 | 92 | 103 | 102 | 1 | 0 | 3 | 0 |
| ubuntu-old | library/ubuntu:noble-20251013 @ sha256:4fdf0125919d | 813 | 358 | 273 | 295 | 350 | 343 | 2 | 0 | 3 | 0 |
| **Alpine images (maintained and end-of-life)** | | | | | | | | | | | |
| alpine | library/alpine:3.22 @ sha256:9db293488671 | 33 | 28 | 28 | 35 | 28 | 28 | 0 | 3 | 4 | 0 |
| alpine-eol | library/alpine:3.16.0 @ sha256:4ff3ca912757 | 30 | 29† | 29 | 112 | 29 | 29 | 0 | 69 | 14 | 0 |
| **AlmaLinux / Rocky Linux images** | | | | | | | | | | | |
| alma-old | library/almalinux:9.6-minimal @ sha256:3fa1eb28800d | 362 | 477 | 317 | 476 | 318 | 477 | 0 | 0 | 0 | 0 |
| rocky-current | library/rockylinux:9.9.20261112-minimal @ sha256:3f8f354df146 | 568 | 262 | 82 | 272 | 288 | 262 | 0 | 0 | 207 | 1 |
| **RHEL family images (UBI, CentOS Linux, Oracle Linux)** | | | | | | | | | | | |
| ubi | ubi9/ubi-minimal:9.6 @ sha256:d1bad2a2790e | 372 | 482 | 477 | 481 | 583 | 482 | 0 | 1 | 173 | 0 |
| ubi-micro-old | ubi9/ubi-micro:9.5 @ sha256:84bb350a205a | 92 | 131 | 125 | 131 | 136 | 131 | 0 | 0 | 14 | 0 |
| **SUSE / openSUSE / Mageia / openEuler images** | | | | | | | | | | | |
| suse-current | opensuse/leap:16.0.6.463 @ sha256:ab407380a1b2 | 637 | 125 | 8 | 0 | 81 | 81 | 43 | 0 | 0 | 0 |
| suse-fixed | opensuse/leap:15.5 @ sha256:645dd57d9ff9 | 691 | 8 | 8 | 0 | 3 | 3 | 5 | 0 | 0 | 0 |
| **Azure Linux / CBL-Mariner images** | | | | | | | | | | | |
| azure-current | azurelinux/base/core:3.0.20261105 @ sha256:3e49d0063ea8 | 444 | 118 | 87 | 85 | 0 | 87 | 31 | 0 | 0 | 0 |
| mariner-old | cbl-mariner/base/core:2.0.20251106 @ sha256:f0c35fa5a3a3 | 426 | 46 | 36 | 30 | 0 | 33 | 13 | 0 | 1 | 2 |
| **Wolfi / Chainguard OS images** | | | | | | | | | | | |
| wolfi-fixed | chainguard/wolfi-base:latest @ sha256:543e5fb8e4e3 | 42 | 126 | 126 | 313 | 133 | 126 | 0 | 0 | 194 | 0 |
| wolfi-current | chainguard/wolfi-base:latest @ sha256:b2263385f8ed | 51 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 7 | 0 |
| **Distroless images** | | | | | | | | | | | |
| distroless | distroless/base-debian12:nonroot @ sha256:5883c320d81f | 286 | 58 | 58 | 54 | 58 | 54 | 0 | 0 | 0 | 0 |
| distroless-old | distroless/base-debian11:nonroot @ sha256:544a3716c208 | 285 | 60† | 168 | 87 | 60 | 55 | 0 | 0 | 76 | 32 |
| distroless-november | distroless/static-debian13:nonroot @ sha256:336e53e9941f | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Images carrying interpreters, servers and databases outside the package manager (official language and service images)** | | | | | | | | | | | |
| node-old | library/node:22.14.0-alpine3.21 @ sha256:01393fe5a514 | 238 | 191† | 187 | 235 | 103 | 187 | 4 | 3 | 46 | 0 |
| python-current | library/python:3.14.10-slim-bookworm @ sha256:59f6892d5620 | 893 | 284 | 302 | 288 | 280 | 284 | 0 | 0 | 18 | 0 |
| redis-old | library/redis:7.2.5-alpine @ sha256:015185fd6580 | 40 | 192† | 192 | 87 | 192 | 192 | 0 | 3 | 154 | 0 |
| **Images declared in a project (Dockerfile, Compose, Kubernetes manifests)** | | | | | | | | | | | |
| compose-unlocked | docker/awesome-compose @ 30f4b7f6a6c3 | 264 | 219† | 4 | 4 | 8 | 4 | 215 | 0 | 4 | 0 |
| nodegoat-project-images | OWASP/NodeGoat @ c5cb68a7084e | 2272 | 635 | 106 | 104 | 363 | 363 | 272 | 0 | 3 | 0 |
| **VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI)** | | | | | | | | | | | |
| ubuntu-minimal-qcow2 | ubuntu-24.04-minimal-cloudimg-amd64.img @ sha256:406630c08b5e | — | failed | not supported | not supported | not supported | — | — | — | — | — |
| ubuntu-server-qcow2-old | ubuntu-24.04-server-cloudimg-amd64.img @ sha256:02dc186dc491 | — | failed | not supported | not supported | not supported | — | — | — | — | — |
| **Windows images: identity, installed software, security updates** | | | | | | | | | | | |
| nano-current | windows/nanoserver:ltsc2025 @ sha256:5e25ac4f0c26 | 1 | 0 | not supported | not supported | not supported | — | — | — | — | — |
| nano-old | windows/nanoserver:1809-KB5034127 @ sha256:ca5bd90a3143 | 1 | 4967† | not supported | not supported | not supported | — | — | — | — | — |
| servercore | windows/servercore:ltsc2022 @ sha256:0b20e2a69f65 | 22 | 0 | not supported | not supported | not supported | — | — | — | — | — |
| **Android system images** | | | | | | | | | | | |
| no input | | | | | | | | | | | |
| **Publisher SBOMs and collected inventories** | | | | | | | | | | | |
| caddy-sbom-old | caddy&#95;2.10.2&#95;linux&#95;amd64.sbom @ sha256:66bfdeab5f59 | 125 | 170† | 158 | 168 | 239 | 144 | 26 | 0 | 110 | 84 |
| caddy-sbom-current | caddy&#95;2.11.9&#95;linux&#95;amd64.sbom @ sha256:80129d57b23e | 149 | 22† | 19 | 22 | 184 | 22 | 0 | 0 | 164 | 6 |

## Reproducing these figures

The inputs are public and pinned (a commit, an image digest or a file checksum, in `tools/bench/corpus.json` and `tools/bench/corpus.d/`); the reference tools are pinned by version and checksum. Every scan runs in a container, see `tools/bench/README.md`.

```sh
npm run bench                                          # every input, every tool
node tools/bench/run.js --reuse --inputs webgoat,alpine  # the lines of these inputs
node tools/bench/run.js --report RUN_ID --renormalize    # recompute a run from its kept raw outputs, without scanning
```

A run keeps the raw output of each tool for each input, and `comparison.json` lists every difference counted here with its component, version, identifier and the tools that report it. Advisory databases move every day: a later run at the same pins can count more findings for every tool.
