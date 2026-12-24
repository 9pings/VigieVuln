# Bench summary

Run 2026-12-15T09-57-59-554Z-538531 (2026-12-14), VigieVuln at commit `870c80af70b8`.
Tools: vigievuln 1.5.0, trivy 0.76.2, grype 0.122.1, osv-scanner 2.7.1. Isolation: containers (vigievuln-bench:c75abbd0c2b9f9c7).
Rescanned on 2026-12-15 at commit `4bbaac93da76`: 132 scans (VigieVuln on 66 inputs), the ones the changes since concern; the other scans are those of run 2026-12-14T16-26-35-697Z-2502601.
Rescanned on 2026-12-15 at commit `b51c9099fb31`: 8 scans (VigieVuln on 4 inputs), the ones the changes since concern; the other scans are those of run 2026-12-15T08-56-34-509Z-423978.
Inputs: 87 of the 87 in the corpus. Lane shown: `recommended`; the other lanes are in the run's report.md.

> **Note (2026-12-24).** These figures are VigieVuln 1.5.0's. Since 1.6.0 an image or system report counts one finding per
> CVE and source package, the platforms of one image once, and sets aside, still listed, the older kernels and the CVEs a
> distribution dismisses (`--include-minor` counts the latter): its headline is lower than the bench's per-package
> counts, and a 1.6 run states those findings under [set aside by VigieVuln](#set-aside-by-vigievuln). The 2026-12-24
> runs covered one input per row and do not replace this summary.

**On 87 inputs covering 39 rows of the perimeter:**

- Of the **13,643 findings at least two of the reference tools agree on** (on the 70 inputs that two references or more read), VigieVuln **misses 0**.
- It reports 13,006 of them (95.3%), sets [636](#set-aside-by-vigievuln) aside with a reason its report states, and does not report [1](#reviewed-references-wrong) that a review of the publisher's own data shows the references report wrongly.
- It reports **3,521 findings that no reference reports** on the same input ([one tool alone](#reported-by-one-tool-alone)), and 27,132 on the 14 inputs that no reference could read.

| | VigieVuln | Trivy | Grype | OSV-Scanner |
| --- | ---: | ---: | ---: | ---: |
| Findings reported, on the inputs each tool read | 47,923 | 30,132 | 14,528 | 16,716 |
| Inputs read, of 87 | 87 | 63 | 72 | 69 |
| Of these findings, [set aside by VigieVuln](#set-aside-by-vigievuln) with a stated reason | — | 17,313 | 469 | 770 |

## By row of the perimeter

| Perimeter | Inputs | Agreed by two references or more: VigieVuln reports | Missed | VigieVuln | Trivy | Grype | OSV-Scanner | VigieVuln only |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Java · Maven | 3 | 100% (136 of 136) | 0 | 618 | failed | 136 | 464 | 154 |
| Java/JVM · Gradle (locked and unlocked) | 2 (1 measured) | 100% (7 of 7) | 0 | 196 | 7 (1 of 2 inputs) | 7 (1 of 2 inputs) | 7 (1 of 2 inputs) | 0 |
| JavaScript · npm (package-lock) | 4 | 100% (425 of 425) | 0 | 1,537 | 349 (3 of 4 inputs) | 425 | 1,324 | 207 |
| JavaScript · Yarn | 2 | 100% (702 of 702) | 0 | 783 | 730 | 628 | 733 | 33 |
| JavaScript · pnpm | 2 | 100% (158 of 158) | 0 | 481 | 67 (1 of 2 inputs) | 158 | 263 (1 of 2 inputs) | 151 |
| PHP · Composer | 2 (1 measured) | 100% (67 of 67) | 0 | 376 | 74 (1 of 2 inputs) | 67 (1 of 2 inputs) | 337 (1 of 2 inputs) | 33 |
| Python · PyPI (Poetry, Pipenv, uv, requirements) | 4 | 87.6% (369 of 421, 52 set aside) | 0 | 506 | 411 | 426 | 602 | 19 |
| C# / F# / VB · NuGet | 3 (2 measured) | none agreed | 0 | 7 | 0 (1 of 3 inputs) | 0 (2 of 3 inputs) | 4 (2 of 3 inputs) | 0 |
| Go modules | 3 | 100% (232 of 232) | 0 | 441 | 224 | 232 | 412 | 29 |
| Ruby · Bundler | 2 | 100% (672 of 672) | 0 | 754 | 724 | 597 | 672 | 29 |
| Rust · Cargo | 2 (1 measured) | 100% (1 of 1) | 0 | 5 | 1 (1 of 2 inputs) | 1 | 5 (1 of 2 inputs) | 0 |
| C/C++ · Conan / Meson wraps / git submodules | 3 (1 measured) | none agreed | 0 | 375 | 1 (1 of 3 inputs) | 267 (2 of 3 inputs) | 0 (1 of 3 inputs) | 110 |
| Native binaries / embedded Java archives in a tree or image | 2 | none agreed | 0 | 46 | 0 | 54 | 0 (1 of 2 inputs) | 5 |
| WordPress | 3 (2 measured) | none agreed | 0 | 1,164 | nothing read | 2 (2 of 3 inputs) | 831 | 333 |
| Drupal (including 7) | 2 (1 measured) | 86.5% (155 of 179, 24 set aside) | 0 | 206 | 41 (1 of 2 inputs) | 179 (1 of 2 inputs) | 195 (1 of 2 inputs) | 31 |
| Symfony | 3 (2 measured) | 100% (102 of 102) | 0 | 398 | 167 (2 of 3 inputs) | 103 (2 of 3 inputs) | 292 (2 of 3 inputs) | 40 |
| Laravel | 4 (2 measured) | 100% (122 of 122) | 0 | 316 | 134 (2 of 4 inputs) | 123 (2 of 4 inputs) | 208 (2 of 4 inputs) | 95 |
| PrestaShop | 2 | 94.6% (2,152 of 2,273, 121 set aside) | 0 | 3,082 | 9,977 | 2,284 | 2,317 | 747 |
| TYPO3 | 2 | 100% (35 of 35) | 0 | 168 | 49 | 35 | 46 | 108 |
| SPIP | 2 | 100% (4,815 of 4,815) | 0 | 5,035 | 13,965 | 4,957 | 4,845 | 117 |
| Joomla | 2 | 100% (57 of 57) | 0 | 408 | 64 | 57 | 176 | 225 |
| Magento (Adobe Commerce) | 2 | 34.0% (94 of 276, 182 set aside) | 0 | 301 | 109 | 278 | 350 | 176 |
| Ghost | 2 | 80.0% (514 of 642, 128 set aside) | 0 | 814 | 642 | 544 | 184 | 266 |
| Redmine | 2 | none agreed | 0 | 79 | 0 | 0 | 69 | 10 |
| Debian images | 2 | 100% (549 of 549) | 0 | 557 | 549 | 547 | 549 | 0 |
| Ubuntu images | 2 | 100% (385 of 385) | 0 | 389 | 343 | 387 | 441 | 4 |
| Alpine images (maintained and end-of-life) | 2 | 100% (57 of 57) | 0 | 57 | 57 | 147 | 57 | 0 |
| AlmaLinux / Rocky Linux images | 2 | 99.7% (407 of 408) | 0 | 739 | 399 | 748 | 606 | 0 |
| RHEL family images (UBI, CentOS Linux, Oracle Linux) | 2 | 99.8% (613 of 614, 1 set aside) | 0 | 613 | 602 | 612 | 719 | 0 |
| SUSE / openSUSE / Mageia / openEuler images | 2 | none agreed | 0 | 132 | 0 | 0 | 84 | 48 |
| Azure Linux / CBL-Mariner images | 2 | 100% (115 of 115) | 0 | 281 | 123 | 115 | 0 | 158 |
| Wolfi / Chainguard OS images | 2 | 100% (126 of 126) | 0 | 126 | 126 | 312 | 140 | 0 |
| Distroless images | 3 | 100% (141 of 141) | 0 | 152 | 217 | 141 | 109 | 0 |
| Images carrying interpreters, servers and databases outside the package manager (official language and service images) | 3 | 80.5% (530 of 658, 128 set aside) | 0 | 645 | 666 | 610 | 575 | 37 |
| Images declared in a project (Dockerfile, Compose, Kubernetes manifests) | 2 | 100% (108 of 108) | 0 | 946 | 110 | 108 | 371 | 579 |
| VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI) | 2 | — | — | 21,000 | not supported | not supported | not supported | — |
| Windows images: identity, installed software, security updates | 3 | — | — | 4,967 | not supported | not supported | not supported | — |
| Android system images | 2 | — | — | 973 | not supported | not supported | not supported | — |
| Publisher SBOMs and collected inventories | 2 | 100% (183 of 183) | 0 | 190 | 177 | 190 | 423 | 0 |

### Reading the figures

- **A finding** is a component, its version and a vulnerability identifier, after reconciling the names the tools give to the same advisory.
  An erratum or a tracker's temporary entry (DLA, USN, RHSA, TEMP…) that names its CVEs counts as those CVEs; one that does not is counted apart and is in none of these figures (VigieVuln 59, Trivy 283, OSV-Scanner 45).
- A tool **read** an input when its scan completed with at least one component inventoried.
- **Agreed by two references or more**: on an input that at least two references read (a *measured* input), a finding two of them or more report. The share is rounded down.
- **Missed**: agreed, and neither among VigieVuln's findings nor [set aside](#set-aside-by-vigievuln) by it with a stated reason.
- **VigieVuln, Trivy, Grype, OSV-Scanner**: the findings each tool reports on the inputs it read; "(1 of 2 inputs)" when it read only some of them. A tool that read none is named as such (failed, nothing read, not supported), never counted as zero.
- **VigieVuln only**: reported by VigieVuln and by none of the references that read the input.
- **—**: fewer than two references read the input, so nothing on it can be agreed on; under VigieVuln only, no reference read it.
- An input that belongs to several rows of the perimeter counts in each of them.

These are differences between tools, not verdicts on who is right.

## Missed by VigieVuln

None: VigieVuln reports, or sets aside with a stated reason, every finding two references or more agree on.

## Reviewed: the references are wrong

Each was looked up in the data of the publisher of the package; the verdict, its rationale and its evidence are in tools/bench/adjudication.json.

| Input | Component and version | Advisory | Reported by | Verdict | Why |
| --- | --- | --- | --- | --- | --- |
| rocky-current | libcap 2.48-10.el9&#95;7.1 | CVE-2026-4878 | Grype and OSV-Scanner | not-affected | The installed build is the fixed one. Red Hat's RHSA-2026:12441 fixes CVE-2026-4878 in BaseOS-9.7.0.Z.MAIN libcap-0:2.48-10.el9&#95;7.1 (RHSA-2026:19346 ships the same fix for 9.8 as 2.48-10.el9&#95;8.1); Rocky's RLSA-2026:12441 and RLSA-2026:19346 (Rocky Linux:9) both state fixed 0:2.48-10.el9&#95;7.1. Grype compares with the newest RHEL 9 fix only (el9&#95;8.1); OSV-Scanner matched Rocky Linux 10 records (RLSA-2026:12423, :19130) to a Rocky Linux 9 package. |

## Set aside by VigieVuln

A reference reports each of these findings; VigieVuln's report names the same advisory for the same component and version, and states why it does not count it as a finding: a status, and a reason when it gives one. They are not counted as missed. 17,714 in all, 636 of them agreed on by two references or more.

| What VigieVuln's report states | Findings | Agreed by two references or more | Reported by | Where |
| --- | ---: | ---: | --- | --- |
| The installed package supplies kernel development headers. A source-package kernel advisory alone does not identify vulnerable executable code in these headers. (status source-package-only) | 16,776 | 0 | Trivy 16,776 | cms-spip-434-image 9,143, cms-prestashop-821-image 7,633 |
| In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. (status not-read) | 474 | 379 | OSV-Scanner 453, Grype 379, Trivy 215 | cms-prestashop-921 143, cms-magento-2410-alpha 120, cms-magento-247p3 120, 2 more inputs |
| Go standard library advisory matched by version: the binary's own function table holds none of the functions or packages it names. (status not-reachable) | 256 | 256 | OSV-Scanner 256, Trivy 256, Grype 8 | cms-ghost-5100-image 128, redis-old 128 |
| Status unknown from alpine-tracker, debian-security-tracker-current-candidates; for example: The current tracker marks the source package unfixed. Debian 11 (bullseye) applicability after end of support is not established. | 107 | 0 | Grype 72, Trivy 35 | alpine-eol 69, distroless-old 35, node-old 3 |
| The erratum lists this CVE, but the distribution's own records do not state it for the installed release. (status not-for-release) | 60 | 0 | OSV-Scanner 60 | ubuntu-old 49, ubuntu 11 |
| Status not-affected from debian-security-tracker-current-candidates; for example: Source version 1.1.1w-0+deb11u1 is below the current tracker threshold 3.6.5-1. Debian 11 (bullseye) applicability after end of support is not established. Other releases marked not affected: bookworm. | 30 | 0 | Trivy 30 | distroless-old 30 |
| Status possible from alpine-tracker, redhat-oval; for example: Red Hat is investigating whether this package is affected. | 11 | 1 | Grype 10, OSV-Scanner 1, Trivy 1 | cms-ghost-5100-image 4, alpine 3, redis-old 3, 1 more input |

The 636 findings two references or more agree on:

| Input | Component and version | Advisory | Reported by | Status and reason VigieVuln states |
| --- | --- | --- | --- | --- |
| poetry | certifi 2020.6.20 | CVE-2026-144304 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2020.6.20 | CVE-2023-37920 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2020.6.20 | CVE-2022-23491 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | idna 2.10 | CVE-2024-3651 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | idna 2.10 | CVE-2026-45409 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | pywin32 227 | CVE-2021-32559 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.24.0 | CVE-2023-32681 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.24.0 | CVE-2024-35195 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.24.0 | CVE-2024-47081 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.24.0 | CVE-2026-25645 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2021-33503 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2023-43804 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2025-66418 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2025-66471 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2026-21441 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2026-44431 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2026-97689 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2023-45803 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2024-37891 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.25.10 | CVE-2025-50181 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2020.12.5 | CVE-2026-144304 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2020.12.5 | CVE-2023-37920 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2020.12.5 | CVE-2022-23491 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.25.1 | CVE-2023-32681 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.25.1 | CVE-2024-35195 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.25.1 | CVE-2024-47081 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | requests 2.25.1 | CVE-2026-25645 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2021-33503 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2023-43804 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2025-66418 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2025-66471 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2026-21441 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2026-44431 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2026-97687 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2026-97689 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2021-28363 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2023-45803 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2024-37891 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.3 | CVE-2025-50181 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2022.12.7 | CVE-2026-144304 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2022.12.7 | CVE-2023-37920 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | certifi 2022.12.7 | CVE-2024-39689 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2023-43804 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2025-66418 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2025-66471 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2026-21441 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2026-44431 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2026-97687 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2026-97689 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2023-45803 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2024-37891 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| poetry | urllib3 1.26.14 | CVE-2025-50181 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| ubi | popt 1.18-8.el9 | CVE-2026-18839 | Trivy and OSV-Scanner | possible: Red Hat is investigating whether this package is affected. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2026-9082 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2024-55637 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2024-55638 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2024-12393 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2024-45440 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2024-55634 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-13081 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-3057 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-31673 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-31674 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2026-6365 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2026-6366 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | GHSA-6ccv-8fgf-cjpw | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2024-55636 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-13080 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-13082 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-13083 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core 9.8.0 | CVE-2025-31675 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core-recommended 9.8.0 | CVE-2024-55637 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core-recommended 9.8.0 | CVE-2024-55638 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core-recommended 9.8.0 | CVE-2024-12393 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core-recommended 9.8.0 | CVE-2024-45440 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core-recommended 9.8.0 | CVE-2024-55634 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-drupal-11412 | drupal/core-recommended 9.8.0 | CVE-2024-55636 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2022-29248 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2022-31042 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2022-31090 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2022-31091 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-69246 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-55568 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-55767 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-59883 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-67339 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-67353 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-67354 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-67355 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/guzzle 7.3.0 | CVE-2026-69245 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/psr7 1.8.2 | CVE-2022-24775 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/psr7 1.8.2 | CVE-2023-29197 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/psr7 1.8.2 | CVE-2026-48998 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/psr7 1.8.2 | CVE-2026-49214 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/psr7 1.8.2 | CVE-2026-55766 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | guzzlehttp/psr7 1.8.2 | CVE-2026-59882 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | pear/archive&#95;tar 1.4.13 | CVE-2021-32610 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | phpoffice/phpspreadsheet 1.17.1 | CVE-2026-34084 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | phpoffice/phpspreadsheet 1.17.1 | CVE-2026-45034 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |
| cms-prestashop-921 | phpoffice/phpspreadsheet 1.17.1 | CVE-2024-45048 | Trivy, Grype and OSV-Scanner | not-read: In a test fixture directory: VigieVuln does not read its manifests as the project's dependencies and lists the directory among those it ignored. |

## Reported by one tool alone

Each of these findings is reported by one tool and by none of the other tools that read the same input: it is that tool's opinion alone. A reference's are outside the agreement measure; VigieVuln's are its "VigieVuln only" figures. Each is counted once, in the first column from the left that the run's data supports. The findings VigieVuln sets aside are in the section above, not here.

| Tool | Findings | From an erratum's list of CVEs | Withdrawn or disputed record | Component the others do not list at this version | No fix, under the status the tool states | Another tool lists the component and does not report it | Where most are |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| VigieVuln | 3,521 | 206 | 0 | 1,757 | 0 | 1,558 | cms-prestashop-821-image 683, nodegoat-project-images 364, compose-unlocked 215, 46 more inputs |
| Trivy | 53 | 0 | 0 | 8 | 11 (affected 11) | 34 | cms-prestashop-821-image 27, python-current 8, cms-spip-434-image 6, 7 more inputs |
| Grype | 342 | 0 | 0 | 102 | 74 (unknown 63, not-fixed 10, wont-fix 1) | 166 | wolfi-fixed 186, cms-spip-434-image 62, cms-ghost-5100-image 21, 19 more inputs |
| OSV-Scanner | 735 | 399 | 2 | 65 | 0 | 269 | rocky-current 198, ubi 173, caddy-sbom-current 163, 9 more inputs |

## By project

One line per input, under each row of the perimeter it belongs to, with the same columns.

| Project | Pinned at | Agreed by two references or more: VigieVuln reports | Missed | VigieVuln | Trivy | Grype | OSV-Scanner | VigieVuln only |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Java · Maven** | | | | | | | | |
| webgoat | WebGoat/WebGoat @ 3fd66ee9d94a | 100% (55 of 55) | 0 | 219 | failed | 55 | 193 | 26 |
| maven-private-parent | WebGoat/WebGoat @ 3fd66ee9d94a | 100% (2 of 2) | 0 | 2 | failed | 2 | 2 | 0 |
| nacos | alibaba/nacos @ 38faeea58dfc | 100% (79 of 79) | 0 | 397 | failed | 79 | 269 | 128 |
| **Java/JVM · Gradle (locked and unlocked)** | | | | | | | | |
| traccar-unlocked | traccar/traccar @ 3ba077b00024 | — | — | 189 | not supported | not supported | not supported | — |
| gradle-locked | gradle/gradle @ 415adb9e06a5 | 100% (7 of 7) | 0 | 7 | 7 | 7 | 7 | 0 |
| **JavaScript · npm (package-lock)** | | | | | | | | |
| nodegoat | OWASP/NodeGoat @ c5cb68a7084e | 100% (104 of 104) | 0 | 380 | 106 | 104 | 363 | 17 |
| matomo | matomo-org/matomo @ f073b69fd6e1 | 100% (67 of 67) | 0 | 376 | 74 | 67 | 337 | 33 |
| prometheus | prometheus/prometheus @ c08d76b363f0 | 100% (175 of 175) | 0 | 384 | 169 | 175 | 355 | 29 |
| nacos | alibaba/nacos @ 38faeea58dfc | 100% (79 of 79) | 0 | 397 | failed | 79 | 269 | 128 |
| **JavaScript · Yarn** | | | | | | | | |
| mastodon | mastodon/mastodon @ 03b0f3ac83ed | 100% (533 of 533) | 0 | 590 | 562 | 458 | 533 | 28 |
| defectdojo | DefectDojo/django-DefectDojo @ d1e69f735f6c | 100% (169 of 169) | 0 | 193 | 168 | 170 | 200 | 5 |
| **JavaScript · pnpm** | | | | | | | | |
| vite | vitejs/vite @ 566d4c7bb51c | 100% (114 of 114) | 0 | 281 | nothing read | 114 | 263 | 18 |
| svelte-pnpm-fixed | sveltejs/vite-plugin-svelte @ cf1ef58ff0fd | 100% (44 of 44) | 0 | 200 | 67 | 44 | nothing read | 133 |
| **PHP · Composer** | | | | | | | | |
| matomo | matomo-org/matomo @ f073b69fd6e1 | 100% (67 of 67) | 0 | 376 | 74 | 67 | 337 | 33 |
| laravel | laravel/laravel @ acd0f29ac769 | — | — | 0 | nothing read | nothing read | nothing read | — |
| **Python · PyPI (Poetry, Pipenv, uv, requirements)** | | | | | | | | |
| poetry | python-poetry/poetry @ 6e61c8b25f03 | 62.3% (86 of 138, 52 set aside) | 0 | 91 | 130 | 140 | 141 | 4 |
| pipenv | pypa/pipenv @ afde9b4773b0 | 100% (18 of 18) | 0 | 121 | 18 | 20 | 164 | 6 |
| uv | astral-sh/uv @ c91ee82a82f4 | 100% (96 of 96) | 0 | 101 | 95 | 96 | 97 | 4 |
| defectdojo | DefectDojo/django-DefectDojo @ d1e69f735f6c | 100% (169 of 169) | 0 | 193 | 168 | 170 | 200 | 5 |
| **C# / F# / VB · NuGet** | | | | | | | | |
| jellyfin | jellyfin/jellyfin @ 93941f97281e | none agreed | 0 | 4 | nothing read | 0 | 4 | 0 |
| sharex-nuget-fixed | ShareX/ShareX @ 2f22ca018deb | — | — | 3 | nothing read | nothing read | nothing read | — |
| ilspy-nuget-locked | icsharpcode/ILSpy @ cc0abfc2bc21 | none agreed | 0 | 0 | 0 | 0 | 0 | 0 |
| **Go modules** | | | | | | | | |
| prometheus | prometheus/prometheus @ c08d76b363f0 | 100% (175 of 175) | 0 | 384 | 169 | 175 | 355 | 29 |
| gin-go-fixed | gin-gonic/gin @ ea03e1038450 | 100% (53 of 53) | 0 | 53 | 51 | 53 | 53 | 0 |
| etcd-go-workspace | etcd-io/etcd @ df0962b32bcf | 100% (4 of 4) | 0 | 4 | 4 | 4 | 4 | 0 |
| **Ruby · Bundler** | | | | | | | | |
| mastodon | mastodon/mastodon @ 03b0f3ac83ed | 100% (533 of 533) | 0 | 590 | 562 | 458 | 533 | 28 |
| huginn-ruby-fixed | huginn/huginn @ e95438fe02e9 | 100% (139 of 139) | 0 | 164 | 162 | 139 | 139 | 1 |
| **Rust · Cargo** | | | | | | | | |
| fd-cargo-fixed | sharkdp/fd @ b19136871310 | 100% (1 of 1) | 0 | 5 | 1 | 1 | 5 | 0 |
| regex-cargo-unlocked | rust-lang/regex @ 3d79fe92666a | — | — | 0 | nothing read | 0 | nothing read | 0 |
| **C/C++ · Conan / Meson wraps / git submodules** | | | | | | | | |
| drogon-conan-unlocked | drogonframework/drogon @ 3b258b4c6769 | — | — | 70 | nothing read | 43 | nothing read | 27 |
| conan-tflite-locked | conan-io/examples2 @ 1cdfab695459 | none agreed | 0 | 305 | 1 | 224 | 0 | 83 |
| glib-wraps-fixed | GNOME/glib @ 763cc3b23839 | — | — | 0 | nothing read | nothing read | nothing read | — |
| **Native binaries / embedded Java archives in a tree or image** | | | | | | | | |
| jffi-committed-jars | jnr/jffi @ 9d665fe28fa5 | none agreed | 0 | 1 | 0 | 1 | 0 | 0 |
| cassandra-jars-fixed | apache/cassandra @ c4de752758c3 | none agreed | 0 | 45 | 0 | 53 | nothing read | 5 |
| **WordPress** | | | | | | | | |
| wordpress | WordPress/WordPress @ 50caeb6e61ad | — | — | 371 | nothing read | nothing read | 211 | 160 |
| cms-wordpress-714 | WordPress/WordPress @ db96f5eaa77a | none agreed | 0 | 379 | nothing read | 1 | 318 | 61 |
| cms-wordpress-671 | WordPress/WordPress @ bb644a4ddf34 | none agreed | 0 | 414 | nothing read | 1 | 302 | 112 |
| **Drupal (including 7)** | | | | | | | | |
| cms-drupal-11412 | drupal/drupal @ aa556ff13046 | 86.5% (155 of 179, 24 set aside) | 0 | 206 | 41 | 179 | 195 | 31 |
| cms-drupal7-7101 | drupal/drupal @ 9b6d1490829f | — | — | 0 | nothing read | nothing read | nothing read | — |
| **Symfony** | | | | | | | | |
| cms-symfony-demo | symfony/demo @ fc100d409a4e | 100% (11 of 11) | 0 | 58 | 54 | 12 | 11 | 4 |
| cms-symfony-wallabag | wallabag/wallabag @ 89db5690a0df | 100% (91 of 91) | 0 | 340 | 113 | 91 | 281 | 36 |
| cms-symfony-sylius-unlocked | Sylius/Sylius @ 9336bb771261 | — | — | 0 | nothing read | nothing read | nothing read | — |
| **Laravel** | | | | | | | | |
| laravel | laravel/laravel @ acd0f29ac769 | — | — | 0 | nothing read | nothing read | nothing read | — |
| cms-laravel-skeleton | laravel/laravel @ a255d7688770 | — | — | 0 | nothing read | nothing read | nothing read | — |
| cms-laravel-bookstack | BookStackApp/BookStack @ bf680915b6db | 100% (22 of 22) | 0 | 85 | 27 | 22 | 43 | 37 |
| cms-laravel-bookstack-old | BookStackApp/BookStack @ 268e35343160 | 100% (100 of 100) | 0 | 231 | 107 | 101 | 165 | 58 |
| **PrestaShop** | | | | | | | | |
| cms-prestashop-921 | PrestaShop/PrestaShop @ 384f714c3fc1 | 54.3% (144 of 265, 121 set aside) | 0 | 375 | 309 | 266 | 408 | 64 |
| cms-prestashop-821-image | prestashop/prestashop @ sha256:8502e0c92a6d | 100% (2,008 of 2,008) | 0 | 2,707 | 9,668 | 2,018 | 1,909 | 683 |
| **TYPO3** | | | | | | | | |
| cms-typo3-13439 | TYPO3/typo3 @ 080493d0a2ab | none agreed | 0 | 34 | 6 | 0 | 0 | 28 |
| cms-typo3-1342 | TYPO3/typo3 @ 33350b167fe9 | 100% (35 of 35) | 0 | 134 | 43 | 35 | 46 | 80 |
| **SPIP** | | | | | | | | |
| cms-spip-4429-image | ipeos/spip @ sha256:30aa06c5fd3a | 100% (1,318 of 1,318) | 0 | 1,408 | 1,319 | 1,346 | 1,336 | 58 |
| cms-spip-434-image | ipeos/spip @ sha256:90f1cd034037 | 100% (3,497 of 3,497) | 0 | 3,627 | 12,646 | 3,611 | 3,509 | 59 |
| **Joomla** | | | | | | | | |
| cms-joomla-620 | joomla/joomla-cms @ d7b2268f9184 | 100% (11 of 11) | 0 | 159 | 16 | 11 | 38 | 116 |
| cms-joomla-522 | joomla/joomla-cms @ ebb9e1292ad9 | 100% (46 of 46) | 0 | 249 | 48 | 46 | 138 | 109 |
| **Magento (Adobe Commerce)** | | | | | | | | |
| cms-magento-2410-alpha | magento/magento2 @ 929d88025af6 | 34.0% (47 of 138, 91 set aside) | 0 | 151 | 57 | 140 | 171 | 90 |
| cms-magento-247p3 | magento/magento2 @ ccc675d091d1 | 34.0% (47 of 138, 91 set aside) | 0 | 150 | 52 | 138 | 179 | 86 |
| **Ghost** | | | | | | | | |
| cms-ghost-workspace | TryGhost/Ghost @ 273faf0d3468 | 100% (23 of 23) | 0 | 140 | 23 | 0 | 32 | 108 |
| cms-ghost-5100-image | library/ghost @ sha256:c00e07514586 | 79.3% (491 of 619, 128 set aside) | 0 | 674 | 619 | 544 | 152 | 158 |
| **Redmine** | | | | | | | | |
| cms-redmine-703 | redmine/redmine @ 2600f7fb584b | none agreed | 0 | 38 | 0 | 0 | 34 | 4 |
| cms-redmine-601 | redmine/redmine @ feeadfcf266c | none agreed | 0 | 41 | 0 | 0 | 35 | 6 |
| **Debian images** | | | | | | | | |
| debian | library/debian:bookworm-slim @ sha256:311f7a192fd9 | 100% (243 of 243) | 0 | 247 | 243 | 242 | 243 | 0 |
| debian-old | library/debian:bookworm-20251117-slim @ sha256:72ceb30c8c49 | 100% (306 of 306) | 0 | 310 | 306 | 305 | 306 | 0 |
| **Ubuntu images** | | | | | | | | |
| ubuntu | library/ubuntu:24.04 @ sha256:b7521181b30c | 100% (91 of 91) | 0 | 93 | 70 | 92 | 103 | 2 |
| ubuntu-old | library/ubuntu:noble-20251013 @ sha256:4fdf0125919d | 100% (294 of 294) | 0 | 296 | 273 | 295 | 338 | 2 |
| **Alpine images (maintained and end-of-life)** | | | | | | | | |
| alpine | library/alpine:3.22 @ sha256:9db293488671 | 100% (28 of 28) | 0 | 28 | 28 | 35 | 28 | 0 |
| alpine-eol | library/alpine:3.16.0 @ sha256:4ff3ca912757 | 100% (29 of 29) | 0 | 29 | 29 | 112 | 29 | 0 |
| **AlmaLinux / Rocky Linux images** | | | | | | | | |
| alma-old | library/almalinux:9.6-minimal @ sha256:3fa1eb28800d | 100% (318 of 318) | 0 | 477 | 317 | 476 | 318 | 0 |
| rocky-current | library/rockylinux:9.9.20261112-minimal @ sha256:3f8f354df146 | 98.8% (89 of 90) | 0 | 262 | 82 | 272 | 288 | 0 |
| **RHEL family images (UBI, CentOS Linux, Oracle Linux)** | | | | | | | | |
| ubi | ubi9/ubi-minimal:9.6 @ sha256:d1bad2a2790e | 99.7% (482 of 483, 1 set aside) | 0 | 482 | 477 | 481 | 583 | 0 |
| ubi-micro-old | ubi9/ubi-micro:9.5 @ sha256:84bb350a205a | 100% (131 of 131) | 0 | 131 | 125 | 131 | 136 | 0 |
| **SUSE / openSUSE / Mageia / openEuler images** | | | | | | | | |
| suse-current | opensuse/leap:16.0.6.463 @ sha256:ab407380a1b2 | none agreed | 0 | 124 | 0 | 0 | 81 | 43 |
| suse-fixed | opensuse/leap:15.5 @ sha256:645dd57d9ff9 | none agreed | 0 | 8 | 0 | 0 | 3 | 5 |
| **Azure Linux / CBL-Mariner images** | | | | | | | | |
| azure-current | azurelinux/base/core:3.0.20261105 @ sha256:3e49d0063ea8 | 100% (85 of 85) | 0 | 227 | 87 | 85 | 0 | 140 |
| mariner-old | cbl-mariner/base/core:2.0.20251106 @ sha256:f0c35fa5a3a3 | 100% (30 of 30) | 0 | 54 | 36 | 30 | 0 | 18 |
| **Wolfi / Chainguard OS images** | | | | | | | | |
| wolfi-fixed | chainguard/wolfi-base:latest @ sha256:543e5fb8e4e3 | 100% (126 of 126) | 0 | 126 | 126 | 312 | 133 | 0 |
| wolfi-current | chainguard/wolfi-base:latest @ sha256:b2263385f8ed | none agreed | 0 | 0 | 0 | 0 | 7 | 0 |
| **Distroless images** | | | | | | | | |
| distroless | distroless/base-debian12:nonroot @ sha256:5883c320d81f | 100% (54 of 54) | 0 | 54 | 54 | 54 | 54 | 0 |
| distroless-old | distroless/base-debian11:nonroot @ sha256:544a3716c208 | 100% (87 of 87) | 0 | 98 | 163 | 87 | 55 | 0 |
| distroless-november | distroless/static-debian13:nonroot @ sha256:336e53e9941f | none agreed | 0 | 0 | 0 | 0 | 0 | 0 |
| **Images carrying interpreters, servers and databases outside the package manager (official language and service images)** | | | | | | | | |
| node-old | library/node:22.14.0-alpine3.21 @ sha256:01393fe5a514 | 100% (187 of 187) | 0 | 260 | 187 | 235 | 103 | 27 |
| python-current | library/python:3.14.10-slim-bookworm @ sha256:59f6892d5620 | 100% (279 of 279) | 0 | 302 | 287 | 288 | 280 | 8 |
| redis-old | library/redis:7.2.5-alpine @ sha256:015185fd6580 | 33.3% (64 of 192, 128 set aside) | 0 | 83 | 192 | 87 | 192 | 2 |
| **Images declared in a project (Dockerfile, Compose, Kubernetes manifests)** | | | | | | | | |
| compose-unlocked | docker/awesome-compose @ 30f4b7f6a6c3 | 100% (4 of 4) | 0 | 219 | 4 | 4 | 8 | 215 |
| nodegoat-project-images | OWASP/NodeGoat @ c5cb68a7084e | 100% (104 of 104) | 0 | 727 | 106 | 104 | 363 | 364 |
| **VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI)** | | | | | | | | |
| ubuntu-minimal-qcow2 | ubuntu-24.04-minimal-cloudimg-amd64.img @ sha256:406630c08b5e | — | — | 11,215 | not supported | not supported | not supported | — |
| debian-genericcloud-qcow2-old | debian-12-genericcloud-amd64-20251006-2257.qcow2 @ sha256:5743e30058c6 | — | — | 9,785 | not supported | not supported | not supported | — |
| **Windows images: identity, installed software, security updates** | | | | | | | | |
| nano-current | windows/nanoserver:ltsc2025 @ sha256:5e25ac4f0c26 | — | — | 0 | not supported | not supported | not supported | — |
| nano-old | windows/nanoserver:1809-KB5034127 @ sha256:ca5bd90a3143 | — | — | 4,967 | not supported | not supported | not supported | — |
| servercore | windows/servercore:ltsc2022 @ sha256:0b20e2a69f65 | — | — | 0 | not supported | not supported | not supported | — |
| **Android system images** | | | | | | | | |
| android-gsi14-old | aosp-arm64-ab-vanilla-14.0-20240509.img.xz @ sha256:dc6fc5a16f8d | — | — | 498 | not supported | not supported | not supported | — |
| android-gsi15 | aosp-arm64-ab-vanilla-15.0-20241108.img.xz @ sha256:ee3ac85c32a1 | — | — | 475 | not supported | not supported | not supported | — |
| **Publisher SBOMs and collected inventories** | | | | | | | | |
| caddy-sbom-old | caddy&#95;2.10.2&#95;linux&#95;amd64.sbom @ sha256:66bfdeab5f59 | 100% (161 of 161) | 0 | 168 | 158 | 168 | 239 | 0 |
| caddy-sbom-current | caddy&#95;2.11.9&#95;linux&#95;amd64.sbom @ sha256:80129d57b23e | 100% (22 of 22) | 0 | 22 | 19 | 22 | 184 | 0 |

## Reproducing these figures

The inputs are public and pinned (a commit, an image digest or a file checksum, in `tools/bench/corpus.json` and `tools/bench/corpus.d/`); the reference tools are pinned by version and checksum. Every scan runs in a container, see `tools/bench/README.md`.

```sh
npm run bench                                          # every input, every tool
node tools/bench/run.js --reuse --inputs webgoat,alpine  # the lines of these inputs
node tools/bench/run.js --report RUN_ID --renormalize    # recompute a run from its kept raw outputs, without scanning
```

A run keeps the raw output of each tool for each input, and `comparison.json` lists every difference counted here with its component, version, identifier and the tools that report it. Advisory databases move every day: a later run at the same pins can count more findings for every tool.

## Check: passed

The run is checked against the perimeter, the corpus's expectations and the previous run at the same pins, in every lane.

| Check | Holds | Detail |
| --- | :---: | --- |
| Every row of the perimeter is proven: enough of its inputs scanned to the end by VigieVuln with a non-empty inventory | yes | 39 of 39 rows |
| Every expectation the corpus states is met | yes | 71 inputs with expectations, 0 entries not met |
| No VigieVuln scan is worse than in the previous run at the same pins | yes | 0 scans worse |
| No finding is lost since the previous run at the same pins | yes | recommended: 0 lost (and 899 the current report accounts for: noted with a reason, test fixtures, errata folded into their CVEs), 472 gained on 81 inputs compared; offline: 0 lost (and 899 the current report accounts for: noted with a reason, test fixtures, errata folded into their CVEs), 931 gained on 81 inputs compared |
| Nothing every reference that read an input reports is absent from VigieVuln | yes | 146 inputs and lanes compared |
