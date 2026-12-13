# Bench summary

Run 2026-12-13T17-54-14-642Z-1509827 (2026-12-13), VigieVuln at commit `4ebc64f83997` with local changes.
Tools: vigievuln 1.4.4, trivy 0.76.2, grype 0.122.1, osv-scanner 2.7.1. Lane shown: `recommended`. Isolation: containers (vigievuln-bench:c75abbd0c2b9f9c7).
Inputs: 85 of the 85 in the corpus. Verdict: **fail** (100 reasons, see verdict.json).

A row is proven when enough of its inputs were scanned to the end by VigieVuln with a non-empty inventory. "Common" is reported by VigieVuln and at least one reference tool; "absent" by a reference and not by VigieVuln; "by all" by every reference that completed. These are differences to look at, not verdicts on who is right.

| Perimeter | Proven | Inputs scanned | Components | Findings | Common | VigieVuln only | Absent | …by all | Since previous run |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Java · Maven | yes | 3/3 (2 said incomplete) | 1552 | 618 | 464 | 154 | 0 | 0 | unchanged |
| Java/JVM · Gradle (locked and unlocked) | yes | 2/2 (1 said incomplete) | 235 | 191 | 7 | 0 | 0 | 0 | unchanged |
| JavaScript · npm (package-lock) | yes | 4/4 (1 said incomplete) | 5635 | 1537 | 1330 | 207 | 4 | 0 | unchanged |
| JavaScript · Yarn | yes | 2/2 (1 said incomplete) | 2238 | 782 | 750 | 32 | 13 | 0 | unchanged |
| JavaScript · pnpm | yes | 2/2 (1 said incomplete) | 1868 | 480 | 330 | 150 | 0 | 0 | unchanged |
| PHP · Composer | yes | 2/2 (1 said incomplete) | 1717 | 376 | 343 | 33 | 1 | 0 | unchanged |
| Python · PyPI (Poetry, Pipenv, uv, requirements) | yes | 4/4 (3 said incomplete) | 614 | 559 | 541 | 18 | 66 | 0 | unchanged |
| C# / F# / VB · NuGet | yes | 3/3 (2 said incomplete) | 96 | 7 | 4 | 0 | 0 | 0 | unchanged |
| Go modules | yes | 3/3 (1 said incomplete) | 1810 | 441 | 412 | 29 | 0 | 0 | unchanged |
| Ruby · Bundler | yes | 2/2 | 2225 | 754 | 725 | 29 | 0 | 0 | unchanged |
| Rust · Cargo | yes | 2/2 (1 said incomplete) | 135 | 5 | 5 | 0 | 0 | 0 | unchanged |
| C/C++ · Conan / Meson wraps / git submodules | yes | 3/3 (3 said incomplete) | 106 | 12 | 0 | 12 | 268 | 43 | unchanged |
| Native binaries / embedded Java archives in a tree or image | yes | 2/2 (1 said incomplete) | 34 | 46 | 41 | 5 | 13 | 0 | −0 / +1 |
| WordPress | yes | 3/3 (3 said incomplete) | 5027 | 1206 | 831 | 375 | 2 | 0 | unchanged |
| Drupal (including 7) | yes | 2/2 (2 said incomplete) | 1418 | 243 | 212 | 31 | 0 | 0 | unchanged |
| Symfony | yes | 3/3 (1 said incomplete) | 1267 | 395 | 358 | 37 | 3 | 0 | unchanged |
| Laravel | yes | 4/4 (2 said incomplete) | 1634 | 313 | 221 | 92 | 1 | 0 | unchanged |
| PrestaShop | yes | 2/2 (2 said incomplete) | 6793 | 3168 | 2468 | 693 | 7667 | 1 | unchanged |
| TYPO3 | yes | 2/2 (2 said incomplete) | 356 | 148 | 60 | 88 | 0 | 0 | unchanged |
| SPIP | yes | 2/2 (2 said incomplete) | 3773 | 4856 | 4826 | 17 | 9293 | 0 | unchanged |
| Joomla | yes | 2/2 (2 said incomplete) | 2482 | 406 | 183 | 223 | 0 | 0 | unchanged |
| Magento (Adobe Commerce) | yes | 2/2 (2 said incomplete) | 2046 | 621 | 365 | 256 | 2 | 0 | no earlier run at these pins |
| Ghost | yes | 2/2 (2 said incomplete) | 5008 | 899 | 651 | 248 | 186 | 0 | unchanged |
| Redmine | yes | 2/2 | 280 | 79 | 69 | 10 | 0 | 0 | unchanged |
| Debian images | yes | 2/2 | 1562 | 561 | 557 | 0 | 0 | 0 | unchanged |
| Ubuntu images | yes | 2/2 | 1626 | 461 | 445 | 3 | 6 | 0 | unchanged |
| Alpine images (maintained and end-of-life) | yes | 2/2 (1 said incomplete) | 63 | 57 | 57 | 0 | 90 | 0 | unchanged |
| AlmaLinux / Rocky Linux images | yes | 2/2 | 930 | 739 | 739 | 0 | 208 | 0 | unchanged |
| RHEL family images (UBI, CentOS Linux, Oracle Linux) | yes | 2/2 | 464 | 613 | 613 | 0 | 188 | 0 | unchanged |
| SUSE / openSUSE / Mageia / openEuler images | yes | 2/2 | 1328 | 133 | 84 | 48 | 0 | 0 | unchanged |
| Azure Linux / CBL-Mariner images | yes | 2/2 | 870 | 164 | 120 | 44 | 3 | 0 | unchanged |
| Wolfi / Chainguard OS images | yes | 2/2 | 93 | 126 | 126 | 0 | 201 | 0 | unchanged |
| Distroless images | yes | 3/3 (1 said incomplete) | 577 | 118 | 109 | 0 | 108 | 0 | unchanged |
| Images carrying interpreters, servers and databases outside the package manager (official language and service images) | yes | 3/3 (2 said incomplete) | 1171 | 667 | 663 | 4 | 224 | 0 | unchanged |
| Images declared in a project (Dockerfile, Compose, Kubernetes manifests) | yes | 2/2 (1 said incomplete) | 2536 | 854 | 367 | 487 | 7 | 0 | unchanged |
| VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI) | **no**: ubuntu-minimal-qcow2: scan failed (failed); ubuntu-server-qcow2-old: scan failed (failed) | 0/2 | — | — | — | — | — | — | no earlier run at these pins |
| Windows images: identity, installed software, security updates | yes | 3/3 (1 said incomplete) | 24 | 4967 | — | — | — | — | unchanged |
| Android system images | **no**: no input | 0/0 | — | — | — | — | — | — | no earlier run at these pins |
| Publisher SBOMs and collected inventories | yes | 2/2 (2 said incomplete) | 274 | 192 | 166 | 26 | 364 | 1 | no earlier run at these pins |

37 of 39 rows proven. 8 input expectation(s) broken.
