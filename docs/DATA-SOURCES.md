# Data sources

The public sources VigieVuln asks, what each gives and how to turn it off. A source is asked
only when the scan has something for it. Every answer is cached in
`cache.sqlite` of the cache directory (`~/.cache/vigie-vuln/` on Linux); `--offline` uses only saved data and sends nothing,
`--refresh-after 0` asks every source again (see [freshness](USAGE.md#freshness-and-completeness)), and `cache export`, `cache import` and `cache prepare`
move the data to another machine (see [Usage](USAGE.md)).

| Source | What it gives | Asked for | Offline and cache | Turn off |
| --- | --- | --- | --- | --- |
| [OSV.dev](https://osv.dev/) | advisories by package and version; distribution archives | every dependency and system package | `--osv-db` also matches saved advisories | `--no-osv` |
| [CVEProject cvelistV5](https://github.com/CVEProject/cvelistV5) | CVE records matched to explicitly identified packages and products | when the local CVE list is missing or old | indexed locally; `--refresh-after cveproject=never` keeps it, `cveproject=0` reloads it | `--source-profile eu` |
| [GCVE](https://gcve.eu/) (CIRCL) | independent advisories, GCVE identifiers | each scan | local index; `--refresh-after gcve=never` keeps it | `--no-gcve` |
| [VigieVuln advisories](https://www.vigievuln.fr/advisories/vigievuln?lang=en) | reviewed Maven and npm evidence (`VV:CVE-…`) | through the hosted VigieVuln proxy only | cached | do not use that proxy |
| [NIST NVD](https://nvd.nist.gov/) | CVE descriptions, CVSS, CWE, CPE configurations; runtime and service products | each CVE found; products in system scans; `--nvd-cpe-match` | falls back to the fkie-cad mirror (`--no-nvd-mirror`); an API key (`--set-nvd-key`) raises the rate limit | `--no-nvd` |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | known-exploited catalogue | each scan | | `--no-kev` |
| [FIRST EPSS](https://www.first.org/epss/) | exploit-prediction scores | each CVE found | | `--no-epss` |
| [ENISA EUVD](https://euvd.enisa.europa.eu/) | EUVD identifiers, ENISA exploited list, details | each CVE found | | `--no-euvd` |
| [CERT-FR](https://www.cert.ssi.gouv.fr/) | advisories and alerts citing each CVE (links) | each CVE found | | `--no-certfr` |
| [endoflife.date](https://endoflife.date/) | end of life and of active support: frameworks, runtimes, distributions, Windows | each product found | | `--no-eol` |
| [Packagist security advisories](https://packagist.org/apidoc#list-security-advisories) | the advisories `composer audit` reads | Composer dependencies | | `--no-packagist-audit` |
| [Ruby advisory database](https://github.com/rubysec/ruby-advisory-db) | the advisories `bundler-audit` reads | Ruby dependencies | one archive; no package name sent | `--no-ruby-advisories` |
| Package registries: Maven Central and Google Maven, npm, Packagist, PyPI, NuGet, RubyGems, Go module proxy, crates.io | latest versions, deprecated, yanked or abandoned releases; Maven POMs for transitive resolution; JAR identity by SHA-1 | each dependency | custom registries with `--repo` or `--add-repo` | `--no-all-libs`, `--no-transitive` |
| [deps.dev](https://deps.dev/), [CIRCL hashlookup](https://hashlookup.circl.lu/) | identity of committed native binaries by hash; known malicious files | committed binaries | | `--no-binaries` |
| [retire.js](https://retirejs.github.io/retire.js/) | signatures of vendored JavaScript libraries | JavaScript files | `--refresh-after retire=0` reloads them | `--no-retire` |
| Distribution trackers: Debian (and Debian Sources), Freexian ELA, Alpine, Red Hat errata and OVAL, Azure Linux OVAL, NGINX | distribution advisories, unfixed vulnerabilities ([by distribution](IMAGES.md#supported-distributions)) | system scans | | `--no-distro-advisories` |
| Wolfi and Chainguard security databases; Chainguard's OSV records | advisories of those distributions; vulnerabilities without a fix, package by package | system scans | | `--no-osv`; `-d chainguard-osv` |
| Distribution archives, Alpine APKINDEX, release-monitoring.org | newest package versions, for update advice | system scans | | `--no-all-libs` |
| [Microsoft MSRC](https://msrc.microsoft.com/update-guide) | Windows security updates by full build | Windows systems | guides replayed offline | `--no-distro-advisories` |
| [Android bulletins](https://android-api.osv.dev/) | security bulletins by SDK level | Android systems | | none |
| Lists of malicious applications: [Echap](https://github.com/AssoEchap/stalkerware-indicators), [Amnesty International](https://github.com/AmnestyTech/investigations), [MVT](https://github.com/mvt-project/mvt-indicators), [ESET](https://github.com/eset/malware-ioc) | SHA-256 and package names of known stalkerware and malware, downloaded whole: no application name or hash is sent | Android applications | kept one day, then revalidated | none |
| [Google's application transparency log](https://developers.google.com/android/binary_transparency) | SHA-256 of the files Google releases for its own applications, signed; 56 MB the first time, then only new entries: nothing of the device is sent | Android devices with Google applications | kept one day, then completed | none |
| GitHub security advisories of Go applications | publisher advisories | Go binaries in system scans | | `--no-publisher-advisories` |
| OCI registries | manifests, layers, tags for update suggestions | image references | inventory cached by digest | scan an archive instead |
| WPVulnerability, Wordfence, packages.drupal.org, GitHub advisories of PrestaShop and TYPO3, NVD (SPIP), WordPress.org checksums | CMS advisories and core checksums ([by product](CMS-FRAMEWORKS.md)) | CMS instances found | snapshots travel in cache archives | `--app-plugins none` |
| [ConanCenter](https://github.com/conan-io/conan-center-index) recipes | upstream source and patches of Conan packages | Conan dependencies | | `--no-cpp` |
| [Snyk](https://snyk.io/) | extra findings from the local `snyk` CLI | only with `--snyk` | | off by default |

## What is sent

Package names and versions, CVE identifiers, file hashes of committed binaries and the
SHA-1 of embedded archives without a Maven coordinate: never source code, file paths or
manifest contents. An image reference is sent to its registry. For the
applications of an Android device, a direct scan downloads the whole CVE list; a proxy receives the
publisher and product names of the applications that list is read for (Signal, Chrome…), not
their versions, file hashes or the device's serial number. Through a proxy
(`--proxy-cache`, `--vigievuln-proxy`), the proxy receives these requests instead of the
sources. `--source-profile eu` or `us` keeps only operators of that region; `proxy` sends
everything through the proxy.

## Terms

CVEProject cvelistV5: CC0-1.0. OSV.dev, EPSS, Red Hat security data: CC BY 4.0. NVD, KEV: US
government public domain. EUVD: reproduction authorised with acknowledgment. CERT-FR: Licence
Ouverte / Etalab 2.0. endoflife.date, Azure Linux data: MIT. Ruby advisory database: public
domain. retire.js: Apache-2.0. deps.dev: CC BY. Echap
stalkerware-indicators: CC BY 4.0. Amnesty International investigations: CC BY. MVT indicators: MIT.
ESET malware-ioc: BSD-2-Clause. Other sources: their own terms, which apply as
currently published. CWE links point to MITRE; no request is made.
