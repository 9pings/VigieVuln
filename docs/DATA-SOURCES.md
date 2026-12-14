# Data sources & acknowledgments

`vigievuln` is glue around several outstanding public datasets. The table lists the source terms referenced by this project; consult the applicable current terms.

| Source | What we use | License | API / endpoint |
| --- | --- | --- | --- |
| [CVEProject `cvelistV5`](https://github.com/CVEProject/cvelistV5) | CVE records used for Maven and explicitly identified native packages; coverage depends on collected records and package/version evidence | CC0-1.0 | GitHub release asset (zip), local index or configured proxy |
| [VigieVuln advisories](https://www.vigievuln.fr/advisories/vigievuln?lang=en) | Reviewed Maven/npm package and version evidence; `VV:CVE-…` identifies each CVE | Sources and AI-assisted reconciliation disclosed per advisory | Official authenticated proxy; cached for offline scans |
| [OSV.dev](https://osv.dev/) (Google + GitHub Security Lab) | Per-dep vulnerability lookup (Maven, npm, Packagist, PyPI, NuGet, …); local stored-advisory matching via `--osv-db`; seeds are prepared/imported separately | CC-BY 4.0 | `POST api.osv.dev/v1/querybatch`, `GET api.osv.dev/v1/vulns/{id}`, `Maven/all.zip`; explicit C/C++ repository/tag and commit queries use `POST api.osv.dev/v1/query` |
| [NIST NVD](https://nvd.nist.gov/) | Canonical CVE description + CVSS vectors + CPE configurations + CWE | US-gov public domain | `GET services.nvd.nist.gov/rest/json/cves/2.0?cveId=…` — free [API key](https://nvd.nist.gov/developers/request-an-api-key) bumps the rate limit 10× |
| [FIRST.org EPSS](https://www.first.org/epss/) | Exploit-prediction score + percentile per CVE | CC-BY 4.0 | `GET api.first.org/data/v1/epss?cve=…` (batched) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known-exploited-vulnerability catalogue membership | US-gov public domain | `GET cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| [ENISA EUVD](https://euvd.enisa.europa.eu/) | EUVD id of each matched CVE + ENISA's exploited catalogue (reported, not gated) | ENISA legal notice — reproduction authorised, source acknowledged | `GET euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping` + `GET …/api/search?exploited=true&size=100&page=N` + `GET …/api/enisaid?id=EUVD-…` (direct bulk mapping/exploited reads and individual EUVD details; proxy lookups send matched identifiers) |
| [GCVE](https://gcve.eu/) (CIRCL) | Independent advisory collection and GCVE identifiers for CVEs | Public data | Proxy or local index; cached for offline scans |
| [CERT-FR (ANSSI)](https://www.cert.ssi.gouv.fr/) | The CERT-FR advisories and alerts citing each matched CVE, linked (never framed) | Licence Ouverte / Etalab 2.0 — source and date | `GET cert.ssi.gouv.fr/{avis,alerte}/json/` + one `…/<ref>/json/` per new or revised advisory (direct mode builds a local index; proxy mode sends matched CVE IDs) |
| [endoflife.date](https://endoflife.date/) | Framework / runtime lifecycle — both the `eol` date (always) and the `support` date (`--eol-support`) | MIT | `GET endoflife.date/api/{product}.json` |
| [Packagist](https://packagist.org/) p2 metadata | Build-time generation — `replace: self.version` tables of `symfony/symfony` / `laravel/framework` to generate `data/eol-composer-frameworks.json` (`scripts/gen-composer-eol-map.js`). The default public scan metadata endpoint is `packages/<vendor>/<pkg>.json`; configured Composer repositories use the p2 API during scans. | MIT (metadata) | `GET repo.packagist.org/p2/{vendor}/{pkg}.json` |
| [Packagist security advisories](https://packagist.org/apidoc#list-security-advisories) | Composer package advisories and affected version constraints, the source queried by `composer audit`; cached per package for offline scans | Packagist public API | `GET packagist.org/api/security-advisories/?packages[]=…` |
| [Ruby advisory database](https://github.com/rubysec/ruby-advisory-db) (rubysec) | RubyGems advisories with patched and unaffected version requirements, the data `bundler-audit` reads; carries advisories GitHub's reviewed database and OSV do not have for gems. One archive, cached for offline scans; no package name is sent | Public domain (advisories as published by their authors) | `GET codeload.github.com/rubysec/ruby-advisory-db/tar.gz/refs/heads/master` |
| [Red Hat OVAL](https://security.access.redhat.com/data/oval/v2/) (including unpatched) | Vulnerabilities Red Hat states are present in a package without a fix, per major release (6 to 9): affected, fix deferred, will not fix, out of support scope, under investigation. Applied to RHEL/UBI and to AlmaLinux, Rocky Linux, CentOS Linux and Oracle Linux, which rebuild the same sources | Red Hat security data, CC BY 4.0 | `GET security.access.redhat.com/data/oval/v2/RHEL<n>/rhel-<n>-including-unpatched.oval.xml.bz2` |
| [Azure Linux vulnerability data](https://github.com/microsoft/AzureLinuxVulnerabilityData) (OVAL) | For each CVE, the versions of a CBL-Mariner 1.0, 2.0 or Azure Linux 3.0 package Microsoft states are affected and the version that fixes it; read beside the Azure Linux records of OSV, which lack some of them, and reported only for the CVEs no other source reports for the package | MIT (Microsoft) | `GET raw.githubusercontent.com/microsoft/AzureLinuxVulnerabilityData/main/{cbl-mariner-1.0,cbl-mariner-2.0,azurelinux-3.0}-oval.xml` |
| [Wolfi](https://packages.wolfi.dev/os/security.json) and [Chainguard](https://packages.cgr.dev/chainguard/security.json) security databases | For each package of the repository, the version that fixed each vulnerability (Alpine secdb format); the advisory source of Wolfi and Chainguard OS systems | Published by Chainguard with its package repositories | `GET packages.wolfi.dev/os/security.json`, `GET packages.cgr.dev/chainguard/security.json` |
| [WPVulnerability](https://www.wpvulnerability.net/) | Default WordPress core, public plugin and theme advisories when no Wordfence feed is configured; no API key; cached for offline scans | See source terms | `GET www.wpvulnerability.net/{core,plugin,theme}/{version-or-slug}/` |
| [Wordfence Intelligence v3](https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/) | WordPress core, public plugin and theme advisories; live production feed needs a free bearer API key, or an operator-supplied local snapshot | Wordfence Intelligence terms | `GET www.wordfence.com/api/intelligence/v3/vulnerabilities/production` |
| [Drupal security advisories](https://packages.drupal.org/8/packages.json) | Per-package Drupal core and public extension advisories, live or from a local snapshot | Drupal.org public API | `GET packages.drupal.org/8/security-advisories?packages[]=…` |
| [GitHub repository security advisories — PrestaShop](https://github.com/PrestaShop/PrestaShop/security/advisories) | PrestaShop core advisories as published by the vendor on its own repository (the machine-readable channel `composer audit` cannot see for a source tree); live or from a local snapshot | Publisher's own advisories | `GET api.github.com/repos/PrestaShop/PrestaShop/security-advisories` |
| [GitHub repository security advisories — TYPO3](https://github.com/TYPO3/typo3/security/advisories) | Per-package TYPO3 CMS advisories (`typo3/cms-core`, system extensions) as published by the vendor on its own monorepo; live or from a local snapshot | Publisher's own advisories | `GET api.github.com/repos/TYPO3/typo3/security-advisories` |
| [Microsoft MSRC](https://msrc.microsoft.com/update-guide) | Windows security updates matched by full build, installation type and architecture; cached guides support offline replay, missing evidence remains incomplete | See source terms | `GET api.msrc.microsoft.com/cvrf/v3.0/updates` and `/cvrf/v3.0/cvrf/<guide>` |
| [Android security data](https://android-api.osv.dev/) | Android 9 to 17 (SDK 28 to 37) security patch level assessment from the OSV-published Android SDK feed of the device's own SDK level; OEM coverage remains unqualified | See source terms | `GET android-api.osv.dev/v1/android_sdk_<28…37>.json` |
| [WordPress.org core checksums](https://developer.wordpress.org/rest-api/reference/core-checksums/) | MD5 reference of the official WordPress distribution, pinned per version and locale, for the core file-integrity capability | WordPress.org public API | `GET api.wordpress.org/core/checksums/1.0/?version=…&locale=…` |
| [Maven Central](https://search.maven.org/) | Latest-version lookups, transitive POM fetches and embedded-archive identity by exact SHA-1 | Free public service | Solr `search.maven.org/solrsearch/select?q=…`, identity: `GET https://search.maven.org/solrsearch/select?q=1:%22<sha1>%22&rows=20&wt=json`, plus `repo1.maven.org/maven2/<coord>` |
| [npm registry](https://registry.npmjs.org/) | Per-version `deprecated` + `dist-tags.latest` | Free public service | `GET registry.npmjs.org/<pkg>` |
| [Packagist](https://packagist.org/) | Latest stable + `abandoned` flag | Free public service | `GET packagist.org/packages/<vendor>/<pkg>.json` |
| [PyPI](https://pypi.org/) | Latest + `yanked` + "Inactive" classifier | Free public service | `GET pypi.org/pypi/<pkg>/json` |
| [NuGet](https://www.nuget.org/) | Latest stable + per-version `deprecation` | Free public service | `GET api.nuget.org/v3/registration5-gz-semver2/<id>/index.json` |
| [Go module proxy](https://proxy.golang.org/) | Latest module version and module version information | Free public service | `GET proxy.golang.org/<module>/@latest` and `/@v/<version>.info` |
| [Debian security tracker](https://security-tracker.debian.org/) and [Debian Sources](https://sources.debian.org/) | Distribution package advisories, historical tracker data and source-version evidence for image inventories | See each source's terms | Salsa security-tracker repository and `sources.debian.org/api/src/<name>/<version>/` |
| [Alpine security tracker](https://security.alpinelinux.org/) | Source-package and CVE status for Alpine image inventories | See source terms | `GET security.alpinelinux.org/srcpkg/<name>` and `/vuln/<CVE>` |
| [Freexian Extended LTS](https://deb.freexian.com/extended-lts/tracker/) | Extended-LTS tracker and ELA advisory evidence for eligible Debian image inventories | See source terms | `deb.freexian.com/extended-lts/tracker/` and `www.freexian.com/lts/extended/updates/` |
| [NGINX security advisories](https://nginx.org/en/security_advisories.html) | Publisher advisory evidence for identified NGINX image components | See source terms | `raw.githubusercontent.com/nginx/nginx.org/master/xml/en/security_advisories.xml` |
| [crates.io sparse index](https://index.crates.io/) | Latest stable non-yanked crate version and yanked-version metadata for public Cargo dependencies; alternate registries are not resolved | See source terms | `GET index.crates.io/<crate-index-path>` |
| [RubyGems](https://rubygems.org/) | Latest stable + licenses | Free public service | `GET rubygems.org/api/v1/gems/<gem>.json` |
| [deps.dev](https://deps.dev/) | Native-binary identity by checksum (→ package coordinate) | Free public API (CC-BY) | `GET api.deps.dev/v3/query?hash.type=SHA1&hash.value=<base64>` |
| [CIRCL hashlookup](https://hashlookup.circl.lu/) | Known-good file identity (NSRL/distro/CDN) + KnownMalicious | Free public service | `GET hashlookup.circl.lu/lookup/sha256/<hash>` |
| [retire.js](https://retirejs.github.io/retire.js/) | Vendored-JS signature DB + scanner | Apache-2.0 | npm package `retire`, executed locally |
| [Snyk](https://snyk.io/) (optional) | Additional CVE source via `snyk test --all-projects --json` | Per Snyk EULA; needs a Snyk account | Local CLI `snyk` |
| [MITRE CWE](https://cwe.mitre.org/) | Weakness category links in the report | Free public reference | Linked by URL only, no API call |

Persistent caches (`~/.vigie-vuln/`) reduce source requests according to their TTL (full
table → [`USAGE.md`](USAGE.md)). Requests use the named source or the configured proxy;
the hosted proxy receives the requested package coordinates and vulnerability identifiers.
`--offline` makes no network requests.

Embedded archives without a usable `pom.properties` coordinate send their SHA-1 through
`maven.sha1` to Central or the configured relay. Exactly one Solr result supplies `g`, `a`
and `v`; zero/multiple results preserve fallback evidence, and a failed lookup is an
identity-coverage gap. Results are cached by hash for offline replay. Nested JARs reuse
already-read bytes. The SHA-1 query also applies to private-looking archives unless an
explicit metadata-group exclusion matches; it discloses a query about content even when
Central has no match. No archive bytes, file names or paths are sent. See the embedded
archive privacy controls in [`USAGE.md`](USAGE.md).

Image scans may also consult the distribution and publisher sources above, Go module
version information and upstream GitHub security advisories when applicable. Explicit
registry acquisition or update checks contact the selected OCI registry and, when
challenged, its authentication service. Registry requests reveal the requested image
repository and reference; see [`IMAGES.md`](IMAGES.md) for authentication and offline
inventory workflows. Source availability and the evidence actually consulted are
recorded in the report; a source listed here is not necessarily consulted on every scan.

Application inventory reads local files. With the default `all` source profile,
PrestaShop and TYPO3 advisory lanes automatically query the GitHub repository feeds
listed above online; offline scans use cached or supplied snapshots. SPIP core advisories use
NVD's product query (`virtualMatchString=cpe:2.3:a:spip:spip`), routed through the
shared proxy when configured. Joomla and Magento source-only components retain
unqualified publisher coverage; this implementation has no dedicated publisher
advisory lane for them. Public Composer dependencies still use OSV/Packagist. Adobe Commerce
packages distributed through `repo.magento.com` are excluded from Packagist audit
and its public package metadata lookup;
an omitted Packagist response is reported as unknown advisory coverage for that package;
it is never cached or treated as a clean advisory result.
