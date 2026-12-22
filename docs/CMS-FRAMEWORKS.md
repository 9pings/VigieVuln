# CMS and frameworks

`vigievuln scan` recognises CMS and framework installations and reports each instance on its
own: core version, plugins, modules, themes, bundles, their findings and what could not be
checked. Detection is on by default (`--app-plugins auto`; `none` turns it off,
`--list-app-plugins` lists the plugins) and also runs in [`system scan`](IMAGES.md). General
options are in [Usage](USAGE.md).

```bash
vigievuln scan ./site                                  # detect and assess every instance
vigievuln scan ./site --private-component wp-content/plugins/acme
vigievuln scan ./site --wp-checksums-live              # also check WordPress core files
```

## Products

An instance needs all of its markers; a library that merely requires a framework stays a
library. Versions are read from the marker files, which are never executed.

| Product | Detected by | Inventory | Advisory source |
| --- | --- | --- | --- |
| WordPress | `wp-load.php`, `wp-includes/version.php`, `wp-admin/index.php` | core, plugins, themes | WPVulnerability by default; Wordfence v3 with `--wordfence-feed <file>`, or `--wordfence-live` with a key (`--wordfence-api-key`, `WORDFENCE_API_KEY`, or held by the proxy) |
| Drupal 8 to 11 | `drupal/core` requirement, `core/lib/Drupal.php`, `core.services.yml` | core, modules, themes, profiles | packages.drupal.org, for the public `drupal/*` packages |
| Drupal 7 | `includes/bootstrap.inc` with a 7.x `VERSION`, `modules/system/system.module` | core, `.info` extensions | none: past community security support (stated) |
| PrestaShop | `config/config.inc.php` with the `prestashop/prestashop` package or `config/settings.inc.php` and `classes/Tools.php` | core, modules, themes | PrestaShop's GitHub security advisories |
| TYPO3 | core requirement or classic core manifest, with an entry point | core, extensions | TYPO3's GitHub security advisories |
| SPIP | `spip.php`, `ecrire/inc_version.php` | core, plugins (`paquet.xml`, `plugin.xml`) | NVD product CVEs for the core; plugins have none |
| Symfony | `bin/console`, a kernel, `symfony/framework-bundle` in the lock or requirements | framework, components, bundles, Flex recipes | dependency sources (OSV, Packagist, NVD) |
| Laravel | `artisan`, `bootstrap/app.php`, the framework requirement | framework, packages | dependency sources |
| Joomla | `administrator/manifests/files/joomla.xml`, `libraries/src/Version.php` | core, extensions | dependency sources for Composer components; none for the others |
| Magento, Adobe Commerce | edition in `composer.json`, `bin/magento`, `app/bootstrap.php` | core, modules, themes | as Joomla |
| Ghost | root `ghost` package, `index.js`, `core/boot.js` | core, themes | dependency sources |
| Redmine | `Gemfile`, `config/application.rb`, `lib/redmine/version.rb` | core, locked gems | dependency sources; in `system scan`, the core against NVD |

Online, with the default `all` source profile, the publisher sources of the products found
are asked automatically. `--drupal-advisories`, `--prestashop-advisories`,
`--typo3-advisories` and `--spip-advisories` read a local snapshot instead; their `-live [url]`
form queries the source, optionally at another URL. A publisher advisory and a dependency
finding for the same issue are merged.

WordPress core integrity (`--wp-checksums-live`, or `--wp-checksums <file>`, with
`--wp-checksums-locale`) compares core files with the official checksums. Modified, missing or
extra files are diagnostics, not findings; `wp-content/` is not checked.

## Private components

A component is private when it lives in a Drupal `custom/` directory (`modules/custom/`),
carries an `Update URI` header (WordPress), is declared with `--private-component <path>`, or
is a WordPress extension the public catalogue does not know.

- Private components are inventoried and reported in their own group, and their names are
  never sent to a publisher source. Their public dependencies are still assessed.
- WordPress plugins and themes are looked up under the slug of their official header URL or of
  their directory. For an extension installed under a renamed directory, give the slug with
  `--public-component <path>=<slug>`.

A finding on a core, framework, plugin, module or theme is direct; one on their libraries is
indirect, attributed to the component that brings it.

## Offline use

1. On the audited machine: `vigievuln scan ./site --export-anonymized deps.json`. The
   descriptor carries the product, core version and public component identities; private
   components stay out.
2. Online: `vigievuln cache prepare deps.json --output cache.tar.gz` fetches the publisher
   snapshots the descriptor needs (Drupal, PrestaShop, TYPO3, SPIP, WPVulnerability, WordPress
   checksums) with the project archive. A Wordfence feed needs a key, used on that machine or
   on the proxy; the key never travels.
3. Offline: `vigievuln cache import cache.tar.gz`, then `vigievuln scan ./site --offline`.
   Cached snapshots are used without any flag; an explicit flag wins. A corrupt snapshot stops
   the scan; one older than `--max-age <duration>` is still read, its results dated, and the
   report says its components were not checked ([freshness](USAGE.md#freshness-and-completeness)).

## Coverage and its current limits

Each instance shows what ran, per capability and source. A source that did not run is `not-run` with a reason (`CMS_PROVIDER_UNCONFIGURED`, `CMS_IDENTITY_UNVERIFIED`,
`CMS_ADVISORY_NOT_QUALIFIED`…), never a clean result. An instance without findings keeps its
section with its inventory and coverage.

- **Known limitation.** For Symfony, Laravel and the Composer components of Joomla and
  Magento, the `dependency-lanes` row is marked completed because the component is in the
  inventory, not because OSV or Packagist answered for that version. Disabling those sources
  can still satisfy `--fail-on-incomplete advisories`: check the dependency results before
  relying on that gate for framework coverage.
- Activation is not established: an installed plugin may be disabled.
- The regional source profiles (`eu`, `us`) turn CMS detection off.
