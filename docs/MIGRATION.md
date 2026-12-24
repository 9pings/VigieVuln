# Upgrade and compatibility

Install the current CLI and verify its version:

```bash
npm install -g vigievuln
vigievuln --version
```

The command is `vigievuln`. Since 1.4.1 the package no longer installs the `fad`
and `fad-checker` command aliases: replace them with `vigievuln` in scripts. `--verbose` enables logging; `-v` prints the version.

## Configuration and caches

The CLI stores its configuration in `~/.config/vigie-vuln/` and its SQLite caches in
`~/.cache/vigie-vuln/` (platform equivalents in [USAGE](USAGE.md#where-vigievuln-keeps-its-files));
the shared cache server uses `serve-cache/` of the cache directory. Releases up to 1.5 used
`~/.vigie-vuln/` and `~/.vigie-vuln-proxy-cache/`: 1.6 moves them at its first run. Filesystem-format cache archives
are not supported. Prepare and export a fresh cache before an offline upgrade;
see [cache preparation](USAGE.md#offline--cache-control).

| Preferred setting | Accepted alias |
| --- | --- |
| `.vigievuln-env.json` | `.fad-env.json` |
| `VIGIEVULN_ENV` | `FAD_CHECKER_ENV` |
| `VIGIEVULN_PROXY_CACHE_TOKEN` | `FAD_PROXY_CACHE_TOKEN` |

Preferred environment variables take precedence over aliases; explicit CLI flags
take precedence over configuration. Repository configuration is loaded only when
selected with `--config`. Use `-o` to fix the output directory; the default is
`vigievuln-report`.

## From 1.5 to 1.6

- Files: `~/.vigie-vuln/` moves to the configuration and cache directories at the first run (above).
- Options: `--force-update`, `--advisory-query-ttl`, `--max-advisory-age`, `-a cve-refresh`, `-a cve-offline`,
  `-a gcve-offline`, `-a osv-db-refresh` and `-a retire-refresh` still work for 1.6 with one notice; use
  `--refresh-after` / `--max-age` ([list](USAGE.md#freshness-and-completeness)). `--max-age` no longer removes data.
- `findings.json`: `summary.complete` and `verification` replace `summary.scanReliable` (kept for 1.6). Image and system
  counts (`summary.cve.total`, headlines, gates, alerts) are per CVE and source package, the platforms of one image
  once; every occurrence stays in `summary.cve.occurrences` and `cve[]`. CVEs a distribution dismisses and the older
  kernels are not counted (`suppressionStatus`); `--include-minor` counts the former.
- Exit codes: 2 when nothing could be checked, and with `--fail-on-incomplete` or `--freshness strict` when the report
  is partial.

## Integrations

Reports identify the tool as `VigieVuln`. Machine schemas retain identifiers such
as `fad-findings/1`, `fad-deps/1` and `fad-diff/1`; do not rename those identifiers
in existing integrations. The `fad-checker.js` wrapper remains available.

The server is maintained and deployed separately. Refer to its operations guide
for server updates. CLI packaging and version tags are documented in
[RELEASING.md](RELEASING.md).
