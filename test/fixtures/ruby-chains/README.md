# Bundler relation evidence

These are public lockfile snapshots, fetched on 2026-12-13 without running Bundler.
Tests are offline and never refresh them.

| Snapshot | Source | SHA-256 of lockfile bytes |
| --- | --- | --- |
| Small: Bundler documentation site | [rubygems/bundler-site at 783eb8815eea2d26852a411a6372d8bb47f02ab1](https://raw.githubusercontent.com/rubygems/bundler-site/783eb8815eea2d26852a411a6372d8bb47f02ab1/Gemfile.lock) | `2d14e9be0f67b3aa56f7afa27f498b9cf8fd3ebf1cc01a5a0d880453d77819f1` |
| Large: Mastodon | [mastodon/mastodon v4.2.0](https://raw.githubusercontent.com/mastodon/mastodon/v4.2.0/Gemfile.lock) | `b54d5abc8579cbc8d724fa011a0fa238885565dd1544589617397cefd1990896` |

`advisories.json` contains only normalized matching facts from five public RubySec
records fetched on the same date, not a complete advisory database. Each record's
`file` identifies its source under
`https://raw.githubusercontent.com/rubysec/ruby-advisory-db/master/`.
The saved facts include patched/unaffected requirements, identifiers, score and URL;
they omit advisory descriptions. Zero matches against this sample are not a clean verdict.

The original parser at commit `1e8091d0d43cc6f174646459193bd0d81412b1da`
was run before editing. `ruby-chains.test.js` checks its captured SHA-256 hashes of
`JSON.stringify(deps.map(d => [d.name, d.version, d.isDev, d.managerRelations]))`.
Thus discovery, versions, development flags and descriptor relation evidence must
stay identical. Advisory identity and candidate versions are compared before/after
using the same saved matching facts.

| Lockfile | Before: compile/transitive | After: proven direct/transitive/unknown | Sample advisory matches before/after |
| --- | --- | --- | --- |
| Existing `ruby-app` | 5 / 0 | 1 / 3 / 1 | 2 / 2 |
| Existing `descriptor-relations/ruby/a` | 4 / 0 | 2 / 1 / 1 | 0 / 0 |
| Existing `descriptor-relations/ruby/b` | 2 / 0 | 1 / 1 / 0 | 0 / 0 |
| Bundler site | 68 / 0 | 6 / 62 / 0 | 0 / 0 |
| Mastodon | 315 / 0 | 130 / 185 / 0 | 4 / 4 |

Counts are resolved name/version pairs in each lock, after the existing platform
suffix normalization. Unknown gems retain `compile`; before this change the report
also treated every compile gem as direct. `nokogiri` in `ruby-app` and `orphan` in
descriptor fixture `a` have no root path and produce coverage warnings. Mastodon
produces a path-truncation warning: some gems have more than 32 root paths.

Five vulnerable paths were checked manually against the root declarations and
indented spec dependencies (line numbers in the saved files). The final gem is
shown here for clarity but is excluded from `via`, as in Maven/npm.

| Finding | Reported chain | Manual lockfile checks |
| --- | --- | --- |
| `rack@2.2.3`, CVE-2022-30122 | `ruby:rails → ruby:actionpack → ruby:rack` | `../ruby-app/Gemfile.lock`: root 18; edge 10; edge 6; leaf 8 |
| `actionpack@7.0.8`, CVE-2024-54133 | `ruby:active_model_serializers → ruby:actionpack` | `mastodon/Gemfile.lock`: root 821; edge 88; leaf 67 |
| `net-imap@0.3.7`, CVE-2025-43857 | `ruby:letter_opener_web → ruby:actionmailer → ruby:net-imap` | Mastodon: root 875; edge 424; edge 63; leaf 468 |
| `rexml@3.2.6`, CVE-2024-35176 | `ruby:letter_opener_web → ruby:rexml` | Mastodon: root 875; edge 427; leaf 612 |
| `uri@0.12.2`, CVE-2025-27221 | `ruby:net-http → ruby:uri` | Mastodon: root 882; edge 465; leaf 777 |

For the small snapshot, a representative non-advisory chain is
`ruby:middleman → ruby:middleman-core → ruby:activesupport`:
`middleman` is a root, its spec lists `middleman-core`, and that spec lists
`activesupport`.

The offline report test renders the existing `ruby-app` fixture with the Rack
advisory. Before, Rack occupies “Direct deps to update”; after, the Ruby advice
table lists Rack as transitive, brought in by `ruby:rails`, and the direct change
row is Rails 6.1.4. The same check using all five saved advisories finds two
fixture findings (Rack and Action Pack): both move from the direct table to Rails,
whose row shows two transitive CVEs.

Conservative limits and separate consumer work:

- The codec already reads only `Gemfile.lock`. Bundler locks do not encode Gemfile
  development groups. Classification preserves supplied scopes/`isDev` but does
  not invent development scope from gem names or start parsing/executing Gemfiles.
- Paths use npm's shortest-path BFS approach, extended to one simple path per
  direct root. This checkout's npm collector has no numeric `viaPaths` cap; Ruby
  explicitly caps retained paths at 32 and warns when roots are omitted. Alternate
  routes from the same root are deliberately not enumerated.
- Ambiguous distinct versions within one lock, conflicting source sections,
  malformed/missing roots and unreachable gems keep their old scope with a warning.
  GIT/PATH relationships can be proven by lock edges even though the pre-existing
  registry-specific `managerRelations` remains unknown; that evidence is unchanged.
- Across lockfiles, direct scope wins for a merged coordinate, as in npm. The
  existing descriptor fixtures demonstrate `shared@1.0.0` direct and
  `shared@2.0.0` transitive; their merged coordinate stays direct and retains both
  `versionRelations`. A consumer wanting version-specific update dispatch must
  use that version evidence and version-specific paths. Ruby attribution currently
  does not restore per-version direct/transitive scope; it is outside this change.
- `lib/reports/cve-report.js` was not changed. Its advice builder currently reads
  only `via[0]`; it must union roots from `viaPaths` to dispatch every known direct
  dependency. Its transitive identity/display still uses Maven-style
  `groupId:artifactId`, yielding `:rack`; use ecosystem coordinate helpers instead.
  Unknown scope retained as `compile` is still treated as direct by that consumer;
  the new coverage notice makes the lack of proof visible.

Run the focused checks from the repository root with
`node --test test/ruby-chains.test.js`.
