# Maven Central SHA-1 evidence

`junit-4.11.json` is the unmodified response captured on 2026-12-13 with one
public request (no artifact download):

```
https://search.maven.org/solrsearch/select?q=1:%224e031bb61df09069aeb2bffb4019e7a5034a4ee0%22&rows=20&wt=json
```

The response has `responseHeader.status: 0`, `response.numFound: 1`, `start: 0`
and one document with `g: junit`, `a: junit`, `v: 4.11`. The new tests build their
own archives and map their computed hashes to fake provider responses; those
archives are not represented as the real published JUnit JAR. The advisory test
also uses a synthetic source, not a downloaded advisory.

## Existing archive fixtures

There are no tracked `.jar`, `.war` or `.ear` files in this checkout. The embedded
archive fixtures are constructed by these tests. The baseline run before the
implementation passed all 34 tests in `jar-scan.test.js`, `embedded-jars.test.js`
and `jar-only-cli.test.js`.

| Test fixture | Records before → after with no identity cache | Groups gained | Coordinates unchanged |
| --- | --- | --- | --- |
| `jar-scan`: `app.jar` manifest `myapp:1.0.0`, nested `log4j-core-2.14.0.jar`, `commons-text-1.9.jar`, `mystery.jar` | 3 → 3 | 0 | 3 |
| `jar-scan`: corrupt `broken.jar` | 0 → 0 | 0 | 0 |
| `jar-scan`: 16 MiB `widget-4.5.6.jar` with `pom.properties` | 1 → 1 | 0 | 1 |
| `jar-scan`: progress fixture, coordinate-free `app.jar` and nested Log4j | 1 → 1 | 0 | 1 |
| `embedded-jars`: `dist/app.jar` and nested Log4j, with a project POM | 1 → 1 | 0 | 1 |
| `jar-only-cli`: `lib/known.jar` (`org.example:widget:1.2.3`) and `lib/mystery.jar`, with/without a POM | 1 → 1 | 0 | 1 |
| `osv-parity`: `app.war` with nested `WEB-INF/lib/widget.jar` (`org.example:widget:1.7`, local-only parser call) | 1 → 1 | 0 | 1 |
| `jar-only-cli`: known archive renamed to `app.war`, `app.ear`, `app.JAR` (each) | 1 → 1 | 0 | 1 |

The skip-directory, explicit ecosystem, `--no-jars` and path-exclusion variants
keep their inventories. Report-only fixtures (`test/fixtures/report-payload/full.js`)
contain dependency objects and archive paths, not archive bytes, and are not hash
lookup inputs. Generic ZIP, APK and system-image tests exercise other collectors;
the codec explicitly enables hash identification for source scans. Shared parser calls
without that option retain local-only behavior.

The verified coverage change is deliberate: an offline `mystery.jar` without a
hash cache now produces a failed identity-coverage warning. With another record
the report becomes incomplete; alone it cannot publish a reliable empty inventory.
A completed zero-result lookup still retains the previous unidentified warning.
The embedded table schema and CVE counts are not redesigned; detailed evidence is
on `archiveIdentity` in the dependency record or unidentified-archive warning.

Review validation on 2026-12-13 reproduced eight integration failures: seven CLI
offline cases and one relay case. After forwarding the offline option and adding
the relay schema, all 59 tests in `jar-scan.test.js`, `embedded-jars.test.js`,
`jar-only-cli.test.js`, `jar-sha1.test.js` and `maven-sha1-provider.test.js` pass.
The export test omits `--offline` to verify that both export modes force it.
Additional regressions cover unique, ambiguous, absent and failed hash answers:
one JAR stays one embedded record, its native-inventory count drops from 1 to 0,
and enrichment beside one native binary makes 1 hash request instead of 2.
The archive hash remains on `archiveIdentity.lookup`; native enrichment leaves
the archive record untouched. All requests in these tests use fake providers.

## New synthetic measurements

`jar-sha1.test.js` compares seven filename-only records before and after fake
responses keyed by their actual bytes:

- JUnit 4.11, libthrift 0.9.1, jackson-mapper-asl 1.9.2: 3 records gain groups.
- Rebuilt, ambiguous, failed and private-looking archives: 4 coordinates unchanged.
- Total records: 7 → 7; coordinate changes without disagreement evidence: 0.
- Fake advisory matching for `junit:junit:4.11`: 0 → 1 CVE (`CVE-2020-15250`).

Separate cases cover renamed files, misleading manifests, a newly identified
coordinate-free archive (0 → 1 record), nested bytes, exclusion, cached zero and
ambiguous answers, failure recovery, bounded concurrency and offline replay.
No claim is made to reproduce the comparison scanner's 15 findings: the other
project's archives and advisory dataset were not supplied or downloaded.
