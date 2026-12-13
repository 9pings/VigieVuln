# Regression bench

Runs VigieVuln, Trivy, Grype and OSV-Scanner on pinned public inputs; nothing in an
input is built, installed or executed. Run from this checkout on a developer machine
or private server, **not GitHub-hosted CI**: registry/database rate limits, an hour or
more, and about 20 GB of working space (30 GB default ceiling; Windows can need 14 GB
of scratch space). `VIGIEVULN_BENCH_MAX_GB` changes the ceiling; scans stop 2 GB before it.

```sh
export VIGIEVULN_BENCH_DATA=/path/outside/repository  # default ~/vigievuln-bench-data
export VIGIEVULN_BENCH_TOOLS=/path/to/pinned-tools   # optional, checksums verified
npm run bench                                     # --reuse, all inputs/tools/lanes
npm run bench:quick                               # quick-marked inputs, 10-minute budget
node tools/bench/run.js --validate                # no network
node tools/bench/run.js --reuse --inputs alpine,nodegoat,uv --tools vigievuln,trivy
node tools/bench/run.js --resume RUN_ID            # skip every triple with status.json
node tools/bench/run.js --report RUN_ID --renormalize [--baseline RUN_ID]
node tools/bench/run.js --reuse --ephemeral --prune-runs 5
node --test tools/bench/*.test.js
```

## Isolation

The inputs are untrusted content, and so is whatever a scanner makes of them. No archive is
unpacked and no scanner runs on the machine itself: every process the bench starts runs in a
container (Docker; `VIGIEVULN_BENCH_DOCKER` names another engine client) built from the
`Dockerfile` here, whose base image is pinned by digest and which holds no project code.

- Read-only root, no capability, `no-new-privileges`, not root, memory and process limits.
- The checkout, the inputs and the pinned reference executables are mounted read-only; a
  scanner writes only to its own cache, home and output directories.
- Unpacking and the `offline` lane have no network interface at all.
- The `recommended` lane uses an internal network whose only exit is the bench's own proxy
  (`egress-proxy.js`): HTTPS to public hosts only; never an address of the machine, of its
  local network or of another container, whatever name resolves to it; optionally an
  allowlist per tool (`egress.json`). Every host reached or refused is logged in the run
  (`egress.jsonl`).
- Containers receive no token and nothing of the machine's environment.

The orchestrator stays on the machine: it downloads bytes it checks by checksum, and reads
the JSON the scanners wrote. It never opens the content of an input itself. It does not
mount the engine's socket anywhere.

Everything downloaded, cached or written goes under the data directory (inputs, tool caches
and homes, raw outputs, reports); it must not be under a hidden directory, which scanners
skip. A full run downloads several gigabytes; a storage ceiling stops a scan before the
directory grows past 30 GB (`VIGIEVULN_BENCH_MAX_GB` to change it: the Windows Server Core
image alone needs some 14 GB of temporary space while it is scanned). Nothing from an input is built, installed or executed.

Two lanes: `recommended` (each tool with its defaults, network through the proxy) and
`offline` (the same command with no network, on the databases the first lane left).

All state stays in the data directory; use a separate directory per concurrent bench.
Quick selection uses only `quick: true`;
corpus maintainers should mark at least one per family. Missing quick families are
listed, never silently counted as covered. The deadline includes acquisition/scans
and alias lookups; final report/cleanup can take additional time.
`--ephemeral` removes acquired inputs and temporary directories, retaining acquisition
receipts (including archive checksums), caches, raw outputs and reports. `--prune-runs N`
keeps exactly the newest N runs (by start time); it cannot be combined with `--repin`.
Pruning removes possible baselines. Resume preserves the saved selection and pins;
status files, including failed/blocked scans, are terminal checkpoints. Use a new run
to retry them. Interrupted triples and budget stops before scanner launch have no
status file and are scanned on resume.

## Summary

Every run writes `summary.md` beside its report: one line per row of the perimeter (proven
or not, inputs scanned, components, findings, common / VigieVuln only / absent against the
reference tools, and what changed since the previous run at the same pins). `--summary-out
docs/BENCH.md` also writes it to a file kept in the repository, so that a diff of that file
shows what a change of the scanner broke or gained.

## Pins

`corpus.json` plus `corpus.d/*.json` describe input provenance, purpose, `covers`, and
commit/platform digest. Existing cached inputs are hash checked by `--reuse`; changed manifests are reacquired.
A changed source commit invalidates its old archive checksum; acquisition records the new one.

```sh
node tools/bench/run.js --repin --dry-run --inputs uv,vite
node tools/bench/run.js --repin [--as-of YYYY-MM-DD] [--inputs a,b]
```

Default date: 30 UTC days ago, inclusive through 23:59:59Z. Sources use one GitHub
commits request per input, on `branch` or the endpoint's default branch. Anonymous
unless `GITHUB_TOKEN` is set. Rate limits stop immediately, with the remaining count;
there are no retries. Successful pins already resolved are retained unless dry-run.
Pins, `pinnedAt` and `pinnedAsOf` are written to each owning file with two-space JSON.
The root-level `pinnedAt` dates the initial corpus snapshot; per-input timestamps are authoritative after re-pinning.
`pin: "fixed"` is never touched, including timestamps. Synthetic fixtures, deliberately
old versions and pinned missing-lock/vendor cases stay fixed.

Images are re-pinnable only with a date-capturing `tagPattern`, currently for Docker
Hub official images (`registry-1.docker.io`, `library/*`). Real patterns:

- Debian `bookworm-20261104`: `^bookworm-(\d{8})$`
- Debian `bookworm-20261104-slim`: `^bookworm-(\d{8})-slim$`
- Ubuntu `noble-20261110.1`: `^noble-(\d{8})(?:\.\d+)?$`

Escape backslashes in JSON. The first capture (or named `date` capture) is YYYYMMDD.
See [Debian tags](https://hub.docker.com/_/debian/tags?name=bookworm) and
[Ubuntu tags](https://hub.docker.com/_/ubuntu/tags?name=noble). One bounded registry tag
listing; a truncated list is refused. Choose by embedded date, then numeric revision,
and resolve the declared platform's digest, refreshing its compressed size and manifest
provenance from config/layer descriptors without downloading layers. Undated tags
are reported as not re-pinnable. No image tag patterns are inferred.

## Evidence and verdict

The first report section has every `perimeter.json` row: covering inputs, per-lane
completed/explicitly incomplete scans, inventories, findings, and reference overlap.
A row is proven only with `minimum` nonempty VigieVuln inventories in `recommended`.
No inputs, failed scans, missing inventory exports and empty inventories stay visible. A subset run still judges
the entire perimeter. `expect: {"components": 1, "findings": 1, "incomplete": true}`
asserts minimum counts and an explicit reliability state, in each requested lane.
Unknown reliability cannot satisfy an expectation.

“Against the previous run” selects the most recent earlier VigieVuln report per
input/lane **at the same commit or digest**. Different pins are not compared;
`--baseline RUN_ID` restricts the choice to that run. Findings are canonicalised
together across both runs (component/version/advisory keys, aliases, distro CVE
names, errata); lost findings come first, then gains, component changes, status,
reliability and duration ratio. Unavailable reports yield unknown deltas, never zero.
`--report … --renormalize` replays raw outputs using the saved input manifests and
recomputes references, baseline, proof and verdict with current rules.

Differences are observations, not proof of vulnerability or scanner correctness.
Reference overlap means common / VigieVuln only / absent / absent and stated by every
**completed** reference. Failed/unsupported references are visible and excluded.
Errata without CVEs stay separate. Full IDs and details are in `comparison.json` and
`baseline.json`. In the data directory's `adjudication.json`, put a difference
ID under `verdicts`, with `verdict`, reviewer, rationale and evidence (e.g. "advisory
withdrawn"). Any explicit nonempty verdict other than `unreviewed` adjudicates it;
automation never writes human decisions. IDs use the existing exact finding key.
IDs can change when alias coverage differs: baseline comparison uses both runs' aliases,
while reference comparison uses the current run's aliases. Failed or limited alias
lookups can therefore require adjudicating another ID for the same advisory; check
`aliasCoverage` and both difference files before carrying a decision across.

`verdict.json` lists reasons, inputs, lanes and identifiers. Exit codes:

- **0**: none of the regression conditions below.
- **1**: unproven perimeter row, broken expectation, previously completed VigieVuln
  scan now unavailable, unadjudicated lost finding, or unadjudicated finding absent
  from VigieVuln and stated by every completed reference.
- **2**: bench execution/configuration error. Reference failures alone never fail
  the verdict; an explicitly incomplete report remains evidence, not an execution error.
