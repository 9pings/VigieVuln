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
node tools/bench/run.js --rescan RUN_ID --inputs a,b --tools vigievuln   # new run: RUN_ID's scans, the selected ones run again
node tools/bench/run.js --report RUN_ID --renormalize [--baseline RUN_ID]
node tools/bench/run.js --reuse --ephemeral --prune-runs 5
node --test tools/bench/*.test.js
```

A coverage study does not need every scan again after a change: `--rescan RUN_ID` makes a new run holding the
saved run's scans and runs again only the selected ones (`--inputs`, `--tools`, `--modes`; all of a kind when
left out) with the current code. The saved run is left as it was (its files are copied);
`run.json` keeps `derivedFrom` and, in `rescans`, each rescanned scan with the commit it ran at, and the
summary says which scans were rescanned at which commit.

### Running in parallel

Several inputs are scanned at once (`--jobs N`, by default a sixth of the cores, at most 8). A
reference tool never runs twice at the same time, its cache and database being its own;
VigieVuln runs several scans at once (`--vigievuln-jobs N`, at most 4 by default), each with
its own home and temporary directory; inputs are acquired one at a time. Each container gets
4 CPUs and 8 GB (`VIGIEVULN_BENCH_CPUS`, `VIGIEVULN_BENCH_MEMORY`). The results are the same
as in sequence; the 87 inputs take about an hour on a 48-core machine instead of five.

## Isolation

Treat both the input and the scanner as hostile. A compromised scanner may run arbitrary
code inside its container. The engine, kernel, host orchestrator, extraction interpreter
and proxy are trusted; this is not protection against an engine/kernel escape. Run as an
unprivileged Linux user with Docker Engine 28 or newer. No source tree is built, installed or executed on the host.

The host does download and parse registry metadata, hash acquired regular files, measure
storage, normalize scanner JSON and render reports. These are security boundaries, not
just plumbing. Host downloads check every HTTPS destination (including redirects and
registry authentication realms), reject non-public and directly connected addresses, and
connect to the checked DNS address. Downloads retain their size/checksum bounds. Image
blob paths must be SHA-256 digests; tar receives fixed member names, never manifest strings
as options. Image layers and disk contents are interpreted only by contained scanners.
Acquisition accepts source archives, registry images and pinned files (VM disks and published
SBOMs). ZIP member selection and single-stream XZ/GZ decompression use the same path, size
and mode checks as tar extraction; the disk contents remain opaque to the host.

**Host files and reports.** A scanner mounts only its `output/` subdirectory writable;
`command.json`, `status.json`, `normalized.json`, `stdout.log` and `stderr.log` live in its
host-owned parent. Acquisition gets only its particular archive/layout and destination,
not all inputs or installed tools writable. A proxy gets only its own log file writable,
never the run directory. The checkout mount is limited to the VigieVuln executable, `lib`,
`data`, `package.json` and dependencies; `.git`, dotfiles and unrelated checkout files are
not mounted. Reference tools do not need the checkout. The engine socket is never mounted.

Resume checkpoints use the same host-only directories and bounded readers. JSON checkpoints
retain atomic replacement, with no-follow validation and exclusive temporary files.
Host reads open every path component without following links, then require a single-link
regular file. Scanner JSON is limited to 64 MiB, depth 64, one million structural tokens /
visited values and one million characters per string; structure is counted before parsing.
Invalid UTF-8, unsafe object keys and non-finite numbers fail. Directory walks stop at
200,000 entries / depth 64; normalization stops at 100,000 components and bounds alias
comparison work. Exceeding a limit is a failure, never truncation into a clean result.
Logs stop the scanner at 64 MiB per stream. Markdown escapes active markup and HTML uses
escaped text / `textContent`, safe JSON embedding and a restrictive resource policy.
Control and directional formatting characters in displayed values are made visible.

`--report --renormalize` derives each output path from the run directory, validated input,
lane and tool; a different saved `record.dir` is rejected. Missing raw evidence fails replay.
Older runs with raw JSON beside host records must be reacquired/rescanned for renormalization;
there is deliberately no fallback to the vulnerable layout. `--report`, `--validate` and
`--list` can run with `VIGIEVULN_BENCH_CONTAINER=off`; acquisition, extraction, execution and
runner setup/version checks refuse it. Unit tests explicitly inject fixture execution.

**Extraction.** Extraction runs without network and accepts only regular files/directories.
Traversal, links (including hard links), devices, FIFOs, sparse files, duplicate files,
case/Unicode collisions, control characters, excessive paths/member counts and expanded
size overruns fail acquisition. Links used to be silently skipped: rejecting the archive
now preserves the fact that its evidence is unavailable. Files become 0644 and directories
0755; archived setuid/setgid/executable/world-writable modes are not retained. A pinned tool
alone is made executable after its checksum is verified, using a no-follow file descriptor.
Compression/header processing also remains subject to container memory and execution time.
ZIP selection validates all entries before writing: unselected files also count toward the
declared expanded-size ceiling. ZIP permits at most 100,000 members; tar permits 200,000.
Both share the 200,000-path limit. Every extraction requires an empty destination directory.

**Container controls.** All generated options are exercised with a recording engine stub.
The base image is digest-pinned; the Dockerfile removes setuid/setgid bits and defaults to
an unprivileged user. The orchestrator supplies the caller's nonzero UID/GID.

| Control | Purpose / compatibility boundary |
| --- | --- |
| Read-only root, all capabilities dropped, no-new-privileges | Limit filesystem mutation and privilege gain; seccomp/AppArmor engine defaults stay enabled. |
| Private IPC and cgroup namespaces | No shared host IPC objects or host cgroup view. PID/network namespaces remain isolated. |
| 2 CPUs, 8 GiB memory by default, memory-swap equal to memory, 2,048 PIDs | Bound CPU, RAM, swap and fork exhaustion. Proxy limits are 0.5 CPU, 256 MiB and 64 PIDs each. |
| nofile 4,096; core 0; fsize 16 GiB | Bound descriptors, suppress core dumps and bound individual files without excluding large Windows scratch files. |
| `/tmp` 256 MiB and `/run` 16 MiB tmpfs, noexec/nosuid/nodev | Bound small temporary state and prevent direct execution/device use there. Large scanner TMPDIR stays on its bounded-by-monitor data volume. |
| Explicit nonrecursive bind mounts | Avoid exposing nested host mounts; only required code/inputs/tools are read-only and the particular tool's state is writable. Requires an engine supporting `bind-recursive=disabled`. |
| Scanner IPv6 disabled; isolated bridge gateway mode | Remove direct host bridge access, including link-local IPv6, independently of proxy settings. |
| No engine log driver | Avoid a second unbounded copy of scanner output in the engine's storage. |
| Fresh home and temporary directory per invocation; home/configuration read-only | Prevent configuration/plugin persistence outside the deliberate cache. |
| Engine user namespace default, never `--userns=host` | Preserve rootless or daemon `userns-remap` when configured; `run.isolation.securityOptions` records the engine setting. Docker has no portable per-run remapping switch. Remapped bind ownership must be validated on the actual engine. |

Docker bind mounts do not offer portable noexec/nosuid/nodev flags. Put the data root on a
filesystem mounted nosuid,nodev and, where scanner compatibility permits, noexec; noexec
also prevents executing pinned reference binaries if `tools/` shares that mount. Do not
invent unsupported bind flags or disable security profiles to make a run pass. Container
arguments use `/bench/...` instead of home directory paths; Linux bind-mount metadata may
still reveal source path names. No credentials or host scanner settings are inherited.

**Egress.** Each tool has its own internal bridge network with `isolated` IPv4/IPv6 gateway modes and
proxy with a fixed tool policy;
request authentication cannot impersonate another tool. Names include the process ID and a random session
suffix. Startup removes containers and networks left by dead bench processes, including
each tool's network; resources owned by live processes remain untouched. Scanners have no
external DNS forwarder, have IPv6 disabled in their network namespace, and get a fixed
`proxy` hosts entry. Ordinary Docker `--internal` still permits reaching host bridge services;
[isolated gateway mode](https://docs.docker.com/engine/network/port-publishing/) removes the
host bridge address. Docker versions before 28 are refused, not silently trusted. Offline/extraction containers
use `--network none`. Proxies listen only on their internal interface, publish no host
ports, and have a separate exit network. Host/interface CIDRs are passed into the proxy so
public addresses on directly connected local IPv4/IPv6 networks are refused too.

Only CONNECT to canonical DNS names on port 443 is accepted. Literal/alternate numeric
addresses, trailing dots, private/special IPv4, non-global/special IPv6 (including mapped
IPv4, NAT64 and 6to4), mixed public/private DNS answers and second DNS resolution are
blocked. Plain HTTP, upgrade, oversized/smuggled CONNECT requests and request bodies are
refused. The first TLS ClientHello must name the authorized host; this is an encrypted
tunnel, not TLS interception or inspection of subsequent HTTP content. Fragmented or
unusual ClientHellos may fail closed and need investigation with the pinned clients.

Each proxy bounds clients (128), headers (8 KiB / 10 seconds), DNS (5 seconds), tunnel idle
time (120 seconds), lifetime (10 minutes) and its log (16 MiB, then stops). Requests and
refusals are logged to `egress-TOOL.jsonl`. Resume appends to these logs, retaining earlier
evidence and counting it toward the same 16 MiB ceiling. A denial, pending request or stopped/unreadable
proxy makes the corresponding execution fail, even if the scanner exits zero. Log checks
are conservative observations, not proof that a compromised scanner attempted no other
traffic. Public NAT/hairpin addresses of the user's router cannot be discovered reliably
from local interfaces: a firewall must deny those destinations if present.

`egress.json` is an enforced initial allowlist proposal. A list restricts a tool; `null`
explicitly permits public destinations; a missing/invalid tool entry denies everything.
The proposed hosts come from these public documents:

- [Trivy connectivity](https://trivy.dev/docs/latest/advanced/air-gap/): default OCI registry
  endpoints/CDNs and Maven Central. Update checks are disabled by the runner. Custom Maven
  repositories and alternate registry mirrors are intentionally not broadly allowed.
- [Grype configuration](https://oss.anchore.com/docs/reference/grype/configuration/):
  `grype.anchore.io`, plus the Anchore database download host `toolbox-data.anchore.io`.
- [OSV-Scanner data sources](https://github.com/google/osv-scanner/blob/v2.7.1/README.md) and
  [offline databases](https://google.github.io/osv-scanner/usage/offline-mode/): OSV/deps.dev,
  the OSV storage bucket, and documented public package registries. Shared storage hosts
  permit more than the OSV bucket because CONNECT cannot constrain an encrypted URL path.

VigieVuln uses dozens of providers under `lib/providers/` (distribution advisories, MSRC,
OSV, NVD, registries, CMS sources, hashes, EOL, and upstream/CDN redirects). A small static
list would silently remove evidence if failures were ignored. It explicitly uses `null`
(public-only) here; a maintained full list is possible, but must track providers and their
redirects and be tested for every selected corpus lane. Allowlist failures remain failures;
review logs and documentation before extending a list. No automatic broadening occurs.

**Persistence and remaining trust.** Dedicated per-tool caches remain writable and are
reused, including VigieVuln's `caches/vigievuln/state/cache.sqlite` and XDG caches. VigieVuln's
home `config.json` is masked by a host-owned read-only empty file. Existing home caches are
not migrated into the new layout; offline scans need fresh preparation. Every cache file's
name, mode, size and timestamp, plus bounded JSON metadata, is recorded before/after a scan.
These are observations, not authentication: an attacker can restore size/mtime or poison a
database that exploits the next contained invocation. A suspect cache must be discarded
before a trustworthy rerun. A compromised scanner can also fabricate findings, omit
vulnerabilities, or exfiltrate the code/data it is explicitly allowed to read to permitted
public services. Isolation protects the host boundary, not the truth of scanner claims.

One run at a time owns `.bench-run.lock` under the data root. Container shutdown is checked
before host processing, and cleanup targets only this session. After an interrupted run,
inspect/stop its recorded engine resources before manually removing a stale lock. Do not
reuse its caches as trusted evidence. Engine loss stops further launches and retains the
lock rather than guessing that a scanner has stopped. `--ephemeral` does not remove inputs
when network startup/lock acquisition or shutdown fails.

The storage guard retains the default 30 GB ceiling (`VIGIEVULN_BENCH_MAX_GB`) and stops a
scan two gigabytes earlier, but periodic measurement is **not a hard aggregate byte/inode
quota**. Put the data directory on a dedicated quota-limited filesystem to protect the
machine from bursts, many small files and other disk users. Bind quotas and host firewall
configuration require host/engine administration and are not installed by this bench.
Image building/package installation also remains part of the trusted engine/tool supply
chain; the base digest does not pin the apt repository snapshot.

**Validation boundary.** The security review used only constructed fixtures, local sockets,
a fake resolver and a recording `VIGIEVULN_BENCH_DOCKER` script. No corpus was downloaded,
unpacked or scanned. A two-member extraction fixture (one regular manifest and one symlink)
is retained in `security.test.js`: the pre-hardening extractor returned success with one
retained member; acquisition now fails and writes no receipt for the partial tree. Existing comparison fixtures retain their counts: alias
reconciliation 3 common / 0 one-sided, erratum expansion 2 common / 1 erratum, and the partial
coverage fixture 1 common / 1 absent from VigieVuln. A refused preparation fixture produces
0 completed and 2 failed records; no offline scan runs after its preparation fails. No change was run against a real engine. Before a real corpus run,
the orchestrator must validate image building, all generated flags, mount ownership under
rootless/remapping, read-only configuration compatibility, database warm/offline reuse,
proxy interface binding and readiness, external DNS isolation, cross-network denial,
ClientHello compatibility, allowlist completeness, resource enforcement and cleanup after
kill/disconnection. Unsupported engine controls must fail, not fall back to weaker ones.
Run the focused checks with a writable data root and TMPDIR:

```sh
node --test tools/bench/*.test.js
```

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

Every run writes `summary.md` beside its report. `--summary-out docs/BENCH.md` also writes
it to a file kept in the repository, so that a diff of that file shows what a change of the
scanner broke or gained. Everything in it is recomputed from `comparison.json`, for the
`recommended` lane (the other lanes are in `report.md`). It holds, in this order:

- a headline: on how many inputs and rows of the perimeter, the share of the findings that
  at least two reference tools agree on that VigieVuln reports (rounded down, with the
  counts), how many of them it misses and how many it sets aside with a stated reason; the
  findings each tool reports on the inputs it read, and how many inputs each read; the
  findings VigieVuln reports that no reference reports;
- one line per row of the perimeter, then one line per project further down, with the same
  columns: the agreement measure first, the findings missed, the findings of each of the
  four tools side by side, and VigieVuln's own. A tool that could not read an input is named
  as such (`failed`, `nothing read`, `not supported`), never counted as zero; an input
  VigieVuln did not read says so on its line, and what the references agree on there
  counts as missed. A VigieVuln report takes part whatever completeness it states, unmarked;
- every finding VigieVuln misses, with what the run's data shows about it (who lists the
  component at that version);
- what VigieVuln sets aside: grouped by the status and reason its report states, with the
  tools that report them and the ones two references or more agree on;
- what one tool alone reports, for each of the four: that tool's opinion, counted under the
  first explanation the run's data supports (an erratum's list of CVEs, a withdrawn or
  disputed record, a component the other tools do not list at that version, no fix under
  the status the tool states), or else as listed by another tool that does not report it;
- how to reproduce the figures, then the check: whether the perimeter is proven, the
  expectations met, nothing lost or regressed since the previous run and nothing every
  reference reports absent from VigieVuln, with one line per point to look at where
  `verdict.json` has one entry per lane and advisory.

The agreement measure: on an input that at least two references read to the end (status
`completed`), the findings two of them or more report, errata apart. `comparison.json`
carries it per input and lane as `agreement`: the references taking part, `agreed`,
`reported` (those VigieVuln reports) and `vigievulnReport`; `null` when fewer than two
references read the input. Each tool's findings are its reconciled findings less its errata
(`canonicalCount` − `errata` in `inventories`).

What is absent from VigieVuln's findings is counted in three parts. **Noted** (set aside):
VigieVuln's own report lists the advisory for that package as an observation, with the
status and reason it states (`advisoryObservations`: a kernel advisory attached to a package
of header files, a status the distribution has not decided), or keeps a finding in `cve[]` set
aside with its `suppressionStatus` and `suppressedReason` (an older kernel that does not run,
a CVE the distribution dismisses, a package from another archive no record decides), or states
it in a warning or a source limitation: a C/C++ product whose NVD configurations or CVE
records could not be evaluated for its version (`conancenter-product-configurations-undetermined`,
`conancenter-product-records-undetermined`, every record the warning's `productAssessment`
lists), a malicious-package advisory not applied to a package the project resolves from
elsewhere (it covers every advisory of that package the reference itself labels malicious:
an OSV `MAL-` record, GitHub's "Malware in …"). The bench
reads that from the report, it holds no list of its own. **One reference**: a single reference reports it.
**Several**: two or more do. `comparison.json` carries the same three counts per input
(`absentNoted`, `absentOneReference`, `absentSeveralReferences`) and, on each difference
VigieVuln noted, `notedByVigieVuln`.

### Checking the isolation on a machine

`node tools/bench/isolation-check.js` starts the bench networks and runs probes inside a real
scanner container, online and offline: a service of the machine by each of its addresses, the
engine's default bridge, a cloud metadata address, the internet directly, a public and several
private hosts through the proxy, and a write to each mounted place. It prints what happened
and what had to happen, and exits 0 only when every probe behaves as required. Run it once on
a new machine or engine before trusting the bench with untrusted inputs.

## Pins

`corpus.json` plus `corpus.d/*.json` describe input provenance, purpose, `covers`, and
commit/platform digest/file checksum. Existing cached inputs are hash checked by `--reuse`;
changes to acquisition fields trigger reacquisition, while descriptive edits do not. Replaced
receipts are preserved in the run's `replaced-inputs/` directory.
A changed source commit invalidates its old archive checksum; acquisition records the new one.

```sh
node tools/bench/run.js --repin --dry-run --inputs uv,vite
node tools/bench/run.js --repin [--as-of YYYY-MM-DD] [--inputs a,b]
```

Default date: 30 UTC days ago, inclusive through 23:59:59Z. Sources use one GitHub
commits request per input, on `branch` or the endpoint's default branch. Anonymous
unless `GITHUB_TOKEN` is set. Rate limits stop immediately, with the remaining count;
there are no retries. Requests use the checked public HTTPS transport, at most five redirects,
a 30-second request deadline, 10 MB metadata bodies and bounded JSON parsing. Credentials are
removed across redirect origins. Successful pins already resolved are retained unless dry-run.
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
Unknown reliability cannot satisfy an expectation. A report is incomplete only when
VigieVuln or a source it needed failed; an unlocked project, an end-of-life system or
an SBOM input gives a complete report that states its limits, so the corpus expects
`"incomplete": false` for them in every lane.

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

## Corpus

`corpus.json` and `corpus.d/*.json` contain the independently maintained families, including
source trees, registry images and file inputs. Pins, provenance, licences, coverage and size
ceilings belong to each input. Run `--validate` to check the combined corpus without network
access; no fixed input count is assumed.

Windows images are scanned by VigieVuln only: the reference tools do not assess Windows
security updates, which is recorded as *not supported*, never as zero.

## How findings are compared

A finding is a component, its version and a vulnerability identifier. Before comparing:

- A distribution's own record of a CVE (`DEBIAN-CVE-…`, `ALPINE-CVE-…`, `UBUNTU-CVE-…`) is
  that CVE. The namespace a tool puts before a distribution package (`alpine/`, `rhel/`,
  `redhat/`) is dropped, as are a Go or Composer leading `v` and an RPM epoch of zero.
- Two findings on the same component and version are the same finding when their
  identifiers or aliases meet (one tool names the CVE, another the GHSA).
- A record's `upstream` list naming exactly one CVE (a Chainguard `CGA-…` record: the CVE
  and its GHSA, which Grype reports apart on Wolfi) pairs its other identifiers with that
  CVE, from the fetched records and from the findings that carry the list. A list naming
  several CVEs joins nothing, nor does an identifier two lists pair with different CVEs.
- A file a reference names by its own catalogue name (Grype's `php-cli` at
  `/usr/local/bin/php`) is VigieVuln's binary component at the same path and version when
  the products are compatible (a CPE product of the reference, the same name, or a name
  extending the other with `-…`). Only file-identified (`generic`, `binary`) components.
- Not resolved: Trivy's `NSWG-ECO-…` identifiers; no record of the run gives their
  CVE or GHSA.
- An erratum (RHSA, DLA, USN…) whose record lists the CVE it covers states one finding per
  CVE. One that lists none, and tracker entries without CVE, are counted apart per tool.
- VigieVuln states an unfixed distribution status once per source package, with the
  installed packages it concerns: it is read once per installed package, as the others
  state it.
- A VigieVuln report takes part whatever completeness it states; failed, timed-out,
  empty and unsupported scans are excluded, never converted to zero.

The report gives, per input and lane: what VigieVuln and at least one reference both state,
what only VigieVuln states, what at least one reference states and VigieVuln does not, and
within the latter what *every* reference states. It also gives one line per reference.
Each difference carries a candidate cause computed from the inventories (component not
inventoried, inventoried at another version, inventoried and advisory not reported).

## Real-engine validation still required

No real container engine was available for this port. The stub tests establish generated
arguments and host behavior, not Docker enforcement or pinned-client compatibility.
From this worktree, the orchestrator can run this exact two-input smoke test (it downloads
and scans inputs; it was **not run** during the port):

```sh
export PATH=/home/da9pings/.nvm/versions/node/v24.22.2/bin:$PATH
export TMPDIR=/home/da9pings/vv-tmp/pl/benchsec2/tmp
export VIGIEVULN_BENCH_DATA=/home/da9pings/vv-tmp/pl/benchsec2/engine-smoke
export VIGIEVULN_BENCH_CONTAINER=on
mkdir -p "$TMPDIR" "$VIGIEVULN_BENCH_DATA"
node tools/bench/run.js --inputs nodegoat,alpine \
  --tools vigievuln,trivy,grype,osv-scanner --modes recommended,offline \
  --reuse --timeout-seconds 600 --alias-limit 20 \
  > "$VIGIEVULN_BENCH_DATA/smoke.log" 2>&1 &
bench_pid=$!
echo "Bench PID: $bench_pid"
```

While that process is running and its networks have appeared, record their configuration
in the same shell (cleanup removes them at exit):

```sh
for network in $(docker network ls --format '{{.Name}}' --filter "name=vigievuln-bench-${bench_pid}-"); do
  docker network inspect "$network"
done > "$VIGIEVULN_BENCH_DATA/network-inspect.json"
for container in $(docker ps --format '{{.Names}}' --filter "name=vigievuln-bench-${bench_pid}-"); do
  docker inspect "$container"
done > "$VIGIEVULN_BENCH_DATA/container-inspect.json"
wait "$bench_pid"
echo "Bench exit: $?"
```

Check the following against the saved evidence, not just the final exit code:

- The selected inputs produce 16 scan records (2 inputs × 4 tools × 2 lanes), plus version
  checks and OSV preparation. Investigate every failed/not-run/empty/partial record and its
  reason; missing databases or denied egress cannot count as clean. `summary.md`, reports,
  comparison, baseline and verdict are present. A subset normally exits **1** because the
  full perimeter remains unproven; **2** denotes an orchestration/configuration error.
- `run.json` records Linux Docker 28+, image identity and isolation settings. Each
  `egress-TOOL.jsonl` has a listening event for the tool and requested/allowed pairs naming
  checked public addresses. There must be no unexplained refused/failed/pending request,
  stopped proxy or truncated log. Verify pinned Go/Node TLS greetings, CDN redirects and
  allowlist completeness. The allowlist remains provisional; do not broaden it automatically.
- `docker network inspect` shows four distinct per-process tool bridges, `Internal: true`,
  `EnableIPv6: false`, and both `com.docker.network.bridge.gateway_mode_ipv4` and
  `com.docker.network.bridge.gateway_mode_ipv6` set to `isolated`. Only the corresponding
  tool and its proxy may share a tool bridge. Proxies also join the per-process exit bridge;
  scanners do not. No published proxy ports. Check actual denial of host bridge services,
  private/link-local/metadata addresses, external DNS and cross-tool access with a synthetic
  probe under the generated scanner settings. Inspect flags alone cannot prove denial.
- Scanner writable binds are exactly its record's `output/`, `tmp/TOOL`, and
  `caches/TOOL` (including XDG and VigieVuln state submounts). `/tmp` and `/run` are bounded
  tmpfs. The home and configuration, input trees, pinned tools, and required VigieVuln code
  plus resolved linked `node_modules` are read-only. The orchestrator record parent, run
  directory, `.git`, host home, unrelated checkout files and engine socket are absent.
  Proxies can write only their own log; extraction/packing can write only their explicit
  destination plus output/tmp. Verify with a synthetic write probe, including config masks.
- Build the Dockerfile and validate all flags, nested read-only mounts, UID/GID ownership
  with the actual rootless/userns-remap configuration, resource ceilings and scanner startup.
  Test database preparation followed by the offline lane (`--network none`), not just an
  online success. A Node/dependency or scanner incompatibility must fail, never use the host.
- After completion, no resources from this PID remain and `.bench-run.lock` is removed.
  Separately exercise interrupt, timeout, scanner/client kill and engine disconnection.
  Failure to confirm shutdown must retain the lock, block launches and prevent ephemeral
  deletion. Validate resume (unchanged checkpoint bytes, only missing triples execute,
  earlier egress logs retained), replay, and dead-process tool-network cleanup while a
  different live bench uses a separate data root. A stale lock requires inspection and
  manual clearance; never remove another live process's lock.

This two-input command does not exercise the file lane or every provider. Before relying
on those lanes, also validate ZIP/XZ/GZ member extraction with generated fixtures under the
real engine, file/SBOM/disk runner compatibility, and the relevant provider allowlists.
Host quota/firewall setup, kernel/engine escape resistance, cache authenticity, public NAT
hairpin denial and truthfulness of scanner output remain outside what these tests prove.
