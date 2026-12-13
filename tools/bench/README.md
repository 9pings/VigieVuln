# Comparison bench

Runs VigieVuln and three reference scanners (Trivy, Grype, OSV-Scanner, pinned by version and
checksum) on the same pinned inputs, and compares what each reports. It is a development
tool: it is not part of the npm package and the ordinary test suite does not run it.

It answers one question: *for the same input, which findings does each tool state, and where
do they differ?* It does not measure exploitability, false-positive rates or true recall: a
difference is something to look at, not a verdict. Verdicts are entered by a person in
`adjudication.json` of the data directory and are kept across runs.

## Running

```sh
export VIGIEVULN_BENCH_DATA=/path/outside/the/repository   # default: ~/vigievuln-bench-data
export VIGIEVULN_BENCH_TOOLS=/path/with/trivy-grype-osv-scanner   # optional: reuse local executables

node tools/bench/run.js --validate          # check the corpus description, no network
node tools/bench/run.js --list
node tools/bench/run.js --reuse             # every input, every tool, both lanes
node tools/bench/run.js --reuse --inputs alpine,nodegoat --tools vigievuln,trivy
node tools/bench/run.js --report $VIGIEVULN_BENCH_DATA/runs/RUN_ID [--renormalize]
node --test tools/bench/bench.test.js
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
`--report … --renormalize` recomputes the comparison of a finished run from the raw outputs
with the current rules, without scanning again.

## Corpus

`corpus.json`: 17 source trees (Maven, Gradle with and without lock, npm, pnpm, Ruby, Composer,
Poetry, Pipenv, uv, NuGet, Go, WordPress, Laravel, mixed) pinned by commit, and 9 images
(Debian, Ubuntu, Alpine current and end-of-life, UBI, distroless, three Windows) pinned by
digest. To add one: a public input with a full commit or image digest, its origin, licence,
the reason it is there and conservative size ceilings; then `--validate`.

Windows images are scanned by VigieVuln only: the reference tools do not assess Windows
security updates, which is recorded as *not supported*, never as zero.

## How findings are compared

A finding is a component, its version and a vulnerability identifier. Before comparing:

- A distribution's own record of a CVE (`DEBIAN-CVE-…`, `ALPINE-CVE-…`, `UBUNTU-CVE-…`) is
  that CVE. The namespace a tool puts before a distribution package (`alpine/`, `rhel/`,
  `redhat/`) is dropped, as are a Go or Composer leading `v` and an RPM epoch of zero.
- Two findings on the same component and version are the same finding when their
  identifiers or aliases meet (one tool names the CVE, another the GHSA).
- An erratum (RHSA, DLA, USN…) whose record lists the CVE it covers states one finding per
  CVE. One that lists none, and tracker entries without CVE, are counted apart per tool.
- VigieVuln states an unfixed distribution status once per source package, with the
  installed packages it concerns: it is read once per installed package, as the others
  state it.
- A VigieVuln report marked incomplete takes part and is flagged; failed, timed-out,
  empty and unsupported scans are excluded, never converted to zero.

The report gives, per input and lane: what VigieVuln and at least one reference both state,
what only VigieVuln states, what at least one reference states and VigieVuln does not, and
within the latter what *every* reference states. It also gives one line per reference.
Each difference carries a candidate cause computed from the inventories (component not
inventoried, inventoried at another version, inventoried and advisory not reported).
