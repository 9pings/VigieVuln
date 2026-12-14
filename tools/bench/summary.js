'use strict';
// The summary of a run, kept in the repository: the verdict in plain words, a line per row of the perimeter and a
// line per project with what each tool reported. Everything it shows is in comparison.json; nothing is computed
// here but sums and groupings.
const { writeRegular } = require('./container');
const path = require('node:path');

const cell = value => require('./report').cell(value ?? '—');
const TOOLS = [['vigievuln', 'VigieVuln'], ['trivy', 'Trivy'], ['grype', 'Grype'], ['osv-scanner', 'OSV-Scanner']];
const NOT_READ = { 'not-supported': 'not supported', 'empty-inventory': 'nothing read', failed: 'failed', timeout: 'timed out', 'not-run': 'not run' };

/** The frozen working copy a run is launched from carries a link to node_modules: that is not a change. */
const dirty = run => String(run.worktree?.status || '').split('\n').some(line => line.trim() && line.trim() !== '?? node_modules');

function pinOf(input) {
  const short = value => String(value || '').replace(/^(sha256:)?([0-9a-f]{12})[0-9a-f]*$/, '$1$2');
  if (input.kind === 'source') return `${input.repository} @ ${short(input.commit)}`;
  if (input.kind === 'image') return `${input.repository}${input.tag ? ':' + input.tag : ''} @ ${short(input.digest)}`;
  return `${String(input.url || input.originUrl || '').split('/').pop()} @ sha256:${short(input.sha256)}`;
}

/** The reasons of a verdict, grouped by what a reader has to go and look at. */
function points(verdict, perimeter) {
  const out = [], reasons = verdict?.reasons || [];
  const label = id => perimeter.find(row => row.id === id)?.label || id;
  const grouped = (reason, key) => { const groups = new Map();
    for (const r of reasons.filter(r => r.reason === reason)) { const k = key(r); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(r); }
    return [...groups.values()]; };
  const modes = rows => [...new Set(rows.map(r => r.mode).filter(Boolean))].join(', ');
  // A scan that failed is already named by the row of the perimeter it leaves unproven: its missing report is not a second point.
  const unproven = new Set();
  for (const r of reasons.filter(r => r.reason === 'perimeter-not-proven')) {
    for (const m of r.missing || []) if (m.input) unproven.add(m.input);
    out.push(['Perimeter not proven', label(r.perimeter), (r.missing || []).map(m => `${m.input ? m.input + ': ' : ''}${m.reason}`).join('; ')]);
  }
  for (const rows of grouped('scan-regressed', r => r.input)) out.push(['Scan worse than in the previous run', rows[0].input,
    `${rows[0].before} → ${rows[0].after} (${modes(rows)})`]);
  for (const rows of grouped('broken-expectation', r => r.input + '\n' + r.expectation)) if (!(rows[0].expectation === 'report' && unproven.has(rows[0].input))) out.push(['Expectation not met', rows[0].input,
    `${rows[0].expectation}: expected ${JSON.stringify(rows[0].expected)}, got ${JSON.stringify(rows[0].actual)} (${modes(rows)})`]);
  // The lanes of one input are told apart when they do not hold the same findings (an offline lane without evidence).
  const sameFindings = (reason) => { const perLane = new Map();
    for (const r of reasons.filter(r => r.reason === reason)) { const k = r.input + '\n' + r.mode; if (!perLane.has(k)) perLane.set(k, []); perLane.get(k).push(r); }
    const sets = new Map();
    for (const rows of perLane.values()) { const k = rows[0].input + '\n' + rows.map(r => `${r.component}\n${r.version}\n${r.identifier}`).sort().join('\n');
      if (!sets.has(k)) sets.set(k, []); sets.get(k).push(...rows); }
    return [...sets.values()]; };
  const findings = (title, reason, detail) => { for (const rows of sameFindings(reason)) {
    const ids = new Set(rows.map(r => `${r.component}\n${r.version}\n${r.identifier}`));
    const components = [...new Set(rows.map(r => `${r.component} ${r.version}`))];
    const one = ids.size === 1 ? `${rows[0].identifier} on ${components[0]}` :
      `${ids.size} advisories on ${components.slice(0, 4).join(', ')}${components.length > 4 ? ` and ${components.length - 4} more` : ''}`;
    out.push([title, rows[0].input, one + detail(rows)]);
  } };
  findings('Finding lost since the previous run', 'finding-lost', rows => ` (${modes(rows)})`);
  findings('Absent from VigieVuln, reported by every reference that read the input', 'absent-from-vigievuln-all-references',
    rows => `, reported by ${[...new Set(rows.flatMap(r => r.references || []))].join(', ')} (${modes(rows)})`);
  return out;
}

function summarize(comparison) {
  const { run, perimeter = [], baseline = [], verdict, rows: compared = [] } = comparison;
  const lane = run.modes.includes('recommended') ? 'recommended' : run.modes[0];
  const versions = Object.entries(run.versions || {}).map(([tool, v]) => `${tool} ${v.version || '?'}`).join(', ');
  const previous = new Map();
  for (const row of baseline.filter(b => b.mode === lane)) previous.set(row.input, row);
  const todo = points(verdict, perimeter);
  const lines = ['# Bench summary', '',
    `Run ${cell(run.id)} (${cell(String(run.startedAt).slice(0, 10))}), VigieVuln at commit \`${cell(String(run.worktree?.head || '').slice(0, 12))}\`${dirty(run) ? ' with local changes' : ''}.`,
    `Tools: ${cell(versions || 'not recorded')}. Isolation: ${run.isolation ? `containers (${cell(run.isolation.image)})` : 'not recorded'}.`,
    `Inputs: ${run.inputs.length} of the ${(run.corpusInputs || run.inputs).length} in the corpus. Lane shown: \`${cell(lane)}\`; the other lanes are in the run's report.md.`, '',
    `## Verdict: ${verdict?.exitCode === 0 ? 'pass' : `fail, ${todo.length} point${todo.length === 1 ? '' : 's'} to look at`}`, ''];
  if (todo.length) lines.push('| Point | Where | What |', '| --- | --- | --- |', ...todo.map(p => `| ${p.map(cell).join(' | ')} |`), '',
    `Each point is one line here and one entry per lane and advisory in verdict.json (${verdict.reasons.length} entries).`, '');
  else lines.push('Every row of the perimeter is proven, every expectation is met, nothing was lost since the previous run and nothing reported by every reference is absent from VigieVuln.', '');
  lines.push('## Reading the figures', '',
    'A finding is a component, its version and a vulnerability identifier, after reconciling the names the tools give to the same advisory. A row of the perimeter is proven when enough of its inputs were scanned to the end by VigieVuln with a non-empty inventory.', '',
    '- **Common**: reported by VigieVuln and by at least one reference tool.',
    '- **VigieVuln only**: reported by VigieVuln and by no reference.',
    '- **Absent from VigieVuln**: reported by at least one reference and not among VigieVuln\'s findings, in three parts:',
    '  - **noted**: VigieVuln read the advisory and its report states why it is not a finding (a kernel advisory attached to a package of header files, a status the distribution has not decided);',
    '  - **one reference**: one reference alone reports it, the others that read the input do not;',
    '  - **several**: two references or more report it.',
    '- **†**: VigieVuln\'s report says it is incomplete (an unlocked project, an end-of-life system, a source it could not reach).', '',
    'These are differences to look at, not verdicts on who is right. A tool that could not read an input is named as such, never counted as zero.', '',
    '## By perimeter', '',
    '| Perimeter | Proven | Inputs scanned | Components | Findings | Common | VigieVuln only | Absent: noted | one reference | several | Since previous run |',
    '| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |');
  let proven = 0;
  for (const row of perimeter) {
    const l = row.lanes?.[lane] || {};
    if (row.proven) proven++;
    const rows = row.inputs.map(id => previous.get(id)).filter(b => b && b.comparable);
    const lost = rows.reduce((n, b) => n + b.lost.length, 0), gained = rows.reduce((n, b) => n + b.gained.length, 0);
    const regressed = rows.filter(b => b.scanRegressed).length;
    const since = !rows.length ? 'no earlier run at these pins' : regressed ? `**${regressed} scan(s) regressed**` : lost || gained ? `${lost ? `**−${lost}**` : '−0'} / +${gained}` : 'unchanged';
    const state = row.proven ? 'yes' : `**no**: ${row.inputs.length ? cell((row.missing || []).map(m => `${m.input || row.id}: ${m.reason}`).slice(0, 2).join('; ')) : 'no input'}`;
    lines.push(`| ${cell(row.label)} | ${state} | ${l.scanned ?? 0}/${row.inputs.length}${l.incomplete ? ` (${l.incomplete}†)` : ''} | ${[l.components, l.findings, l.common, l.onlyVigieVuln, l.absentNoted, l.absentOneReference, l.absentSeveralReferences].map(cell).join(' | ')} | ${since} |`);
  }
  lines.push('', `${proven} of ${perimeter.length} rows proven.`, '',
    '## By project', '',
    'One line per input, under each row of the perimeter it proves. The four columns after the components are what each tool reported on that input.', '',
    '| Project | Pinned at | Components | VigieVuln | Trivy | Grype | OSV-Scanner | Common | VigieVuln only | Absent: noted | one reference | several |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  const inputs = new Map((run.corpusInputs || run.inputs).map(input => [input.id, input]));
  for (const row of perimeter) {
    lines.push(`| **${cell(row.label)}** | | | | | | | | | | | |`);
    if (!row.inputs.length) lines.push('| no input | | | | | | | | | | | |');
    for (const id of row.inputs) {
      const r = compared.find(c => c.input === id && c.mode === lane), input = inputs.get(id) || { id };
      if (!r) { lines.push(`| ${cell(id)} | ${cell(pinOf(input))} | not run | | | | | | | | | |`); continue; }
      const reported = TOOLS.map(([tool]) => {
        const status = r.statuses?.[tool], inventory = r.inventories?.find(i => i.tool === tool);
        if (!['completed', 'partial'].includes(status) || !inventory) return (Object.hasOwn(NOT_READ, String(status)) ? NOT_READ[status] : status) || 'not run';
        return inventory.canonicalCount + (status === 'partial' ? '†' : '');
      });
      const own = r.inventories?.find(i => i.tool === 'vigievuln');
      const counts = r.comparable ? [r.common, r.onlyVigieVuln, r.absentNoted, r.absentOneReference, r.absentSeveralReferences] : ['—', '—', '—', '—', '—'];
      lines.push(`| ${cell(id)} | ${cell(pinOf(input))} | ${cell(['completed', 'partial'].includes(r.statuses?.vigievuln) ? own?.components : null)} | ${reported.map(cell).join(' | ')} | ${counts.map(cell).join(' | ')} |`);
    }
  }
  lines.push('', '## Reproducing these figures', '',
    'The inputs are public and pinned (a commit, an image digest or a file checksum, in `tools/bench/corpus.json` and `tools/bench/corpus.d/`); the reference tools are pinned by version and checksum. Every scan runs in a container, see `tools/bench/README.md`.', '',
    '```sh',
    'npm run bench                                          # every input, every tool',
    'node tools/bench/run.js --reuse --inputs webgoat,alpine  # the lines of these inputs',
    'node tools/bench/run.js --report RUN_ID --renormalize    # recompute a run from its kept raw outputs, without scanning',
    '```', '',
    'A run keeps the raw output of each tool for each input, and `comparison.json` lists every difference counted here with its component, version, identifier and the tools that report it. Advisory databases move every day: a later run at the same pins can count more findings for every tool.', '');
  return lines.join('\n');
}
/** Write summary.md beside the run's report, and to `out` when one is named (a file kept in the repository). */
function write(comparison, runDir, out) {
  const text = summarize(comparison);
  writeRegular(path.join(runDir, 'summary.md'), text);
  if (out) writeRegular(out, text);
  return text;
}
module.exports = { summarize, write, points };
