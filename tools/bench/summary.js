'use strict';
// The one-page summary of a run: a line per row of the perimeter, to see at a glance whether something broke.
// Everything it shows is in comparison.json; nothing is computed here but sums.
const { writeRegular } = require('./container');
const path = require('node:path');

const cell = value => require('./report').cell(value ?? '—');

function summarize(comparison) {
  const { run, perimeter = [], baseline = [], verdict, expectations = [] } = comparison;
  const lane = run.modes.includes('recommended') ? 'recommended' : run.modes[0];
  const versions = Object.entries(run.versions || {}).map(([tool, v]) => `${tool} ${v.version || '?'}`).join(', ');
  const previous = new Map();
  for (const row of baseline.filter(b => b.mode === lane)) previous.set(row.input, row);
  const lines = ['# Bench summary', '',
    `Run ${cell(run.id)} (${cell(String(run.startedAt).slice(0, 10))}), VigieVuln at commit \`${cell(String(run.worktree?.head || '').slice(0, 12))}\`${run.worktree?.status ? ' with local changes' : ''}.`,
    `Tools: ${cell(versions || 'not recorded')}. Lane shown: \`${cell(lane)}\`. Isolation: ${run.isolation ? `containers (${cell(run.isolation.image)})` : 'not recorded'}.`,
    `Inputs: ${run.inputs.length} of the ${(run.corpusInputs || run.inputs).length} in the corpus. Verdict: **${verdict?.exitCode === 0 ? 'pass' : 'fail'}**${verdict?.reasons?.length ? ` (${verdict.reasons.length} reasons, see verdict.json)` : ''}.`, '',
    'A row is proven when enough of its inputs were scanned to the end by VigieVuln with a non-empty inventory. "Common" is reported by VigieVuln and at least one reference tool; "absent" by a reference and not by VigieVuln; "by all" by every reference that completed. These are differences to look at, not verdicts on who is right.', '',
    '| Perimeter | Proven | Inputs scanned | Components | Findings | Common | VigieVuln only | Absent | …by all | Since previous run |',
    '| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |'];
  let proven = 0;
  for (const row of perimeter) {
    const l = row.lanes?.[lane] || {};
    if (row.proven) proven++;
    const rows = row.inputs.map(id => previous.get(id)).filter(b => b && b.comparable);
    const lost = rows.reduce((n, b) => n + b.lost.length, 0), gained = rows.reduce((n, b) => n + b.gained.length, 0);
    const regressed = rows.filter(b => b.scanRegressed).length;
    const since = !rows.length ? 'no earlier run at these pins' : regressed ? `**${regressed} scan(s) regressed**` : lost || gained ? `${lost ? `**−${lost}**` : '−0'} / +${gained}` : 'unchanged';
    const state = row.proven ? 'yes' : `**no**: ${row.inputs.length ? cell((row.missing || []).map(m => `${m.input || row.id}: ${m.reason}`).slice(0, 2).join('; ')) : 'no input'}`;
    lines.push(`| ${cell(row.label)} | ${state} | ${l.scanned ?? 0}/${row.inputs.length}${l.incomplete ? ` (${l.incomplete} said incomplete)` : ''} | ${cell(l.components)} | ${cell(l.findings)} | ${cell(l.common)} | ${cell(l.onlyVigieVuln)} | ${cell(l.missedByVigieVuln)} | ${cell(l.missedByAllReferences)} | ${since} |`);
  }
  lines.push('', `${proven} of ${perimeter.length} rows proven.${expectations.length ? ` ${expectations.length} input expectation(s) broken.` : ''}`, '');
  return lines.join('\n');
}
/** Write summary.md beside the run's report, and to `out` when one is named (a file kept in the repository). */
function write(comparison, runDir, out) {
  const text = summarize(comparison);
  writeRegular(path.join(runDir, 'summary.md'), text);
  if (out) writeRegular(out, text);
  return text;
}
module.exports = { summarize, write };
