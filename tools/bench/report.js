'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { write } = require('./core');
const { canonicalize, compare } = require('./normalize');

const escape = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cell = s => String(s ?? 'N/A').replace(/\|/g, '\\|').replace(/[\r\n]/g, ' ');
const COUNTS = ['common', 'commonAll', 'onlyVigieVuln', 'missedByVigieVuln', 'missedByAllReferences'];

function render(run, results, aliases, adjudication, runDir) {
  const rows = [];
  for (const input of run.inputs) for (const mode of run.modes) {
    const records = results.filter(r => r.input === input.id && r.mode === mode);
    const documents = records.filter(r => r.normalized).map(r => r.normalized);
    const canonical = canonicalize(documents, aliases);
    const statuses = Object.fromEntries(records.map(r => [r.tool, r.status]));
    const comparison = compare(canonical.documents, statuses, adjudication);
    // The component lists stay in each scan's normalized.json: here, their size only.
    rows.push({ input: input.id, mode, statuses, records: records.map(({ normalized, ...r }) => r),
      inventories: canonical.documents.map(d => ({ tool: d.tool, components: d.components.length,
        inventoryComplete: d.inventoryComplete, rawCount: d.rawCount, canonicalCount: d.findings.length,
        duplicatesRemoved: d.duplicateCount, scanReliable: d.scanReliable, notes: d.notes })),
      unresolvedAliases: canonical.unresolved.length, ...comparison });
  }
  const totals = {};
  for (const mode of run.modes) {
    const eligible = rows.filter(r => r.mode === mode && r.comparable);
    const byEcosystem = {}, pairwise = {};
    for (const row of eligible) {
      for (const [eco, counts] of Object.entries(row.byEcosystem)) {
        byEcosystem[eco] ||= Object.fromEntries(COUNTS.map(k => [k, 0]));
        for (const key of COUNTS) byEcosystem[eco][key] += counts[key] || 0;
      }
      for (const [tool, counts] of Object.entries(row.pairwise)) {
        pairwise[tool] ||= { inputs: 0, both: 0, onlyVigieVuln: 0, onlyReference: 0 };
        pairwise[tool].inputs++;
        for (const key of ['both', 'onlyVigieVuln', 'onlyReference']) pairwise[tool][key] += counts[key];
      }
    }
    totals[mode] = { comparableInputs: eligible.length, excludedInputs: rows.filter(r => r.mode === mode && !r.comparable).length,
      incompleteVigieVulnInputs: eligible.filter(r => r.vigievulnIncomplete).length,
      ...Object.fromEntries(COUNTS.map(k => [k, eligible.length ? eligible.reduce((n, r) => n + r[k], 0) : null])), byEcosystem, pairwise };
  }
  const comparison = { schema: 'vigievuln-bench-comparison/2', run, totals, rows };
  write(path.join(runDir, 'comparison.json'), comparison);
  const intro = 'Observed disagreements are not correctness verdicts. A finding is a component, its version and a vulnerability identifier, after reconciling aliases. "Common" is reported by VigieVuln and by at least one reference; "Absent from VigieVuln" by at least one reference and not by VigieVuln; "by all references" by every reference that completed. A VigieVuln report marked incomplete takes part and is flagged (†). Failed, timed-out, empty-inventory and unsupported scans are excluded, never converted to zero. Errata and tracker entries (DLA, USN, RHSA, TEMP…) are counted apart: one tool reports the erratum where another reports its CVE.';
  const limits = 'This bench does not measure exploitability, report usefulness, false-positive rates or true recall. Human adjudication is required. Native parsers, development scopes and default advisory sources differ. The offline lane blocks networking with a Linux user/network namespace; when unavailable it is marked blocked.';
  const notes = run.notes || [];
  const md = ['# VigieVuln reference comparison', '', `Run: ${run.id}. Worktree: ${run.worktree?.head || 'unknown'}.`, '', intro, '', ...notes.flatMap(note => [note, '']),
    '| Input | Lane | Participants | Common | VigieVuln only | Absent from VigieVuln | …by all references | Errata apart (per tool) |', '| --- | --- | --- | ---: | ---: | ---: | ---: | --- |',
    ...rows.map(r => `| ${r.input} | ${r.mode} | ${r.comparable ? r.participants.map(t => t === 'vigievuln' && r.vigievulnIncomplete ? t + '†' : t).join(', ') : 'not comparable: ' + Object.entries(r.statuses).filter(([, s]) => s !== 'completed').map(([t, s]) => `${t} ${s}`).join(', ')} | ${cell(r.common)} | ${cell(r.onlyVigieVuln)} | ${cell(r.missedByVigieVuln)} | ${cell(r.missedByAllReferences)} | ${r.comparable ? cell(Object.entries(r.errata).filter(([, n]) => n).map(([t, n]) => `${t} ${n}`).join(', ') || '—') : 'N/A'} |`), '',
    '## Totals by lane, reference and ecosystem', ''];
  for (const [mode, total] of Object.entries(totals)) {
    md.push(`### ${mode}: ${total.comparableInputs} comparable inputs (${total.incompleteVigieVulnInputs} with an incomplete VigieVuln report), ${total.excludedInputs} excluded`, '',
      '| Against | Inputs | Reported by both | VigieVuln only | Reference only |', '| --- | ---: | ---: | ---: | ---: |',
      ...Object.entries(total.pairwise).map(([tool, c]) => `| ${tool} | ${c.inputs} | ${c.both} | ${c.onlyVigieVuln} | ${c.onlyReference} |`), '',
      '| Ecosystem | Common | VigieVuln only | Absent from VigieVuln | …by all references |', '| --- | ---: | ---: | ---: | ---: |',
      `| all | ${cell(total.common)} | ${cell(total.onlyVigieVuln)} | ${cell(total.missedByVigieVuln)} | ${cell(total.missedByAllReferences)} |`,
      ...Object.entries(total.byEcosystem).map(([eco, c]) => `| ${eco} | ${c.common} | ${c.onlyVigieVuln} | ${c.missedByVigieVuln} | ${c.missedByAllReferences} |`), '');
  }
  md.push('## Execution and inventory', '', '| Input / lane | Tool | Status | Components | Raw → reconciled findings | Detail |', '| --- | --- | --- | ---: | ---: | --- |');
  for (const row of rows) for (const record of row.records) {
    const inv = row.inventories.find(i => i.tool === record.tool);
    md.push(`| ${row.input} / ${row.mode} | ${record.tool} | ${record.status} | ${inv ? `${inv.components}${inv.inventoryComplete ? '' : ' (lower bound)'}` : 'N/A'} | ${inv ? `${inv.rawCount} → ${inv.canonicalCount}` : 'N/A'} | ${cell(record.reason || '')} |`);
  }
  md.push('', '## Sampled differences for human review', '', 'Absent from VigieVuln first, the ones reported by most references first; 40 per input/lane. All differences are in comparison.json and report.html. IDs are stable across runs; enter verdicts in the shared adjudication.json.', '');
  const order = (a, b) => (a.direction === b.direction ? 0 : a.direction === 'missedByVigieVuln' ? -1 : 1) || b.present.length - a.present.length || a.id.localeCompare(b.id);
  for (const row of rows) {
    if (!row.differences.length) continue;
    md.push(`### ${row.input} / ${row.mode}`, '', '| Difference ID | Component / version / advisory | Direction | Reported by | Candidate causes | Human verdict |', '| --- | --- | --- | --- | --- | --- |');
    for (const d of row.differences.slice().sort(order).slice(0, 40)) {
      md.push(`| ${d.id.slice(0, 12)} | ${cell(`${d.ecosystem}:${d.component}@${d.version} / ${d.identifier}`)} | ${d.direction} | ${d.present.join(', ')} | ${cell([...new Set(d.causes.map(c => c.cause + (c.tool ? ` (${c.tool})` : '')))].join('; '))} | ${cell(d.verdict.verdict)} |`);
    }
    md.push('');
  }
  md.push('## Limits', '', limits, '', 'Alias lookup coverage: ' + JSON.stringify(run.aliasCoverage || {}), '');
  fs.writeFileSync(path.join(runDir, 'report.md'), md.join('\n'));
  const serialized = JSON.stringify({ totals, rows: rows.map(r => ({ ...r, records: r.records.map(({ execution, databasesBefore, databasesAfter, acquisition, ...rest }) => rest) })) }).replace(/</g, '\\u003c');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>VigieVuln reference comparison</title>
<style>body{font:16px system-ui;margin:2rem;color:#17212b;background:#fafafa}table{border-collapse:collapse;width:100%;margin:1rem 0}td,th{border:1px solid #bbb;padding:.45rem;text-align:left;vertical-align:top}th{background:#e8eef5}pre{white-space:pre-wrap;overflow-wrap:anywhere}input{padding:.5rem;width:80%}details{margin:.7rem 0}</style>
<h1>VigieVuln reference comparison</h1><p>${escape(intro)}</p>${notes.map(note => `<p>${escape(note)}</p>`).join('')}<p>${escape(limits)}</p><p>Run ${escape(run.id)}</p>
<h2>Totals</h2><pre>${escape(JSON.stringify(totals, null, 2))}</pre>
<label>Filter inputs or differences <input id="filter" type="search"></label><main id="rows"></main>
<script type="application/json" id="data">${serialized}</script><script>
const data=JSON.parse(document.getElementById('data').textContent); const root=document.getElementById('rows');
const el=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n};
for(const row of data.rows){const box=el('section');box.append(el('h2',row.input+' / '+row.mode));
box.append(el('pre',JSON.stringify({statuses:row.statuses,participants:row.participants,common:row.common,onlyVigieVuln:row.onlyVigieVuln,missedByVigieVuln:row.missedByVigieVuln,missedByAllReferences:row.missedByAllReferences,pairwise:row.pairwise,errata:row.errata,byEcosystem:row.byEcosystem},null,2)));
for(const [title,value] of [['Execution records',row.records],['Inventories and before/after counts',row.inventories],['Differences and human verdicts',row.differences]]){const d=el('details');d.append(el('summary',title+(Array.isArray(value)?' ('+value.length+')':'')));d.ontoggle=()=>{if(d.open&&d.childElementCount<2)d.append(el('pre',JSON.stringify(value,null,2)))};box.append(d)}root.append(box)}
document.getElementById('filter').oninput=e=>{const q=e.target.value.toLowerCase();for(const n of root.children)n.hidden=!n.textContent.toLowerCase().includes(q)};
</script></html>`;
  fs.writeFileSync(path.join(runDir, 'report.html'), html);
  return comparison;
}
module.exports = { render, escape };
