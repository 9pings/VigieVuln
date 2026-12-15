'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { write, json } = require('./core');
const { previousRuns, compareBaseline } = require('./baseline');
const { provePerimeter, expectations } = require('./perimeter');
const { verdict } = require('./verdict');
const { canonicalize, compare, findingKey } = require('./normalize');

const visible = s => String(s ?? '').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const escape = s => visible(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cell = s => visible(s ?? 'N/A').replace(/[&<>\[\]`*_\\|]/g, c => `&#${c.charCodeAt(0)};`).replace(/[\x00-\x1f\x7f]/g, ' ');
const BY_ECOSYSTEM = ['common', 'commonAll', 'onlyVigieVuln', 'missedByVigieVuln', 'missedByAllReferences'];
const COUNTS = ['common', 'commonAll', 'onlyVigieVuln', 'missedByVigieVuln', 'missedByAllReferences', 'absentNoted', 'absentOneReference', 'absentSeveralReferences'];

// The findings the references agree on: on an input that at least two references read to the end, those that two of
// them or more report (errata apart, as in the comparison), and how many of them VigieVuln reports. Measured whether or
// not VigieVuln produced a report, so that a VigieVuln scan that failed counts against it.
function agreement(documents, statuses) {
  const keys = d => new Set(d.findings.filter(f => !f.erratum).map(findingKey));
  const references = documents.filter(d => d.tool !== 'vigievuln' && statuses[d.tool] === 'completed');
  if (references.length < 2) return null;
  const own = documents.find(d => d.tool === 'vigievuln' && ['completed', 'partial'].includes(statuses[d.tool]));
  const seen = new Map();
  for (const d of references) for (const key of keys(d)) seen.set(key, (seen.get(key) || 0) + 1);
  const agreed = [...seen].filter(([, n]) => n > 1).map(([key]) => key), reported = own ? keys(own) : new Set();
  return { references: references.map(d => d.tool), vigievulnReport: Boolean(own), agreed: agreed.length,
    reported: agreed.filter(key => reported.has(key)).length };
}

function regressionSections(proof, baseline, broken, outcome) {
  const sections = [];
  const table = (title, headers, rows) => sections.push({ title, headers, rows });
  table('Perimeter proof', ['Perimeter', 'Inputs', 'Recommended proof', 'By lane: scanned; components; findings; common / only / absent / absent by all', 'Missing'],
    proof.map(r => [r.label, r.inputs.join(', ') || 'none', `${r.proven ? 'proven' : 'NOT PROVEN'} ${r.provenInputs.length}/${r.minimum}`,
      Object.entries(r.lanes).map(([lane, c]) => `${lane}: ${c.scanned} (${c.incomplete} incomplete); ${c.components ?? 'N/A'}; ${c.findings ?? 'N/A'}; ${[c.common, c.onlyVigieVuln, c.missedByVigieVuln, c.missedByAllReferences].map(n => n ?? 'N/A').join(' / ')} (${c.compared} compared, ${c.notCompared} unavailable)`).join('; '),
      r.missing.map(m => `${m.input || r.id}: ${m.reason}`).join('; ')]));
  table('Against the previous run', ['Input', 'Lane', 'Lost findings', 'Gained findings', 'Components lost / gained', 'Status / reliability', 'Duration ratio', 'Reference / detail'],
    baseline.map(r => [r.input, r.mode, r.comparable ? r.lost.length : 'N/A', r.comparable ? r.gained.length : 'N/A',
      r.comparable ? `${r.componentsLost.length} / ${r.componentsGained.length}` : 'N/A',
      `${r.statusChange || r.statusAfter || 'N/A'}; reliable ${r.reliabilityBefore ?? 'unknown'} → ${r.reliabilityAfter ?? 'unknown'}`,
      r.durationRatio == null ? 'N/A' : r.durationRatio.toFixed(2) + '×', [r.reference, r.reason].filter(Boolean).join('; ')]));
  table('Previous-run finding differences (lost first)', ['Input / lane', 'Direction', 'Difference ID', 'Component / version / advisory', 'Human verdict'],
    ['lost', 'gained'].flatMap(direction => baseline.flatMap(r => r[direction].map(d => [r.input + ' / ' + r.mode, direction, d.id,
      `${d.ecosystem}:${d.component}@${d.version} / ${d.identifier}`, d.verdict.verdict]))));
  table('Previous-run component differences', ['Input / lane', 'Direction', 'Component / version'],
    ['Lost', 'Gained'].flatMap(direction => baseline.flatMap(r => r['components' + direction].map(c =>
      [r.input + ' / ' + r.mode, direction.toLowerCase(), `${c.ecosystem}:${c.component}@${c.version}`]))));
  table('Broken expectations', ['Input / lane', 'Expectation', 'Expected', 'Actual'],
    broken.map(e => [e.input + ' / ' + e.mode, e.expectation, JSON.stringify(e.expected), JSON.stringify(e.actual)]));
  table(`Verdict: ${outcome.exitCode}`, ['Reason', 'Input / lane', 'Identifiers'], outcome.reasons.map(r =>
    [r.reason, [r.input, r.mode].filter(Boolean).join(' / '), [r.perimeter, r.id, r.identifier, r.expectation].filter(Boolean).join('; ')]));
  return {
    md: sections.flatMap(s => [`## ${s.title}`, '', '| ' + s.headers.map(cell).join(' | ') + ' |', '| ' + s.headers.map(() => '---').join(' | ') + ' |',
      ...s.rows.map(r => '| ' + r.map(cell).join(' | ') + ' |'), ...(s.rows.length ? [] : ['None.']), '']),
    html: sections.map(s => `<h2>${escape(s.title)}</h2><table><thead><tr>${s.headers.map(h => `<th>${escape(h)}</th>`).join('')}</tr></thead><tbody>${s.rows.map(r => `<tr>${r.map(c => `<td>${escape(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>${s.rows.length ? '' : '<p>None.</p>'}`).join(''),
  };
}

function render(run, results, aliases, adjudication, runDir, options = {}) {
  for (const value of [run, results, aliases, adjudication]) require('./container').checkData(value);
  if (!Array.isArray(run.inputs) || !Array.isArray(run.modes) || !Array.isArray(results) ||
      run.inputs.length * run.modes.length * Math.max(1, results.length) > 20000000) throw Error('Report work limit');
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
        errata: d.findings.filter(f => f.erratum).length,
        duplicatesRemoved: d.duplicateCount, scanReliable: d.scanReliable, notes: d.notes })),
      unresolvedAliases: canonical.unresolved.length, agreement: agreement(canonical.documents, statuses), ...comparison });
  }
  const totals = Object.create(null);
  for (const mode of run.modes) {
    const eligible = rows.filter(r => r.mode === mode && r.comparable);
    const byEcosystem = Object.create(null), pairwise = Object.create(null);
    for (const row of eligible) {
      for (const [eco, counts] of Object.entries(row.byEcosystem)) {
        byEcosystem[eco] ||= Object.fromEntries(BY_ECOSYSTEM.map(k => [k, 0]));
        for (const key of BY_ECOSYSTEM) byEcosystem[eco][key] += counts[key] || 0;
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
  const baseline = compareBaseline(run, results, aliases, adjudication, previousRuns(run, { baseline: run.options?.baseline, ...options }));
  const perimeter = provePerimeter(run, results, rows, json(path.join(__dirname, 'perimeter.json')), aliases);
  const broken = expectations(run, results, aliases);
  const outcome = verdict({ perimeter, expectations: broken, baseline, rows });
  const sections = regressionSections(perimeter, baseline, broken, outcome);
  const comparison = { schema: 'vigievuln-bench-comparison/2', run, totals, rows, perimeter, baseline, expectations: broken, verdict: outcome };
  write(path.join(runDir, 'baseline.json'), baseline);
  write(path.join(runDir, 'verdict.json'), outcome);
  write(path.join(runDir, 'comparison.json'), comparison);
  require('./summary').write(comparison, runDir);
  const intro = 'Observed disagreements are not correctness verdicts. A finding is a component, its version and a vulnerability identifier, after reconciling aliases. "Common" is reported by VigieVuln and by at least one reference; "Absent from VigieVuln" by at least one reference and not by VigieVuln; "by all references" by every reference that completed. A VigieVuln report takes part whatever completeness it states. Failed, timed-out, empty-inventory and unsupported scans are excluded, never converted to zero. Errata and tracker entries (DLA, USN, RHSA, TEMP…) are counted apart: one tool reports the erratum where another reports its CVE.';
  const limits = 'This bench does not measure exploitability, report usefulness, false-positive rates or true recall. Human adjudication is required. Native parsers, development scopes and default advisory sources differ. The offline lane runs inside a hardened container with --network none. Failure to establish containment prevents execution; there is no host fallback.';
  const notes = run.notes || [];
  const md = ['# VigieVuln reference comparison', '', `Run: ${cell(run.id)}. Worktree: ${cell(run.worktree?.head || 'unknown')}.`, '', intro, '', ...notes.flatMap(note => [cell(note), '']), ...sections.md, '## Against the reference tools', '',
    '| Input | Lane | Participants | Common | VigieVuln only | Absent from VigieVuln | …noted by VigieVuln | …by one reference | …by several | …by all references | Errata apart (per tool) |', '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |',
    ...rows.map(r => `| ${cell(r.input)} | ${cell(r.mode)} | ${cell(r.comparable ? r.participants.join(', ') : 'not comparable: ' + Object.entries(r.statuses).filter(([, s]) => s !== 'completed').map(([t, s]) => `${t} ${s}`).join(', '))} | ${cell(r.common)} | ${cell(r.onlyVigieVuln)} | ${cell(r.missedByVigieVuln)} | ${cell(r.absentNoted)} | ${cell(r.absentOneReference)} | ${cell(r.absentSeveralReferences)} | ${cell(r.missedByAllReferences)} | ${r.comparable ? cell(Object.entries(r.errata).filter(([, n]) => n).map(([t, n]) => `${t} ${n}`).join(', ') || '—') : 'N/A'} |`), '',
    '## Totals by lane, reference and ecosystem', ''];
  for (const [mode, total] of Object.entries(totals)) {
    md.push(`### ${cell(mode)}: ${total.comparableInputs} comparable inputs (${total.incompleteVigieVulnInputs} with an incomplete VigieVuln report), ${total.excludedInputs} excluded`, '',
      '| Against | Inputs | Reported by both | VigieVuln only | Reference only |', '| --- | ---: | ---: | ---: | ---: |',
      ...Object.entries(total.pairwise).map(([tool, c]) => `| ${cell(tool)} | ${c.inputs} | ${c.both} | ${c.onlyVigieVuln} | ${c.onlyReference} |`), '',
      '| Ecosystem | Common | VigieVuln only | Absent from VigieVuln | …by all references |', '| --- | ---: | ---: | ---: | ---: |',
      `| all | ${cell(total.common)} | ${cell(total.onlyVigieVuln)} | ${cell(total.missedByVigieVuln)} | ${cell(total.missedByAllReferences)} |`,
      ...Object.entries(total.byEcosystem).map(([eco, c]) => `| ${cell(eco)} | ${c.common} | ${c.onlyVigieVuln} | ${c.missedByVigieVuln} | ${c.missedByAllReferences} |`), '');
  }
  md.push('## Execution and inventory', '', '| Input / lane | Tool | Status | Components | Raw → reconciled findings | Detail |', '| --- | --- | --- | ---: | ---: | --- |');
  for (const row of rows) for (const record of row.records) {
    const inv = row.inventories.find(i => i.tool === record.tool);
    md.push(`| ${cell(row.input)} / ${cell(row.mode)} | ${cell(record.tool)} | ${cell(record.status)} | ${inv ? `${inv.components}${inv.inventoryComplete ? '' : ' (lower bound)'}` : 'N/A'} | ${inv ? `${inv.rawCount} → ${inv.canonicalCount}` : 'N/A'} | ${cell(record.reason || '')} |`);
  }
  const idNote = "IDs can change when alias coverage differs: baseline comparison uses both runs' aliases; reference comparison uses the current run's aliases. Check aliasCoverage and both difference files before carrying an adjudication across IDs.";
  md.push('', '## Sampled differences for human review', '', 'Absent from VigieVuln first, the ones reported by most references first; 40 per input/lane. All differences are in comparison.json and report.html. Enter verdicts in the shared adjudication.json. ' + idNote, '');
  const order = (a, b) => (a.direction === b.direction ? 0 : a.direction === 'missedByVigieVuln' ? -1 : 1) || b.present.length - a.present.length || a.id.localeCompare(b.id);
  for (const row of rows) {
    if (!row.differences.length) continue;
    md.push(`### ${cell(row.input)} / ${cell(row.mode)}`, '', '| Difference ID | Component / version / advisory | Direction | Reported by | Candidate causes | Human verdict |', '| --- | --- | --- | --- | --- | --- |');
    for (const d of row.differences.slice().sort(order).slice(0, 40)) {
      md.push(`| ${d.id.slice(0, 12)} | ${cell(`${d.ecosystem}:${d.component}@${d.version} / ${d.identifier}`)} | ${cell(d.direction)} | ${cell(d.present.join(', '))} | ${cell([...new Set(d.causes.map(c => c.cause + (c.tool ? ` (${c.tool})` : '')))].join('; '))} | ${cell(d.verdict.verdict)} |`);
    }
    md.push('');
  }
  md.push('## Limits', '', limits, '', 'Alias lookup coverage: ' + cell(JSON.stringify(run.aliasCoverage || {})), '');
  require('./container').writeRegular(path.join(runDir, 'report.md'), md.join('\n'));
  const serialized = JSON.stringify({ totals, rows: rows.map(r => ({ ...r, records: r.records.map(({ execution, databasesBefore, databasesAfter, acquisition, ...rest }) => rest) })) }, (key, value) => typeof value === 'string' ? visible(value) : value).replace(/</g, '\\u003c');
  const html = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>VigieVuln reference comparison</title>
<style>body{font:16px system-ui;margin:2rem;color:#17212b;background:#fafafa}table{border-collapse:collapse;width:100%;margin:1rem 0}td,th{border:1px solid #bbb;padding:.45rem;text-align:left;vertical-align:top}th{background:#e8eef5}pre{white-space:pre-wrap;overflow-wrap:anywhere}input{padding:.5rem;width:80%}details{margin:.7rem 0}</style>
<h1>VigieVuln reference comparison</h1><p>${escape(intro)}</p>${notes.map(note => `<p>${escape(note)}</p>`).join('')}<p>${escape(limits)}</p><p>Run ${escape(run.id)}</p>
${sections.html}
<h2>Totals</h2><pre>${escape(JSON.stringify(totals, null, 2))}</pre><p>${escape(idNote)}</p>
<label>Filter inputs or differences <input id="filter" type="search"></label><main id="rows"></main>
<script type="application/json" id="data">${serialized}</script><script>
const data=JSON.parse(document.getElementById('data').textContent); const root=document.getElementById('rows');
const el=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n};
for(const row of data.rows){const box=el('section');box.append(el('h2',row.input+' / '+row.mode));
box.append(el('pre',JSON.stringify({statuses:row.statuses,participants:row.participants,common:row.common,onlyVigieVuln:row.onlyVigieVuln,missedByVigieVuln:row.missedByVigieVuln,missedByAllReferences:row.missedByAllReferences,pairwise:row.pairwise,errata:row.errata,byEcosystem:row.byEcosystem},null,2)));
for(const [title,value] of [['Execution records',row.records],['Inventories and before/after counts',row.inventories],['Differences and human verdicts',row.differences]]){const d=el('details');d.append(el('summary',title+(Array.isArray(value)?' ('+value.length+')':'')));d.ontoggle=()=>{if(d.open&&d.childElementCount<2)d.append(el('pre',JSON.stringify(value,null,2)))};box.append(d)}root.append(box)}
document.getElementById('filter').oninput=e=>{const q=e.target.value.toLowerCase();for(const n of root.children)n.hidden=!n.textContent.toLowerCase().includes(q)};
</script></html>`;
  require('./container').writeRegular(path.join(runDir, 'report.html'), html);
  return comparison;
}
module.exports = { render, escape, cell, agreement };
