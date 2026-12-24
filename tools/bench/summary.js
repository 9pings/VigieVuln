'use strict';
// The summary of a run, kept in the repository (docs/BENCH.md): how VigieVuln compares with the reference tools, first in
// a headline, then a line per row of the perimeter and a line per project; what it misses, what it sets aside with a
// stated reason and what one tool alone reports; the regression check last. Everything it shows is recomputed from
// comparison.json: nothing here is written about a particular result.
const { writeRegular } = require('./container');
const path = require('node:path');

const cell = value => require('./report').cell(value ?? '—');
const TOOLS = [['vigievuln', 'VigieVuln'], ['trivy', 'Trivy'], ['grype', 'Grype'], ['osv-scanner', 'OSV-Scanner']];
const REFERENCES = TOOLS.filter(([tool]) => tool !== 'vigievuln');
const NAME = Object.fromEntries(TOOLS);
const NOT_READ = { 'not-supported': 'not supported', 'empty-inventory': 'nothing read', failed: 'failed', timeout: 'timed out',
  'not-run': 'not run', partial: 'incomplete' };
const MISSED = 'missed-by-vigievuln', SET_ASIDE = 'set-aside-by-vigievuln', ALONE = 'reported-by-one-tool-alone', REVIEWED = 'reviewed-references-wrong';
// Human verdicts (adjudication.json) saying that the finding the references report does not hold.
const REFERENCE_WRONG = new Set(['not-affected', 'inventory-error', 'duplicate']);

/** A count, with thousands separated; anything else is not a count and shows as a dash. */
const fmt = n => Number.isSafeInteger(n) ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : '—';
/** A share rounded down, never up: 13,639 of 13,643 is 99.97%, not 100%. */
function pct(part, whole) {
  if (!whole) return '—';
  if (part === whole) return '100%';
  const digits = part / whole >= 0.999 ? 2 : 1, scale = 10 ** digits;
  return `${(Math.floor(part / whole * 100 * scale) / scale).toFixed(digits)}%`;
}
const plural = (n, one, many = one + 's') => `${fmt(n)} ${n === 1 ? one : many}`;
const toolName = tool => Object.hasOwn(NAME, tool) ? NAME[tool] : String(tool);
const names = tools => { const list = tools.map(toolName); return list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`; };
const link = (n, anchor) => n > 0 ? `[${fmt(n)}](#${anchor})` : fmt(n);
const list = value => Array.isArray(value) ? value.filter(item => item && typeof item === 'object') : [];
const causesOf = d => list(d.causes).filter(c => typeof c.tool === 'string');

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

/** What one input of the lane shown says about each tool and about the findings the references agree on. */
function facts(id, row) {
  const statuses = row?.statuses && typeof row.statuses === 'object' ? row.statuses : {};
  const inventories = list(row?.inventories), differences = list(row?.differences);
  const status = tool => Object.hasOwn(statuses, tool) ? String(statuses[tool]) : 'not-run';
  // The references take part when they completed their scan; VigieVuln's report takes part whatever completeness it states.
  const read = tool => tool === 'vigievuln' ? ['completed', 'partial'].includes(status(tool)) : status(tool) === 'completed';
  const counts = Object.fromEntries(TOOLS.map(([tool]) => {
    const inventory = inventories.find(i => i.tool === tool);
    return [tool, read(tool) && inventory && Number.isSafeInteger(inventory.canonicalCount)
      ? Math.max(0, inventory.canonicalCount - (Number.isSafeInteger(inventory.errata) ? inventory.errata : 0)) : null];
  }));
  const errata = Object.fromEntries(TOOLS.map(([tool]) => [tool, counts[tool] === null ? 0 : inventories.find(i => i.tool === tool)?.errata || 0]));
  const vigievulnFailed = !read('vigievuln');
  let agreement = null;
  const a = row?.agreement;
  if (a && Number.isSafeInteger(a.agreed) && Number.isSafeInteger(a.reported)) {
    // What the references agree on and VigieVuln does not report: set aside with a reason its report states, or missed.
    const absent = differences.filter(d => d.direction === 'missedByVigieVuln' && Array.isArray(d.present) && d.present.length > 1);
    const setAside = vigievulnFailed ? [] : absent.filter(d => d.notedByVigieVuln);
    // Reviewed by a person (adjudication.json): the references are wrong, with the evidence recorded there.
    const reviewed = vigievulnFailed ? [] : absent.filter(d => !d.notedByVigieVuln && REFERENCE_WRONG.has(d.verdict?.verdict));
    const missed = vigievulnFailed ? [] : absent.filter(d => !d.notedByVigieVuln && !REFERENCE_WRONG.has(d.verdict?.verdict));
    agreement = { agreed: a.agreed, reported: vigievulnFailed ? 0 : a.reported, setAside: setAside.length, reviewed: reviewed.length,
      missed: vigievulnFailed ? a.agreed : a.agreed - a.reported - setAside.length - reviewed.length, list: missed, reviewedList: reviewed };
  }
  return { id, row, status, read, counts, errata, vigievulnFailed, agreement, differences: row?.comparable ? differences : [],
    only: row?.comparable && Number.isSafeInteger(row.onlyVigieVuln) ? row.onlyVigieVuln : null };
}

/** The same measures over several inputs: a row of the perimeter, or the whole run. */
function total(list) {
  const measured = list.filter(f => f.agreement);
  const add = key => measured.reduce((n, f) => n + f.agreement[key], 0);
  const tools = Object.fromEntries(TOOLS.map(([tool]) => {
    const read = list.filter(f => f.counts[tool] !== null);
    return [tool, { read: read.length, findings: read.reduce((n, f) => n + f.counts[tool], 0),
      statuses: [...new Set(list.filter(f => f.counts[tool] === null).map(f => f.status(tool)))] }];
  }));
  const compared = list.filter(f => f.only !== null);
  return { inputs: list.length, measured: measured.length, agreed: add('agreed'), reported: add('reported'), setAside: add('setAside'), reviewed: add('reviewed'),
    missed: add('missed'), failed: list.filter(f => f.vigievulnFailed), tools,
    only: compared.length ? compared.reduce((n, f) => n + f.only, 0) : null };
}

const statusWords = statuses => statuses.map(s => Object.hasOwn(NOT_READ, s) ? NOT_READ[s] : s).join(', ') || 'not run';
function toolCell(t, tool) {
  const { read, findings, statuses } = t.tools[tool];
  if (!read) return cell(statusWords(statuses));
  if (read === t.inputs) return fmt(findings);
  // Where VigieVuln has no report, the line says why.
  return `${fmt(findings)} (${read} of ${t.inputs} inputs${tool === 'vigievuln' ? `; ${cell(statusWords(statuses))} on the other${t.inputs - read > 1 ? 's' : ''}` : ''})`;
}
function agreementCell(t) {
  if (!t.measured) return '—';
  const failed = t.failed.filter(f => f.agreement).length;
  return (t.agreed ? `${pct(t.reported, t.agreed)} (${fmt(t.reported)} of ${fmt(t.agreed)}${t.setAside ? `, ${fmt(t.setAside)} set aside` : ''})` : 'none agreed') +
    (failed ? `; ${plural(failed, 'input')} not read by VigieVuln` : '');
}
const measureCells = t => [agreementCell(t), t.measured ? link(t.missed, MISSED) : '—', ...TOOLS.map(([tool]) => toolCell(t, tool)), fmt(t.only)];

/** Why one tool alone reports a finding, when the run's data says: the first that applies. */
const WHY = [
  ['erratum', 'from an erratum\'s list of CVEs', d => Boolean(d.viaErratum)],
  ['withdrawn', 'withdrawn or disputed record', d => Boolean(d.withdrawn || d.disputed)],
  ['inventory', 'component the others do not list at this version',
    d => { const silent = causesOf(d); return silent.length > 0 && silent.every(c => c.cause !== 'inventoried, advisory not reported'); }],
  ['status', 'no fix, under the status the tool states',
    d => d.fix?.stated !== true && typeof d.fix?.state === 'string' && d.fix.state !== '' && d.fix.state.toLowerCase() !== 'fixed'],
  ['listed', 'another tool lists the component and does not report it', () => true],
];
const top = (map, n = 3) => [...map].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, n);
const tally = (map, key, by = 1) => map.set(key, (map.get(key) || 0) + by);
const where = map => top(map).map(([input, n]) => `${input} ${fmt(n)}`).join(', ') + (map.size > 3 ? `, ${plural(map.size - 3, 'more input', 'more inputs')}` : '');

function summarize(comparison) {
  const { run, perimeter = [], baseline = [], verdict, rows: compared = [] } = comparison;
  const lane = run.modes.includes('recommended') ? 'recommended' : run.modes[0];
  const versions = Object.entries(run.versions || {}).map(([tool, v]) => `${tool} ${v.version || '?'}`).join(', ');
  const corpus = new Map((run.corpusInputs || run.inputs).map(input => [input.id, input]));
  const byInput = new Map();
  for (const input of run.inputs) byInput.set(input.id, facts(input.id, compared.find(c => c.input === input.id && c.mode === lane)));
  const of = id => byInput.get(id) || facts(id, null);
  const all = total([...byInput.values()]);
  // The inputs no reference could read and VigieVuln did: what it reports there, no reference can say anything about.
  const unread = [...byInput.values()].filter(f => !f.vigievulnFailed && !REFERENCES.some(([tool]) => f.read(tool)));
  const unreadFindings = unread.reduce((n, f) => n + (f.counts.vigievuln || 0), 0);
  const lines = ['# Bench summary', '',
    `Run ${cell(run.id)} (${cell(String(run.startedAt).slice(0, 10))}), VigieVuln at commit \`${cell(String(run.worktree?.head || '').slice(0, 12))}\`${dirty(run) ? ' with local changes' : ''}.`,
    `Tools: ${cell(versions || 'not recorded')}. Isolation: ${run.isolation ? `containers (${cell(run.isolation.image)})` : 'not recorded'}.`,
    ...(run.rescans || []).map(r => `Rescanned on ${cell(String(r.at).slice(0, 10))} at commit \`${cell(String(r.worktree?.head || '').slice(0, 12))}\`: ` +
      `${plural(r.scans.length, 'scan')} (${cell([...new Set(r.scans.map(x => x.tool))].map(toolName).join(', '))} on ${plural(new Set(r.scans.map(x => x.input)).size, 'input')}), the ones the changes since concern; the other scans are those of run ${cell(r.from)}.`),
    `Inputs: ${run.inputs.length} of the ${(run.corpusInputs || run.inputs).length} in the corpus. Lane shown: \`${cell(lane)}\`; the other lanes are in the run's report.md.`, ''];

  // The headline: the agreement measure, what VigieVuln misses, what each tool reports.
  const failedHere = all.failed.filter(f => f.agreement);
  const notedBy = new Map();
  for (const f of byInput.values()) for (const d of f.differences) if (d.direction === 'missedByVigieVuln' && d.notedByVigieVuln && Array.isArray(d.present)) for (const tool of d.present) tally(notedBy, tool);
  lines.push(`**On ${plural(run.inputs.length, 'input')} covering ${plural(perimeter.length, 'row')} of the perimeter:**`, '');
  if (all.measured) lines.push(
    `- Of the **${fmt(all.agreed)} findings at least two of the reference tools agree on** (on the ${plural(all.measured, 'input')} that two references or more read), VigieVuln **misses ${link(all.missed, MISSED)}**.`,
    `- It reports ${fmt(all.reported)} of them (${pct(all.reported, all.agreed)})` +
      [...(all.setAside ? [`sets ${link(all.setAside, SET_ASIDE)} aside with a reason its report states`] : []),
        ...(all.reviewed ? [`does not report ${link(all.reviewed, REVIEWED)} that a review of the publisher's own data shows the references report wrongly`] : [])]
        .map((part, i, parts) => (i === parts.length - 1 ? ', and ' : ', ') + part).join('') + '.' +
      (failedHere.length ? ` It did not read ${plural(failedHere.length, 'of these inputs', 'of these inputs')}: what the references agree on there counts as missed.` : ''));
  else lines.push('- No input was read by two references: no finding can be agreed on.');
  lines.push(`- It reports **${plural(all.only ?? 0, 'finding')} that no reference reports** on the same input ([one tool alone](#${ALONE}))` +
    (unread.length ? `, and ${fmt(unreadFindings)} on the ${plural(unread.length, 'input')} that no reference could read.` : '.'));
  if (all.failed.length) lines.push(`- **It did not read ${plural(all.failed.length, 'input')}**: ${cell(all.failed.map(f => `${f.id} (${statusWords([f.status('vigievuln')])})`).join(', '))}.`);
  lines.push('', `| | ${TOOLS.map(([, label]) => label).join(' | ')} |`, '| --- | ---: | ---: | ---: | ---: |',
    `| Findings reported, on the inputs each tool read | ${TOOLS.map(([tool]) => all.tools[tool].read ? fmt(all.tools[tool].findings) : '—').join(' | ')} |`,
    `| Inputs read, of ${run.inputs.length} | ${TOOLS.map(([tool]) => fmt(all.tools[tool].read)).join(' | ')} |`,
    `| Of these findings, [set aside by VigieVuln](#${SET_ASIDE}) with a stated reason | — | ${REFERENCES.map(([tool]) => all.tools[tool].read ? fmt(notedBy.get(tool) || 0) : '—').join(' | ')} |`, '');

  // One line per row of the perimeter.
  const header = first => [`| ${first} | Agreed by two references or more: VigieVuln reports | Missed | ${TOOLS.map(([, label]) => label).join(' | ')} | VigieVuln only |`];
  lines.push('## By row of the perimeter', '', ...header('Perimeter | Inputs').map(h => h),
    '| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const row of perimeter) {
    const t = total((row.inputs || []).map(of));
    const inputs = !t.inputs ? 'none' : t.measured === t.inputs || !t.measured ? String(t.inputs) : `${t.inputs} (${t.measured} measured)`;
    lines.push(`| ${cell(row.label)} | ${inputs} | ${measureCells(t).join(' | ')} |`);
  }
  const errata = TOOLS.filter(([tool]) => all.tools[tool].read).map(([tool, label]) => [label, [...byInput.values()].reduce((n, f) => n + f.errata[tool], 0)]).filter(([, n]) => n);
  lines.push('', '### Reading the figures', '',
    '- **A finding** is a component, its version and a vulnerability identifier, after reconciling the names the tools give to the same advisory.',
    `  An erratum or a tracker's temporary entry (DLA, USN, RHSA, TEMP…) that names its CVEs counts as those CVEs; one that does not is counted apart and is in none of these figures${errata.length ? ` (${errata.map(([label, n]) => `${label} ${fmt(n)}`).join(', ')})` : ''}.`,
    '- A tool **read** an input when its scan completed with at least one component inventoried.',
    '- **Agreed by two references or more**: on an input that at least two references read (a *measured* input), a finding two of them or more report. The share is rounded down.',
    `- **Missed**: agreed, and neither among VigieVuln's findings nor [set aside](#${SET_ASIDE}) by it with a stated reason.`,
    '- **VigieVuln, Trivy, Grype, OSV-Scanner**: the findings each tool reports on the inputs it read; "(1 of 2 inputs)" when it read only some of them. A tool that read none is named as such (failed, nothing read, not supported), never counted as zero.',
    '- **VigieVuln only**: reported by VigieVuln and by none of the references that read the input.',
    '- **—**: fewer than two references read the input, so nothing on it can be agreed on; under VigieVuln only, no reference read it.',
    '- An input that belongs to several rows of the perimeter counts in each of them.', '',
    'These are differences between tools, not verdicts on who is right.', '');

  // What VigieVuln misses: every finding, with what the run's data says about it.
  const missedList = [...byInput.values()].flatMap(f => f.agreement?.list.map(d => [f, d]) || []);
  const failedList = failedHere.filter(f => f.agreement.agreed);
  lines.push(`## Missed by VigieVuln`, '');
  if (!missedList.length && !failedList.length) lines.push('None: VigieVuln reports, or sets aside with a stated reason, every finding two references or more agree on.', '');
  else {
    const said = (tool, cause) => ({ 'inventoried, advisory not reported': `${toolName(tool)} lists the component at this version and does not report the advisory`,
      'component inventoried at another version': `${toolName(tool)} lists the component at another version`,
      'component not inventoried': `${toolName(tool)} does not list the component` }[cause] || `${toolName(tool)}: ${cause}`);
    lines.push('| Input | Component and version | Advisory | Reported by | What the run\'s data shows | Difference |', '| --- | --- | --- | --- | --- | --- |');
    for (const [f, d] of missedList.slice(0, 100)) {
      const causes = causesOf(d).sort((a, b) => (b.tool === 'vigievuln') - (a.tool === 'vigievuln'));
      lines.push(`| ${cell(f.id)} | ${cell(`${d.component} ${d.version}`)} | ${cell(d.identifier)} | ${cell(names(d.present))} | ${cell(causes.map(c => said(c.tool, c.cause)).join('; ') || '—')} | ${cell(String(d.id || '').slice(0, 12))} |`);
    }
    for (const f of failedList) lines.push(`| ${cell(f.id)} | ${fmt(f.agreement.agreed)} findings | | ${cell(names(f.row?.agreement?.references || []))} | VigieVuln did not read the input (${cell(statusWords([f.status('vigievuln')]))}) | |`);
    if (missedList.length > 100) lines.push('', `And ${fmt(missedList.length - 100)} more, in comparison.json.`);
    lines.push('', 'The difference is the start of the finding\'s identifier in the run\'s comparison.json and report.md.', '');
  }

  // What a review established: the references report a finding the distribution's own data contradicts.
  const reviewedList = [...byInput.values()].flatMap(f => f.agreement?.reviewedList?.map(d => [f, d]) || []);
  if (reviewedList.length) {
    lines.push('## Reviewed: the references are wrong', '', 'Each was looked up in the data of the publisher of the package; the verdict, its rationale and its evidence are in tools/bench/adjudication.json.', '',
      '| Input | Component and version | Advisory | Reported by | Verdict | Why |', '| --- | --- | --- | --- | --- | --- |');
    for (const [f, d] of reviewedList) lines.push(`| ${cell(f.id)} | ${cell(`${d.component} ${d.version}`)} | ${cell(d.identifier)} | ${cell(names(d.present))} | ${cell(d.verdict.verdict)} | ${cell(d.verdict.rationale || '')} |`);
    lines.push('');
  }

  // What VigieVuln sets aside: its report names the advisory for the component and states why it does not count it.
  const notedAll = [...byInput.values()].flatMap(f => f.differences.filter(d => d.direction === 'missedByVigieVuln' && d.notedByVigieVuln && Array.isArray(d.present)).map(d => [f, d]));
  lines.push('## Set aside by VigieVuln', '');
  if (!notedAll.length) lines.push('Nothing: VigieVuln set aside no finding a reference reports.', '');
  else {
    const groups = new Map();
    for (const [f, d] of notedAll) {
      const n = d.notedByVigieVuln, key = n.code ? `code\n${n.code}` : `status\n${n.status}`;
      if (!groups.has(key)) groups.set(key, { n, count: 0, agreed: 0, reasons: new Map(), sources: new Map(), tools: new Map(), inputs: new Map() });
      const g = groups.get(key); g.count++; if (d.present.length > 1) g.agreed++;
      tally(g.reasons, n.reason || ''); tally(g.sources, n.source || ''); tally(g.inputs, f.id);
      for (const tool of d.present) tally(g.tools, tool);
    }
    lines.push(`A reference reports each of these findings; VigieVuln's report names the same advisory for the same component and version, and states why it does not count it as a finding: a status, and a reason when it gives one. They are not counted as missed. ${fmt(notedAll.length)} in all, ${fmt(all.setAside)} of them agreed on by two references or more.`, '',
      '| What VigieVuln\'s report states | Findings | Agreed by two references or more | Reported by | Where |', '| --- | ---: | ---: | --- | --- |');
    for (const g of [...groups.values()].sort((a, b) => b.count - a.count)) {
      const reasons = top(new Map([...g.reasons].filter(([reason]) => reason)), 1), sources = top(new Map([...g.sources].filter(([source]) => source))).map(([source]) => source);
      // One status can state several reasons (Debian, Freexian, Ubuntu, Red Hat ratings): the most frequent is an example.
      const distinct = [...g.reasons.keys()].filter(Boolean).length;
      const what = g.n.code && distinct > 1
        ? `Status ${g.n.status || g.n.code}, ${distinct} reasons stated; the most frequent: ${reasons[0][0]}`
        : g.n.code
        ? `${reasons.map(([r]) => r).join('') || g.n.code} (status ${g.n.status || 'not stated'})`
        : `Status ${g.n.status || 'not stated'}${sources.length ? ` from ${sources.join(', ')}` : ''}${reasons.length ? `; for example: ${reasons[0][0]}` : ''}`;
      lines.push(`| ${cell(what)} | ${fmt(g.count)} | ${fmt(g.agreed)} | ${cell(top(g.tools, 4).map(([tool, n]) => `${toolName(tool)} ${fmt(n)}`).join(', '))} | ${cell(where(g.inputs))} |`);
    }
    const agreedNoted = notedAll.filter(([, d]) => d.present.length > 1);
    if (agreedNoted.length) {
      lines.push('', `The ${plural(agreedNoted.length, 'finding')} two references or more agree on:`, '', '| Input | Component and version | Advisory | Reported by | Status and reason VigieVuln states |', '| --- | --- | --- | --- | --- |');
      for (const [f, d] of agreedNoted.slice(0, 100)) lines.push(`| ${cell(f.id)} | ${cell(`${d.component} ${d.version}`)} | ${cell(d.identifier)} | ${cell(names(d.present))} | ${cell(`${d.notedByVigieVuln.status || 'no status'}: ${d.notedByVigieVuln.reason || d.notedByVigieVuln.code || 'no reason given'}`)} |`);
    }
    lines.push('');
  }

  // What one tool alone reports: that tool's opinion, with what the run's data says about it.
  const alone = new Map(TOOLS.map(([tool]) => [tool, { count: 0, why: new Map(), statuses: new Map(), inputs: new Map() }]));
  for (const f of byInput.values()) for (const d of f.differences) {
    const single = d.direction === 'onlyVigieVuln' || (d.direction === 'missedByVigieVuln' && !d.notedByVigieVuln && d.present?.length === 1);
    if (!single || !Array.isArray(d.present) || !alone.has(d.present[0])) continue;
    const a = alone.get(d.present[0]), why = WHY.find(([, , test]) => test(d))[0];
    a.count++; tally(a.why, why); tally(a.inputs, f.id);
    if (why === 'status') tally(a.statuses, d.fix.state);
  }
  lines.push('## Reported by one tool alone', '',
    'Each of these findings is reported by one tool and by none of the other tools that read the same input: it is that tool\'s opinion alone. ' +
    'A reference\'s are outside the agreement measure; VigieVuln\'s are its "VigieVuln only" figures. Each is counted once, in the first column from the left that the run\'s data supports. ' +
    'The findings VigieVuln sets aside are in the section above, not here.', '',
    `| Tool | Findings | ${WHY.map(([, label]) => label.charAt(0).toUpperCase() + label.slice(1)).join(' | ')} | Where most are |`,
    `| --- | ---: | ${WHY.map(() => '---:').join(' | ')} | --- |`);
  for (const [tool, label] of TOOLS) {
    const a = alone.get(tool);
    if (!all.tools[tool].read) { lines.push(`| ${label} | read no input | ${WHY.map(() => '').join(' | ')} | |`); continue; }
    const whyCell = key => { const n = a.why.get(key) || 0;
      return key === 'status' && n ? `${fmt(n)} (${cell(top(a.statuses, 4).map(([s, k]) => `${s} ${fmt(k)}`).join(', '))})` : fmt(n); };
    lines.push(`| ${label} | ${fmt(a.count)} | ${WHY.map(([key]) => whyCell(key)).join(' | ')} | ${cell(where(a.inputs)) || '—'} |`);
  }
  lines.push('');

  // One line per input, for those who check.
  lines.push('## By project', '', 'One line per input, under each row of the perimeter it belongs to, with the same columns.', '',
    ...header('Project | Pinned at'), '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const row of perimeter) {
    lines.push(`| **${cell(row.label)}** | | | | | | | | |`);
    if (!row.inputs?.length) lines.push('| no input | | | | | | | | |');
    for (const id of row.inputs || []) lines.push(`| ${cell(id)} | ${cell(pinOf(corpus.get(id) || { id }))} | ${measureCells(total([of(id)])).join(' | ')} |`);
  }
  lines.push('');

  lines.push('## Reproducing these figures', '',
    'The inputs are public and pinned (a commit, an image digest or a file checksum, in `tools/bench/corpus.json` and `tools/bench/corpus.d/`); the reference tools are pinned by version and checksum. Every scan runs in a container, see `tools/bench/README.md`.', '',
    '```sh',
    'npm run bench                                          # every input, every tool',
    'node tools/bench/run.js --reuse --inputs webgoat,alpine  # the lines of these inputs',
    'node tools/bench/run.js --report RUN_ID --renormalize    # recompute a run from its kept raw outputs, without scanning',
    '```', '',
    'A run keeps the raw output of each tool for each input, and `comparison.json` lists every difference counted here with its component, version, identifier and the tools that report it. Advisory databases move every day: a later run at the same pins can count more findings for every tool.', '');
  // The regression check, last.
  const todo = points(verdict, perimeter), reasons = verdict?.reasons || [];
  const count = reason => reasons.filter(r => r.reason === reason).length;
  const proven = perimeter.filter(row => row.proven).length;
  const expecting = run.inputs.filter(i => i.expect).length;
  const lanes = run.modes.map(mode => { const rows = baseline.filter(b => b.mode === mode && b.comparable);
    const lost = rows.reduce((n, b) => n + (b.lost?.length || 0), 0), explained = rows.reduce((n, b) => n + (b.lost || []).filter(d => d.explained).length, 0);
    return `${mode}: ${fmt(lost - explained)} lost${explained ? ` (and ${fmt(explained)} the current report accounts for: noted with a reason, test fixtures, errata folded into their CVEs)` : ''}, ${fmt(rows.reduce((n, b) => n + (b.gained?.length || 0), 0))} gained on ${plural(rows.length, 'input')} compared`; });
  const compareable = compared.filter(r => r.comparable).length;
  const checks = [
    ['Every row of the perimeter is proven: enough of its inputs scanned to the end by VigieVuln with a non-empty inventory', proven === perimeter.length, `${proven} of ${perimeter.length} rows`],
    ['Every expectation the corpus states is met', !count('broken-expectation'), `${plural(expecting, 'input')} with expectations, ${plural(count('broken-expectation'), 'entry', 'entries')} not met`],
    ['No VigieVuln scan is worse than in the previous run at the same pins', !count('scan-regressed'), `${plural(count('scan-regressed'), 'scan')} worse`],
    ['No finding is lost since the previous run at the same pins', !count('finding-lost'), lanes.join('; ') || 'no previous run'],
    ['Nothing every reference that read an input reports is absent from VigieVuln', !count('absent-from-vigievuln-all-references'), `${plural(compareable, 'input and lane', 'inputs and lanes')} compared`],
  ];
  lines.push(`## Check: ${verdict?.exitCode === 0 ? 'passed' : `failed, ${plural(todo.length, 'point')} to look at`}`, '',
    'The run is checked against the perimeter, the corpus\'s expectations and the previous run at the same pins, in every lane.', '',
    '| Check | Holds | Detail |', '| --- | :---: | --- |', ...checks.map(([what, holds, detail]) => `| ${what} | ${holds ? 'yes' : '**no**'} | ${cell(detail)} |`), '');
  if (todo.length) lines.push('| Point to look at | Where | What |', '| --- | --- | --- |', ...todo.map(p => `| ${p.map(cell).join(' | ')} |`), '',
    `Each point is one line here and one entry per lane and advisory in verdict.json (${reasons.length} entries).`, '');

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
