'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { ROOT, json, digest } = require('./core');
const { recordOutput, optionalJson, directoryEntries } = require('./container');
const { canonicalize, componentKey, findingKey, normalize } = require('./normalize');

const pin = input => input?.commit || input?.digest;
const hasReport = record => !!record?.normalized && ['completed', 'partial', 'empty-inventory'].includes(record.status);
function runDirectory(id, root = path.join(ROOT, 'runs')) {
  const dir = path.resolve(root, id);
  if (path.dirname(dir) !== path.resolve(root) || !fs.existsSync(path.join(dir, 'run.json')) ||
      fs.realpathSync(dir) !== dir) throw Error(`Not a run under the data root: ${id}`);
  return dir;
}
function previousRuns(run, { root = path.join(ROOT, 'runs'), baseline, renormalize = false } = {}) {
  const dirs = baseline ? [runDirectory(baseline, root)] : (fs.existsSync(root) ? directoryEntries(root)
    .filter(e => e.isDirectory()).map(e => path.join(root, e.name)).filter(d => fs.existsSync(path.join(d, 'run.json'))) : []);
  return dirs.map(dir => ({ dir, run: json(path.join(dir, 'run.json')) }))
    .filter(candidate => candidate.run.id !== run.id && candidate.run.startedAt < run.startedAt)
    .sort((a, b) => b.run.startedAt.localeCompare(a.run.startedAt) || b.run.id.localeCompare(a.run.id))
    .map(candidate => {
      const file = path.join(candidate.dir, 'results.json');
      const results = fs.existsSync(file) ? require('./core').attachDocuments(candidate.dir, json(file)) : [];
      if (renormalize) for (const record of results.filter(hasReport)) {
        const input = candidate.run.inputs.find(i => i.id === record.input);
        const dir = recordOutput(candidate.dir, record);
        const raw = path.join(dir, 'raw.json'), inventory = path.join(dir, 'inventory.cdx.json');
        if (!input) throw Error('Saved scan input missing from baseline');
        record.normalized = normalize(record.tool, require('./container').readJson(raw, require('./container').SCANNER_OUTPUT), optionalJson(inventory, require('./container').SCANNER_OUTPUT), input);
      }
      const aliases = path.join(candidate.dir, 'aliases.json');
      return { ...candidate, results, aliases: fs.existsSync(aliases) ? json(aliases) : [] };
    });
}
function compareBaseline(run, results, aliases, adjudication, candidates) {
  const rows = [];
  for (const input of run.inputs) for (const mode of run.modes) {
    const current = results.find(r => r.input === input.id && r.mode === mode && r.tool === 'vigievuln');
    const available = candidates.map(candidate => ({ ...candidate,
      input: candidate.run.inputs.find(i => i.id === input.id),
      record: candidate.results.find(r => r.input === input.id && r.mode === mode && r.tool === 'vigievuln'),
    })).filter(c => hasReport(c.record));
    const prior = available.find(c => pin(input) && pin(c.input) === pin(input));
    const row = { input: input.id, mode, pin: pin(input), reference: prior?.run.id || null,
      comparable: false, lost: [], gained: [], componentsLost: [], componentsGained: [] };
    rows.push(row);
    if (!prior) {
      row.reason = available.length ? 'Pin differs; no comparison' : 'No earlier VigieVuln report for this input and lane';
      row.previousPin = pin(available[0]?.input); continue;
    }
    row.statusBefore = prior.record.status; row.statusAfter = current?.status || 'not-run';
    row.statusChange = row.statusBefore === row.statusAfter ? null : `${row.statusBefore} → ${row.statusAfter}`;
    row.reliabilityBefore = prior.record.normalized.scanReliable;
    row.reliabilityAfter = current?.normalized?.scanReliable ?? null;
    row.durationRatio = prior.record.execution?.durationMs > 0 && current?.execution?.durationMs >= 0
      ? current.execution.durationMs / prior.record.execution.durationMs : null;
    row.scanRegressed = prior.record.status === 'completed' && (!hasReport(current) || current.status === 'empty-inventory');
    if (!hasReport(current)) { row.reason = 'Current VigieVuln report unavailable; finding/component changes unknown'; continue; }
    // Canonicalise both runs together: an alias newly learned today must not manufacture a loss and a gain.
    const [before, after] = canonicalize([prior.record.normalized, current.normalized], [...prior.aliases, ...aliases]).documents;
    const delta = (a, b, key) => { const known = new Set(b.map(key)); return a.filter(f => !known.has(key(f))); };
    const finding = direction => f => {
      const id = digest(findingKey(f));
      return { ...f, id, direction, verdict: adjudication.verdicts?.[id] || { verdict: 'unreviewed' } };
    };
    // A loss the current report accounts for is not a regression: VigieVuln now states the advisory with a reason, the
    // finding came from a test fixture it now lists as not read, or an erratum now folds into its CVEs' own findings.
    const notedAfter = new Map((after.observations || []).map(o => [findingKey(o), o]));
    const afterKeys = new Set(after.findings.map(findingKey)), fixtureDirs = (after.fixtureDirs || []).map(dir => `/${dir}/`);
    const afterErrata = new Set(after.findings.flatMap(f => [f.viaErratum, f.erratum ? f.rawIdentifier : null].filter(Boolean).map(id => JSON.stringify([f.component, f.version, id]))));
    const explain = f => {
      const note = notedAfter.get(findingKey(f));
      if (note) return { code: note.code || note.status || 'noted', reason: note.reason || null };
      const locations = (f.locations || []).filter(l => typeof l === 'string' && l);
      if (fixtureDirs.length && locations.length && locations.every(l => fixtureDirs.some(dir => `/${l.replace(/^\/+/, '')}`.includes(dir))))
        return { code: 'test-fixture', reason: 'Read from a test fixture directory the current report lists as not read.' };
      if (f.viaErratum && afterErrata.has(JSON.stringify([f.component, f.version, f.viaErratum])))
        return { code: 'erratum-scoped', reason: 'The erratum is still reported; its CVE list now holds only the CVEs the distribution\'s own records state for this release.' };
      if (Array.isArray(f.covers) && f.covers.length && f.covers.every(id => afterKeys.has(findingKey({ ...f, identifier: id }))))
        return { code: 'erratum-folded', reason: 'The erratum now folds into the findings of its CVEs, all reported.' };
      return null;
    };
    row.lost = delta(before.findings, after.findings, findingKey).map(f => { const explained = explain(f);
      return { ...finding('lost')(f), ...(explained ? { explained } : {}) }; });
    row.gained = delta(after.findings, before.findings, findingKey).map(finding('gained'));
    row.componentsLost = delta(before.components, after.components, componentKey);
    row.componentsGained = delta(after.components, before.components, componentKey);
    row.before = { components: before.components.length, findings: before.findings.length };
    row.after = { components: after.components.length, findings: after.findings.length };
    row.comparable = true;
  }
  return rows;
}
module.exports = { pin, hasReport, runDirectory, previousRuns, compareBaseline };
