'use strict';

const { hasReport } = require('./baseline');
const { canonicalize } = require('./normalize');

function provePerimeter(run, results, comparisons, perimeter, aliases = []) {
  return perimeter.rows.map(row => {
    const inputs = (run.corpusInputs || run.inputs).filter(i => i.covers?.includes(row.id)).map(i => i.id);
    const lanes = Object.fromEntries(run.modes.map(mode => {
      const records = results.filter(r => inputs.includes(r.input) && r.mode === mode && r.tool === 'vigievuln');
      const reports = records.filter(r => hasReport(r) && ['completed', 'partial'].includes(r.status));
      const compared = comparisons.filter(r => inputs.includes(r.input) && r.mode === mode && r.comparable);
      return [mode, { scanned: reports.length, incomplete: reports.filter(r => r.status === 'partial').length,
        components: reports.length ? reports.reduce((n, r) => n + r.normalized.components.length, 0) : null,
        findings: reports.length ? reports.reduce((n, r) => n + (comparisons.find(c => c.input === r.input && c.mode === mode)?.inventories?.find(i => i.tool === 'vigievuln')?.canonicalCount ?? canonicalize([r.normalized], aliases).documents[0].findings.length), 0) : null,
        compared: compared.length, notCompared: inputs.length - compared.length,
        ...Object.fromEntries(['common', 'onlyVigieVuln', 'missedByVigieVuln', 'missedByAllReferences', 'absentNoted', 'absentOneReference', 'absentSeveralReferences']
          .map(k => [k, compared.length ? compared.reduce((n, r) => n + r[k], 0) : null])) }];
    }));
    const provenInputs = inputs.filter(id => results.some(r => r.input === id && r.mode === 'recommended' &&
      r.tool === 'vigievuln' && hasReport(r) && r.normalized.inventoryComplete === true && r.normalized.components.length > 0));
    const missing = inputs.filter(id => !provenInputs.includes(id)).map(input => {
      const record = results.find(r => r.input === input && r.mode === 'recommended' && r.tool === 'vigievuln');
      return { input, reason: !record ? 'scan not run (recommended)' : !hasReport(record) ? `scan failed (${record.status})` : record.normalized.inventoryComplete !== true ? 'inventory export missing' : 'empty inventory' };
    });
    if (inputs.length < row.minimum) missing.push({ input: null, reason: `no input: ${row.minimum - inputs.length} more required` });
    return { ...row, inputs, lanes, provenInputs, proven: provenInputs.length >= row.minimum, missing };
  });
}
function expectations(run, results, aliases = []) {
  const broken = [];
  for (const input of run.inputs.filter(i => i.expect)) for (const mode of run.modes) {
    const record = results.find(r => r.input === input.id && r.mode === mode && r.tool === 'vigievuln');
    if (!hasReport(record)) {
      broken.push({ input: input.id, mode, expectation: 'report', expected: input.expect, actual: record?.status || 'not-run' }); continue;
    }
    const doc = canonicalize([record.normalized], aliases).documents[0];
    for (const key of ['components', 'findings']) if (input.expect[key] !== undefined && doc[key].length < input.expect[key]) {
      broken.push({ input: input.id, mode, expectation: key, expected: input.expect[key], actual: doc[key].length });
    }
    if (input.expect.incomplete !== undefined) {
      const actual = doc.scanReliable === false ? true : doc.scanReliable === true ? false : null;
      if (actual !== input.expect.incomplete) broken.push({ input: input.id, mode, expectation: 'incomplete', expected: input.expect.incomplete, actual });
    }
  }
  return broken;
}
module.exports = { provePerimeter, expectations };
