'use strict';

function adjudicated(difference) {
  const verdict = difference.verdict?.verdict;
  return typeof verdict === 'string' && verdict.trim() !== '' && verdict.trim() !== 'unreviewed';
}
function verdict({ perimeter, expectations, baseline, rows }) {
  const reasons = [];
  for (const row of perimeter.filter(r => !r.proven)) reasons.push({ reason: 'perimeter-not-proven',
    input: null, inputs: row.inputs, perimeter: row.id, minimum: row.minimum, proven: row.provenInputs.length, missing: row.missing });
  for (const expectation of expectations) reasons.push({ reason: 'broken-expectation', ...expectation });
  for (const row of baseline) {
    if (row.scanRegressed) reasons.push({ reason: 'scan-regressed', input: row.input, mode: row.mode,
      reference: row.reference, before: row.statusBefore, after: row.statusAfter });
    for (const d of row.lost.filter(d => !adjudicated(d) && !d.explained)) reasons.push({ reason: 'finding-lost', input: row.input,
      mode: row.mode, reference: row.reference, id: d.id, identifier: d.identifier, component: d.component, version: d.version });
  }
  for (const row of rows.filter(r => r.comparable)) {
    const references = row.participants.filter(t => t !== 'vigievuln');
    // An advisory VigieVuln's report names for the component with the reason it does not count it is not absent.
    for (const d of row.differences.filter(d => d.direction === 'missedByVigieVuln' &&
        references.every(t => d.present.includes(t)) && !adjudicated(d) && !d.notedByVigieVuln)) {
      reasons.push({ reason: 'absent-from-vigievuln-all-references', input: row.input, mode: row.mode,
        id: d.id, identifier: d.identifier, component: d.component, version: d.version, references });
    }
  }
  return { schema: 'vigievuln-bench-verdict/1', exitCode: reasons.length ? 1 : 0, reasons };
}
module.exports = { verdict, adjudicated };
