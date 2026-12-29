'use strict';
require('./helpers/isolated-cache')('advisory-fixes');
const test = require('node:test'), assert = require('node:assert/strict');
const { mergeBySource } = require('../lib/findings/merge');
const { mergeMatches } = require('../lib/reports/cve-report');
const dep = { ecosystem: 'npm', coordKey: 'npm:demo', groupId: '', artifactId: 'demo', name: 'demo', version: '1.0.0' };
const match = (id, fixVersion, aliases = [], source = 'osv', extra = {}) => ({ dep, source, cve: { id, aliases, fixVersion, fixEvaluation: fixVersion ? 'verified' : 'unknown', ...(fixVersion ? { branchFix: { fixed: fixVersion } } : {}), ...extra } });

test('an alias bridge merges every group and keeps the highest named fix independently of order', () => {
  const a = match('CVE-A', '2.0.0', ['GHSA-left']);
  const b = match('CVE-B', '3.0.0', ['GHSA-right']);
  const bridge = match('GCVE-1-bridge', null, ['GHSA-left', 'GHSA-right'], 'GCVE:GNA-1');
  for (const sequence of [[a, b, bridge], [bridge, b, a], [b, bridge, a]]) {
    const result = mergeBySource([], sequence);
    assert.equal(result.length, 1);
    assert.equal(result[0].cve.fixVersion, '3.0.0');
    assert.ok(result[0].cve.fixConflict);
    assert.ok(result[0].cve.aliases.includes('GHSA-left'));
    assert.ok(result[0].cve.aliases.includes('GHSA-right'));
    const later = mergeBySource(result, [match('CVE-A', '2.0.0')]);
    assert.equal(later[0].cve.fixVersion, '3.0.0', 'a source merged later cannot bring back the lower version');
  }
});
test('an advisory that names the fix is believed when CVEProject or GCVE names none', () => {
  for (const source of ['CVEProject', 'GCVE:GNA-1']) {
    const verified = match('CVE-A', '2.0.0'), unknown = match('CVE-A', null, [], source);
    for (const records of [[verified, unknown], [unknown, verified]]) {
      const result = mergeBySource([], records)[0];
      assert.equal(result.cve.fixVersion, '2.0.0');
      assert.equal(result.cve.fixConflict, undefined);
    }
  }
});
test('agreeing evaluated targets survive while enrichment without an assessment adds no safety claim', () => {
  const verified = match('CVE-A', '2.0.0'), agreed = match('CVE-A', '2.0.0', [], 'CVEProject');
  const enrichment = { dep, source: 'nvd', cve: { id: 'CVE-A', description: 'Enrichment only' } };
  const result = mergeBySource([], [verified, agreed, enrichment])[0];
  assert.equal(result.cve.fixVersion, '2.0.0');
  assert.equal(result.cve.fixConflict, undefined);
});
test('report duplicate reduction takes the same fix as the merge', () => {
  for (const records of [[match('CVE-A', '2.0.0'), match('CVE-A', '3.0.0')], [match('CVE-A', '2.0.0'), match('CVE-A', null, [], 'GCVE:GNA-1')]]) {
    for (const ordered of [records, [...records].reverse()]) {
      const result = mergeMatches(ordered)[0];
      const named = records.map(r => r.cve.fixVersion).filter(Boolean).sort();
      assert.equal(result.cve.fixVersion, named.at(-1));
      assert.equal(!!result.cve.fixConflict, named.length > 1);
    }
  }
});

test('a fix another source still calls affected is not proposed, and the lowest one every source confirms is', () => {
  const says = (fixVersion, lessThanOrEqual, source) => match('CVE-A', fixVersion, [], source, { _affects: [{ kind: 'cve', providers: [{ defaultStatus: 'unaffected', ranges: [{ status: 'affected', version: '0', versionType: 'semver', lessThanOrEqual }] }] }] });
  const one = [says('2.0.0', '1.9.9', 'osv'), says(null, '2.0.0', 'CVEProject')], two = [says('2.0.0', '1.9.9', 'osv'), says('2.0.1', '2.0.0', 'CVEProject')];
  for (const records of [one, [...one].reverse()]) assert.equal(mergeBySource([], records)[0].cve.fixVersion, null);
  for (const records of [two, [...two].reverse()]) assert.equal(mergeBySource([], records)[0].cve.fixVersion, '2.0.1');
});
