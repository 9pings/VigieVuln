'use strict';

// The CVE records of the installed Android applications whose package name data/android-app-products.json ties to
// its publisher's CVE products (lib/advisories/android-app-records.js). The local CVE list answers, as for the
// runtimes and services of systems; what is not assessed is counted once, never listed application by application.
const COLLECTOR = 'cve-record-android-application';
const CHROMIUM_SEVERITY = /\(Chromium security severity: (Critical|High|Medium|Low)\)/;

// The version the package declares to its user: the ADB inventory keeps the version code as the version.
const versionName = dep => dep.installEvidence?.versionName ?? (dep.installEvidence?.source === 'android-manifest' ? dep.version : null);

async function assessPublisherRecords(target, options = {}) {
  const { applications, installedVersion, assessApplicationRecords, releaseToInstall } = require('../advisories/android-app-records');
  const records = require('../advisories/product-records');
  const installed = target.deps.filter(d => d.manager === 'android-apk'), matches = [], coverage = [], warnings = [];
  if (!installed.length) return { matches, coverage, warnings };
  // Where each comes from and what its file is (android-applications.js): a file listed as malicious is not the publisher's.
  const origin = target.androidApplications, listed = new Set((origin?.known?.exact || []).filter(x => x.kind !== 'watchware').flatMap(x => x.files.map(f => f.sha256)));
  // Another copy of the same application, in an image, is assessed; copies of one release share a component.
  const isListed = d => listed.size > 0 && (d.installEvidence?.observations || [d.installEvidence || {}]).every(e => (e.files || []).some(f => listed.has(f.sha256)));
  const known = installed.filter(d => applications.has(d.name) && !isListed(d));
  const note = (code, message, extra = {}) => warnings.push({ type: 'dependency-coverage', capability: 'advisories', reason: code, kind: 'limit', message, ...extra });
  const candidates = [];
  for (const dep of known) {
    const app = applications.get(dep.name), name = versionName(dep), version = installedVersion(app, name);
    if (version) {
      // Findings, actions and the inventory name the release the user sees; the version code stays in installEvidence.
      Object.assign(dep, { version: name, versions: [name], displayName: app.name });
      candidates.push({ dep, app, version, name });
    } else note('android-application-version', name ? `${app.name}: the version name "${name}" is not one its CVE records can be compared with; not assessed.`
      : `${app.name}: the inventory holds no version name, only a version code; not assessed.`, { package: dep.name });
  }
  const assessed = [];
  if (candidates.length && options.disableCveProject) coverage.push({ collector: COLLECTOR, execution: 'not-applicable', result: 'not-consulted', expected: false, count: 0, reason: 'CVE list excluded by configuration.' });
  else if (candidates.length) {
    const products = [...new Set(candidates.map(c => c.app))];
    const refresh = await require('./product-advisories').refreshRecordList(products, options);
    let index;
    for (const { dep, app, version, name } of candidates) {
      const check = { collector: COLLECTOR, product: app.id, name: app.name, version: name, scope: 'cve-record-affected', count: 0 };
      coverage.push(check);
      const state = records.localListState(options.cacheDir, app, options);
      const failure = state.state !== 'complete' && refresh?.error ? ' Refreshing the CVE list failed: ' + refresh.error : '';
      if (['missing', 'outdated'].includes(state.state)) {
        Object.assign(check, { execution: 'not-run', result: 'indeterminate', reason: state.reason + failure, ...(state.savedData ? { kind: state.kind, savedData: state.savedData } : {}) });
        continue;
      }
      index ||= require('../providers/cveproject/download').loadCveIndex(options.cacheDir);
      const results = assessApplicationRecords(index, app, version, { androidRelease: target.distribution?.versionId || null });
      const closing = releaseToInstall(index, app, results.filter(r => r.verdict === true && r.fixVersion), { androidRelease: target.distribution?.versionId || null });
      for (const r of results) if (r.verdict === true) matches.push({ dep, source: 'CVEProject', confidence: 'probable', cve: { ...finding(r, dep, app, state), releaseToInstall: closing } });
      const open = results.filter(r => r.verdict === null), affected = results.filter(r => r.verdict === true).length, usable = state.state === 'complete';
      Object.assign(check, { execution: usable ? 'completed' : 'partial', result: affected ? 'affected' : !usable || open.length ? 'indeterminate' : 'no-match',
        fetchedAt: state.fetchedAt, listBuiltAt: state.builtAt || null, concerned: results.length, count: affected,
        notAffected: results.filter(r => r.verdict === false).length, unknown: open.length,
        ...(open.length ? { affectsAssessment: true, undecidableIds: open.map(r => r.id), undecidableReasons: countReasons(open) } : {}),
        ...(state.reason ? { reason: state.reason + failure } : {}) });
      assessed.push({ app, name, open: open.length, outside: !!origin?.outside?.some(x => x.package === app.id && !x.googleRelease) });
    }
  }
  scopeNotes({ installed, assessed, note });
  coverage.push({ collector: 'android-applications', kind: 'limit', execution: 'partial', result: 'indeterminate', count: installed.length, assessed: assessed.length,
    reason: 'Applications outside the table of known products, and the libraries embedded in applications, are not assessed.' });
  return { matches, coverage, warnings };
}

function countReasons(results) {
  const counts = {};
  for (const r of results) counts[r.reason] = (counts[r.reason] || 0) + 1;
  return counts;
}

// What was done and what was not, once for the device.
function scopeNotes({ installed, assessed, note }) {
  const total = installed.length, n = assessed.length, names = [...new Set(assessed.map(a => a.app.name))].sort();
  const rest = 'the libraries embedded in applications are not assessed';
  if (n) {
    note('android-application-scope', n === total ? `Android applications: ${n} of ${total} checked against the CVE records of their publishers (${names.join(', ')}); ${rest}.`
      : `Android applications: ${n} of ${total} checked against the CVE records of their publishers (${names.join(', ')}); the other ${total - n} and ${rest}.`, { applications: total, assessed: n });
    const unsure = [...new Set(assessed.filter(a => a.outside).map(a => a.app.name))].sort();
    if (unsure.length) note('android-application-identity', `${unsure.join(', ')}: recognised by package name, no official store being established; the CVE records apply if the program is the publisher's.`);
  } else note('android-application-scope', `Android applications (${total} inventoried): none was checked against CVE records; their vulnerabilities and ${rest}.`, { applications: total, assessed: 0 });
  for (const engine of ['Chromium', 'Gecko']) {
    const embedding = [...new Set(assessed.filter(a => a.app.engine === engine).map(a => a.app.name))].sort();
    if (embedding.length) note('android-application-engine', `${embedding.join(', ')}: the CVE records of the publisher are read; those of the ${engine} engine inside are not.`);
  }
  const open = assessed.filter(a => a.open);
  for (const a of open) note('android-application-undetermined', `${a.app.name} ${a.name}: ${a.open} other CVE record(s) do not establish whether this version is affected; they are not counted.`, { count: a.open, package: a.app.id });
}

function finding(r, dep, app, state) {
  const rated = r.record.severity && r.record.severity !== 'UNKNOWN', chromium = !rated && CHROMIUM_SEVERITY.exec(r.record.fullText || r.record.description || '');
  return {
    id: r.id, description: r.record.description || '', severity: rated ? r.record.severity : chromium ? chromium[1].toUpperCase() : 'UNKNOWN',
    score: r.record.score ?? null, published: r.record.published || null, modified: r.record.modified || null, fixVersion: r.fixVersion || null,
    identityEvidence: { packageName: dep.name, versionName: dep.version, table: 'android-app-products', evidence: app.evidence },
    advisorySource: 'https://www.cve.org/CVERecord?id=' + r.id,
    cveRecordEvidence: { status: 'available', listBuiltAt: state.builtAt || null, fetchedAt: state.fetchedAt || null, localList: state.state },
    applicabilityEvidence: [{ kind: 'product-applicability', evidence: { lanes: [{ lane: 'cve-record', verdict: 'affected', containers: r.evidence }] } }]
  };
}

module.exports = { assessPublisherRecords, COLLECTOR };
