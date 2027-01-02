'use strict';

const { imageProduct } = require('./product-catalog');
const { getApplicationPlugin } = require('../applications/plugins');
const { makeDepRecord } = require('../inventory/dep-record');
const { createCacheRepository } = require('../cache/repository');
const { extractFromNvdRecord } = require('../providers/nvd/enrich');
const { getResource } = require('../providers');
const { validateResourceJson, DEFAULT_MAX_BODY_BYTES } = require('../cache/resource/engine');
const { fresh } = require('../cache/policy');

const VERSION = /^\d{1,8}(?:\.\d{1,8}){1,3}$/;
const bounds = ['versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding'];
function compare(a, b) {
  const x = a.split('.').map(Number),
    y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

// Product/version applicability is independent of deployment prerequisites.
// Platform and build-environment restrictions remain in the source advisory.
// `scheme` says which version strings are understood and how they compare; the
// dotted numeric one is the only scheme of the image product lane. Two optional
// rules serve a lane that reads every record of a product, the oldest included
// (both lanes now do; the image product lane uses the first only):
// - `otherReleases`: a criterion whose understood version or bounds exclude the
//   assessed version does not apply, whatever its update field says;
// - `packaging(targetSoftware)`: false when the criterion names another packaging
//   of the product (a language binding), null when the target is not understood.
const numeric = { valid: value => VERSION.test(value), compare };
function evaluateConfiguration(node, product, version, scheme = numeric) {
  const target = leaf => (scheme.packaging ? scheme.packaging(String(leaf.criteria).split(':')[10]) : true);
  return require('../providers/nvd/cpe').evaluateProductConfiguration(node,
    leaf => String(leaf.criteria).split(':').slice(0,5).join(':') === 'cpe:2.3:a:' + product && target(leaf) !== false,
    leaf => {
      const fields=String(leaf.criteria).split(':'),pin=fields[5];
      const understood=fields.length===13 && (pin==='*' || scheme.valid(pin)) && bounds.every(k=>leaf[k]==null || scheme.valid(leaf[k]));
      const inRange=understood && (pin==='*' || scheme.compare(version,pin)===0) &&
        (!leaf.versionStartIncluding || scheme.compare(version,leaf.versionStartIncluding)>=0) &&
        (!leaf.versionStartExcluding || scheme.compare(version,leaf.versionStartExcluding)>0) &&
        (!leaf.versionEndIncluding || scheme.compare(version,leaf.versionEndIncluding)<=0) &&
        (!leaf.versionEndExcluding || scheme.compare(version,leaf.versionEndExcluding)<0);
      if(scheme.otherReleases && understood && !inRange)return false;
      // CPE update identifies the release itself (for example alpha1).
      if(!understood || !['*','-'].includes(fields[6]) || target(leaf)===null)return null;
      return inRange;
    });
}

// The runtimes and services of system scans: NVD is asked for every record naming the
// product (catalog "image"), and each configuration is evaluated locally at the version.
// A match string that carries the version returns the records pinning that version or
// an unbounded `*`, not those whose configuration is a version range covering it
// (measured on 2026-12-14: node 22.14.0, 0 of 17 records; postgresql 15.6, 2 of 52).
// Every record of the product is read, the oldest included: a criterion naming another
// release is decided (`otherReleases`), as in the ConanCenter lane. Bump the namespace
// when the request or the evaluation changes: a saved verdict is never replayed across.
const IMAGE_NAMESPACE = 'image-product-nvd/3';
const productWide = { ...numeric, otherReleases: true };

// An older relay refuses a product request it does not know before contacting NVD.
const REFUSAL = /^params\.(?:catalog|product|cpe|version): |^Unknown (?:ConanCenter|image) product CPE$/;
function relayRefusal(code, message) {
  return async response => {
    if (response.status !== 400 || !require('../providers').hasProxyRoute()) return null;
    try {
      const chunks = [];
      let bytes = 0;
      for await (const chunk of response.body) {
        if ((bytes += chunk.length) > 4096) return null;
        chunks.push(Buffer.from(chunk));
      }
      if (REFUSAL.test(JSON.parse(Buffer.concat(chunks).toString('utf8')).error)) return Object.assign(Error(message), { code });
    } catch { /* An unreadable refusal remains a provider gap. */ }
    return null;
  };
}

// NVD's public rate limit is a rolling thirty-second window: five requests without
// an API key, fifty with one (same policy as lib/providers/nvd/enrich.js). A relay
// applies its own limits.
function pacer(opts) {
  const sent = [], sleep = opts.sleep || (ms => new Promise(resolve => setTimeout(resolve, ms)));
  return async () => {
    if (require('../providers').hasProxyRoute()) return;
    const burst = require('../config').getNvdApiKey() ? 50 : 5;
    if (sent.length >= burst) {
      const wait = sent[sent.length - burst] + 30000 - Date.now();
      if (wait > 0) await sleep(wait);
    }
    sent.push(Date.now());
  };
}

// Reads one complete NVD answer for a catalogued product request. `refused` may turn
// a refusal into a more specific error. The observation date is validated by
// `observed()`, which the caller invokes once the records are evaluated. An answer
// holding more records than one page (2000) is incomplete and gives no verdict.
async function readProductAnswer(params, options, refused) {
  const apiKey = !require('../providers').hasProxyRoute() && require('../config').getNvdApiKey();
  const response = await getResource('nvd', 'image-product', params, {
    ...(apiKey ? {headers:{apiKey}} : {}),
    fetcher: options.fetcher,
    requestTimeoutMs: 30000,
    forceRefresh: options.forceUpdate
  });
  if (!response.ok) throw (refused && (await refused(response))) || Error('NVD HTTP ' + response.status);
  const chunks = [];
  let bytes = 0;
  for await (const part of response.body) {
    bytes += part.length;
    if (bytes > DEFAULT_MAX_BODY_BYTES) throw Error('NVD product response exceeds the metadata budget');
    chunks.push(Buffer.from(part));
  }
  const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  validateResourceJson({ provider: 'nvd', type: 'image-product', params }, body);
  if (body.totalResults !== body.vulnerabilities.length || body.startIndex !== 0)
    throw Error('Incomplete NVD product response');
  return {
    body,
    observed() {
      const stamp = response.headers.get('x-fad-proxy-fetched-at');
      const fetchedAt = stamp ? Date.parse(stamp) : Date.now();
      if (
        (require('../providers').hasProxyRoute() && !stamp) ||
        !Number.isFinite(fetchedAt) ||
        fetchedAt <= 0 ||
        fetchedAt > Date.now() + 300000
      )
        throw Error('Invalid NVD observation timestamp');
      return { fetchedAt, stale: response.headers.get('x-fad-proxy') === 'stale' };
    }
  };
}

// The saved consultation of one product CPE at one version when it is still fresh,
// a new one otherwise. A failed refresh keeps the saved answer and reports the error.
// Shared with the ConanCenter product lane (lib/codecs/cpp/conancenter-products.js).
async function consultProduct({ ns, cpe, version, scheme, read }, options) {
  const repo = createCacheRepository(options.cacheDir);
  const cacheKey = JSON.stringify([cpe, version]);
  let saved = repo.get(ns, cacheKey),
    error,
    code;
  if (!options.offline && (!saved || saved.stale || !fresh(saved.fetchedAt) || options.forceUpdate)) {
    try {
      const { body, observed } = await read();
      const records = [],
        unknown = [],
        unaffected = [];
      for (const { cve } of body.vulnerabilities) {
        if (cve.vulnStatus === 'Rejected') continue;
        const verdict = evaluateConfiguration({ nodes: cve.configurations }, cpe, version, scheme);
        if (verdict === true) records.push(extractFromNvdRecord(cve));
        if (verdict === null) unknown.push(cve.id);
        // Kept so that the CVE record lane can tell a disagreement from a CVE NVD did not configure.
        if (verdict === false) unaffected.push(cve.id);
      }
      const { fetchedAt, stale } = observed();
      repo.put(ns, cacheKey, { records, unknown, unaffected }, { fetchedAt, stale });
      saved = { value: { records, unknown, unaffected }, fetchedAt, stale };
    } catch (e) {
      error = e.message;
      code = e.code;
    }
  }
  // An answer older than --max-advisory-age is no answer (offline, or after a failed refresh): as if none were saved.
  const policy = require('../cache/policy');
  if (saved && !policy.withinMaxAge(saved.fetchedAt)) {
    const tooOld = policy.tooOld('The saved NVD consultation', saved.fetchedAt);
    throw Object.assign(Error(error ? `${error}; ${tooOld}` : tooOld), code ? { code } : {}, policy.savedDataNote(!!options.offline, 'nvd', 'too-old', saved.fetchedAt));
  }
  if (!saved)
    throw Object.assign(Error(error || 'No cached NVD consultation for this product/version.'), code ? { code } : {}, policy.savedDataNote(!!options.offline, 'nvd', 'missing'));
  return { saved, error, code };
}

async function assessProductAdvisories(target, options) {
  const matches = [],
    coverage = [],
    groups = new Map(),
    answers = new Map(),
    pace = pacer(options);
  const refused = relayRefusal('image-product-relay-operation-unsupported',
    'The relay does not support the product-wide NVD consultation of runtimes and services; update the relay.');
  for (const dep of target.deps) {
    const product = imageProduct(dep);
    if (
      !product ||
      !dep.binaryEvidence?.product ||
      dep.binaryEvidence.product !== product.id ||
      dep.osPackageOwners?.length
    )
      continue;
    // Slimmed distro images may discard dpkg .list files. When the matching
    // system package exists, never apply upstream rules to a system-prefix binary.
    if (
      /^(?:usr\/)?(?:s?bin|lib(?:32|64)?)\//.test(dep.artifactPath || '') &&
      target.packages.some((pkg) => product.pkg.test(pkg.name))
    )
      continue;
    if (!product.cpe || !VERSION.test(dep.version)) {
      coverage.push({
        collector: 'image-product-applicability',
        ...(require('./component-scope').isWindowsTarget(target) && product.cpe ? {source:'nvd'} : {}),
        affectsCompleteness:false,
        product: product.id,
        version: dep.version,
        execution: 'not-applicable',
        result: require('./component-scope').isWindowsTarget(target) && !product.cpe ? 'not-consulted' : 'indeterminate',
        reason: dep.version
          ? 'No supported upstream CPE/version comparison.'
          : 'No exact runtime version was identified.'
      });
      continue;
    }
    for (const cpe of [product.cpe, ...(product.cpeAliases || [])]) {
      const key = JSON.stringify([product.id, dep.version, cpe]);
      const items = groups.get(key) || [];
      items.push(dep);
      groups.set(key, items);
    }
  }
  const applications = target.metadata?.systemApplications;
  for (const app of applications?.applications || []) {
    const plugin = getApplicationPlugin(app.pluginId);
    if (!plugin?.upstreamCpe || app.type !== plugin.id) continue;
    const core = applications.inventory.find(c => c.applicationId === app.id && c.kind === 'core');
    const file = core?.evidence?.[0]?.path;
    if (!file || !VERSION.test(core.version)) continue;
    const dep = makeDepRecord({
      ecosystem: 'application', name: plugin.id, version: core.version, manifestPath: file,
      scope: 'prod', provenance: 'application'
    });
    Object.assign(dep, {
      coordKey: JSON.stringify([target.id, app.id, 'core']), artifactTargetId: target.id, artifactPath: file,
      systemSection: 'project', systemApplicationIds: [app.id], applicationEvidence: core.evidence
    });
    const key = JSON.stringify([plugin.id, core.version, plugin.upstreamCpe]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(dep);
  }
  for (const [key, items] of groups) {
    const [id, version, cpe] = JSON.parse(key);
    const check = {
      collector: 'nvd-image-product',
      ...(require('./component-scope').isWindowsTarget(target) ? { source: 'nvd', identityLookup: 'not-run', identityRecognition: 'unresolved' } : {}),
      product: id,
      version,
      cpe,
      scope: 'upstream-cpe-version',
      count: 0
    };
    coverage.push(check);
    if (options.nvd === false || options.sourceProfile === 'eu') {
      Object.assign(check, {
        execution: 'not-applicable',
        result: 'not-consulted',
        expected: false,
        reason: 'NVD excluded by configuration.'
      });
      continue;
    }
    try {
      const params = { catalog: 'image', product: id, cpe }, request = JSON.stringify(params);
      // One answer per product CPE and run, whatever the number of versions found.
      const read = () => {
        if (!answers.has(request)) answers.set(request, pace().then(() => readProductAnswer(params, options, refused)));
        return answers.get(request);
      };
      const { saved, error } = await consultProduct({ ns: IMAGE_NAMESPACE, cpe, version, scheme: productWide, read }, options);
      const { records, unknown } = saved.value;
      check.unaffectedIds = Array.isArray(saved.value.unaffected) ? saved.value.unaffected : null;
      // Offline, the saved answer is taken as it is, with its date (the scan's freshness warning says it).
      const stale = !options.offline && (saved.stale || (!fresh(saved.fetchedAt) && !options.forceUpdate));
      for (const dep of items)
        for (const record of records)
          matches.push({
            dep,
            source: 'nvd',
            confidence: 'probable',
            cve: {
              ...record,
              nvdRecordEvidence: { status: 'available', fetchedAt: saved.fetchedAt, stale: !!stale },
              fixVersion: null,
              identityEvidence: dep.binaryEvidence || dep.applicationEvidence,
              advisorySource: 'https://nvd.nist.gov/vuln/detail/' + record.id
            }
          });
      Object.assign(check, {
        execution: error || stale ? 'partial' : 'completed',
        result: records.length ? 'affected' : error || stale || unknown.length ? 'indeterminate' : 'no-match',
        fetchedAt: saved.fetchedAt,
        count: records.length,
        unknown: unknown.length,
        ...(unknown.length ? { undecidableIds: unknown, affectsAssessment: true } : {}),
        reason:
          error ||
          (stale
            ? 'Saved NVD consultation is stale.'
            : unknown.length
              ? 'Some CPE configuration conditions could not be established.'
              : undefined)
      });
    } catch (e) {
      Object.assign(check, { execution: 'not-run', result: 'indeterminate', reason: e.message, ...(e.savedData ? { kind: e.kind, savedData: e.savedData } : {}) });
    }
  }
  const refresh = await ensureRecordList(groups, options);
  assessRecordLane(target, groups, matches, coverage, options, refresh);
  // NVD's negative verdicts serve the record lane only; they are not part of the coverage record.
  for (const check of coverage) delete check.unaffectedIds;
  return { matches, coverage };
}

// The record lane reads the local CVE list; nothing else refreshes it for a system scan without Maven or package
// identities. When a catalogued product needs it and the list is missing, built by an older index version, without
// the product's identities or older than the TTL, it is refreshed once per run (one options object), as the native
// source preparation does: online only, not through a hosted relay (no local list there), never when the CVE list is
// excluded. A failed refresh keeps the list as it was: the lane then says what it lacks and the report is incomplete.
const listRefreshes = new WeakMap();
function ensureRecordList(groups, options) {
  const { catalog } = require('./product-catalog');
  return refreshRecordList([...new Set([...groups.keys()].map(key => JSON.parse(key)[0]))].filter(id => catalog.has(id)).map(id => catalog.get(id)), options);
}
// `products`: anything with a `cpe` or `cveProduct` identity (also the applications of an Android device).
async function refreshRecordList(products, options) {
  if (options.disableCveProject || options.offline || options.cveOffline) return null;
  const relayed = require('../providers').hasProxyRoute();
  // The downloaded list holds every identity; a relay is asked for these products' alone.
  if (!relayed && listRefreshes.has(options)) return listRefreshes.get(options);
  const records = require('../advisories/product-records');
  const download = require('../providers/cveproject/download');
  const states = products.map(product => records.localListState(options.cacheDir, product, options));
  if (states.every(state => state.state === 'complete')) return null;
  // A current index that lacks a catalogue identity is rebuilt only by a new download, even of the same release.
  const force = states.some(state => state.state === 'outdated' && download.isCurrentCveIndex({ meta: state.meta }));
  // Through a relay there is no local list: the relay answers the records of these products' identities.
  if (relayed) {
    return (async () => {
      options.onArtifactProgress?.({ stage: 'CVE list preparation' });
      try {
        await require('../providers/cveproject/product-records-proxy').importProductRecordsFromRelay(products,
          { cacheDir: options.cacheDir, ttlMs: options.advisoryQueryTtlMs ?? 4 * 3600000 });
        return { attempted: true };
      } catch (error) { return { attempted: true, error: error.message }; }
    })();
  }
  const pending = (async () => {
    options.onArtifactProgress?.({ stage: 'CVE list preparation' });
    try {
      await download.ensureCveIndex({ force, offline: false, ttlMs: options.advisoryQueryTtlMs ?? 4 * 3600000,
        cacheDir: options.cacheDir, onProgress: options.onCveProgress });
      return { attempted: true };
    } catch (error) {
      return { attempted: true, error: error.message };
    }
  })();
  listRefreshes.set(options, pending);
  return pending;
}

// Second lane, for the same catalogued products: what the CVE records themselves state as affected, read from
// the local CVE list (lib/advisories/product-records.js). One finding per CVE and component: a CVE that both
// lanes establish keeps the NVD finding, and every finding says which lane(s) established it.
function assessRecordLane(target, groups, matches, coverage, options, refresh) {
  const refreshFailure = refresh?.error ? ' Refreshing the CVE list failed: ' + refresh.error : '';
  const { catalog } = require('./product-catalog');
  const records = require('../advisories/product-records');
  const windows = require('./component-scope').isWindowsTarget(target);
  const products = new Map();
  for (const [key, items] of groups) {
    const [id, version] = JSON.parse(key);
    if (!catalog.has(id)) continue;
    const slot = JSON.stringify([id, version]);
    if (!products.has(slot)) products.set(slot, new Set());
    for (const dep of items) products.get(slot).add(dep);
  }
  let index;
  for (const [slot, deps] of products) {
    const [id, version] = JSON.parse(slot), product = catalog.get(id);
    const check = {
      collector: 'cve-record-image-product',
      ...(windows ? { source: 'cveproject' } : {}),
      product: id,
      version,
      scope: 'cve-record-affected',
      count: 0
    };
    coverage.push(check);
    // The CVE list is not NVD: --no-nvd leaves it in place; the EU profile excludes CVEProject data, as elsewhere.
    if (options.disableCveProject) {
      Object.assign(check, { execution: 'not-applicable', result: 'not-consulted', expected: false,
        reason: 'CVE list excluded by configuration.' });
      continue;
    }
    try {
      const state = records.localListState(options.cacheDir, product, options);
      if (['missing', 'outdated'].includes(state.state)) {
        Object.assign(check, { execution: 'not-run', result: 'indeterminate', reason: state.reason + refreshFailure,
          ...(state.savedData ? { kind: state.kind, savedData: state.savedData } : {}) });
        continue;
      }
      index ||= require('../providers/cveproject/download').loadCveIndex(options.cacheDir);
      const results = records.assessProductRecords(index, product, version);
      const nvdChecks = coverage.filter(c => c.collector === 'nvd-image-product' && c.product === id && c.version === version);
      const nvdUnaffected = new Set(nvdChecks.flatMap(c => c.unaffectedIds || []));
      const nvdUndecidable = new Set(nvdChecks.flatMap(c => c.undecidableIds || []));
      const nvdRan = nvdChecks.some(c => c.execution === 'completed' || c.execution === 'partial');
      const verdicts = new Map(results.map(r => [r.id, r]));
      const recordLane = r => ({
        lane: 'cve-record', verdict: !r ? 'no-affected-entry' : r.verdict === true ? 'affected' : r.verdict === false ? 'not-affected' : 'undetermined',
        ...(r ? { containers: r.evidence } : {}), ...(r?.reason && r.verdict === null ? { reason: r.reason } : {}),
        ...(r?.containersDisagree ? { containersDisagree: true } : {})
      });
      const disagreements = new Set(), established = new Set();
      // Findings NVD established for these components: the record lane adds its own verdict as evidence.
      for (const match of matches) {
        if (match.source !== 'nvd' || !deps.has(match.dep)) continue;
        const r = verdicts.get(match.cve.id);
        established.add(match.cve.id);
        if (r?.verdict === false) disagreements.add(match.cve.id);
        match.cve.applicabilityEvidence = [...(match.cve.applicabilityEvidence || []), { kind: 'product-applicability', evidence: {
          lanes: [{ lane: 'nvd-configuration', verdict: 'affected' }, recordLane(r)],
          ...(r?.verdict === false ? { disagreement: true } : {}) } }];
      }
      for (const r of results.filter(item => item.verdict === true)) {
        established.add(r.id);
        if (nvdUnaffected.has(r.id)) disagreements.add(r.id);
        for (const dep of deps) {
          if (matches.some(m => m.source === 'nvd' && m.dep === dep && m.cve.id === r.id)) continue;
          matches.push({
            dep,
            source: 'CVEProject',
            confidence: 'probable',
            cve: {
              id: r.id,
              description: r.record.description || '',
              severity: r.record.severity || 'UNKNOWN',
              score: r.record.score ?? null,
              published: r.record.published || null,
              modified: r.record.modified || null,
              fixVersion: null,
              identityEvidence: dep.binaryEvidence || dep.applicationEvidence,
              advisorySource: 'https://www.cve.org/CVERecord?id=' + r.id,
              cveRecordEvidence: { status: 'available', listBuiltAt: state.builtAt || null, fetchedAt: state.fetchedAt || null,
                localList: state.state },
              applicabilityEvidence: [{ kind: 'product-applicability', evidence: {
                lanes: [{ lane: 'nvd-configuration', verdict: !nvdRan ? 'not-consulted' : nvdUnaffected.has(r.id) ? 'not-affected'
                  : nvdUndecidable.has(r.id) ? 'undetermined' : 'not-listed' }, recordLane(r)],
                ...(nvdUnaffected.has(r.id) ? { disagreement: true } : {}) } }]
            }
          });
        }
      }
      const undetermined = results.filter(r => r.verdict === null);
      // A CVE some lane established, or one the NVD lane already lists as undecidable, is not listed twice.
      const undecidable = undetermined.filter(r => !established.has(r.id) && !nvdUndecidable.has(r.id));
      const affected = results.filter(r => r.verdict === true).length;
      const usable = state.state === 'complete';
      Object.assign(check, {
        execution: usable ? 'completed' : 'partial',
        result: affected ? 'affected' : !usable || undecidable.length ? 'indeterminate' : 'no-match',
        fetchedAt: state.fetchedAt,
        listBuiltAt: state.builtAt || null,
        concerned: results.length,
        count: affected,
        notAffected: results.filter(r => r.verdict === false).length,
        undetermined: undetermined.length,
        unknown: undecidable.length,
        ...(undecidable.length ? { undecidableIds: undecidable.map(r => r.id), affectsAssessment: true } : {}),
        ...(disagreements.size ? { disagreements: [...disagreements].sort() } : {}),
        reason: (state.reason && state.reason + refreshFailure) ||
          (undecidable.length ? 'Some CVE record version statements could not be evaluated for this version.' : undefined)
      });
    } catch (e) {
      Object.assign(check, { execution: 'not-run', result: 'indeterminate', reason: e.message });
    }
  }
}
module.exports = { assessProductAdvisories, refreshRecordList, evaluateConfiguration, consultProduct, readProductAnswer, relayRefusal, pacer, compare, VERSION, IMAGE_NAMESPACE };
