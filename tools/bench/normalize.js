'use strict';

const { digest } = require('./core');

const ECOS = {
  maven: 'maven', gradle: 'maven', pom: 'maven', jar: 'maven', 'java-archive': 'maven',
  npm: 'npm', yarn: 'npm', pnpm: 'npm', 'node-pkg': 'npm',
  pypi: 'pypi', pip: 'pypi', python: 'pypi', poetry: 'pypi', pipenv: 'pypi', uv: 'pypi', 'python-pkg': 'pypi',
  composer: 'composer', 'php-composer': 'composer', packagist: 'composer',
  go: 'go', golang: 'go', gomod: 'go', gobinary: 'go', 'go-module': 'go',
  nuget: 'nuget', dotnet: 'nuget', 'dotnet-core': 'nuget',
  gem: 'rubygems', bundler: 'rubygems', rubygems: 'rubygems', ruby: 'rubygems',
  deb: 'deb', dpkg: 'deb', debian: 'deb', ubuntu: 'deb', apk: 'apk', alpine: 'apk',
  rpm: 'rpm', redhat: 'rpm', rhel: 'rpm', ubi: 'rpm', rocky: 'rpm', almalinux: 'rpm',
};
function identity(pkg, input) {
  let name = pkg.name || pkg.coord || '', eco = String(pkg.ecosystem || pkg.type || pkg.packageType || '').toLowerCase();
  const purl = /^pkg:([^/]+)\/([^?#]+?)(?:@([^?#]+))?(?:[?#]|$)/.exec(pkg.purl || '');
  if (purl) {
    eco = purl[1]; name = decodeURIComponent(purl[2]);
    if (eco === 'maven') name = name.replace('/', ':');
  }
  // VigieVuln writes a Conan requirement as a generic package URL in its C/C++ ecosystem; the references call it conan.
  if (pkg.ecosystem === 'cpp' && pkg.packageMetadata?.cpp?.package?.manager === 'conan') { eco = 'conan'; name = pkg.packageMetadata.cpp.package.name || name; }
  // A runtime or service identified from its binary (node, php, redis…) is VigieVuln's "binary" component named by
  // its product; the references list the same binary as a generic package of that name.
  if (pkg.ecosystem === 'binary' && typeof pkg.binaryEvidence?.product === 'string' && !purl) { eco = 'generic'; name = pkg.binaryEvidence.product; }
  eco = (Object.hasOwn(ECOS, eco.split(':')[0]) ? ECOS[eco.split(':')[0]] : null) || eco || 'unknown';
  if (eco === 'system' && input.system) eco = (Object.hasOwn(ECOS, input.system) ? ECOS[input.system] : null) || input.system;
  if (eco === 'pypi') name = name.toLowerCase().replace(/[-_.]+/g, '-');
  if (['npm', 'nuget', 'composer'].includes(eco)) name = name.toLowerCase();
  // A distribution package is named within its image: the namespace a tool puts before the name (alpine/, rhel/ or
  // redhat/ for the same package) says nothing more than the target does.
  if (['deb', 'apk', 'rpm'].includes(eco)) name = name.split('/').pop();
  let version = pkg.version || (purl?.[3] && decodeURIComponent(purl[3])) || null;
  // Go and Composer versions are written with or without their leading "v"; an RPM epoch of zero is no epoch.
  if (['go', 'composer'].includes(eco) && typeof version === 'string') version = version.replace(/^v(?=\d)/, '');
  // The Go standard library of a binary is one component under three spellings: "stdlib" at v1.18.2 (VigieVuln),
  // "stdlib" at go1.18.2 (Grype), "go" at 1.18.2 (OSV-Scanner).
  if (eco === 'go' && ['go', 'stdlib'].includes(name)) { name = 'stdlib'; if (typeof version === 'string') version = version.replace(/^go(?=\d)/, ''); }
  if (eco === 'rpm' && typeof version === 'string') version = version.replace(/^0:/, '');
  // A precompiled gem is the same release as its source gem: "1.18.10-x86_64-linux-gnu" is 1.18.10.
  if (eco === 'rubygems' && typeof version === 'string') version = version.replace(/-(?:x86_64|x86|aarch64|arm64|arm|universal|java|x64)[\w.-]*$/, '').replace(/-(?:java|mswin\d*|mingw\d*)$/, '');
  // Maven and Go coordinates and all other versions remain case-sensitive and exact.
  // A file a tool names by its own catalogue name (Grype's php-cli for /usr/local/bin/php) keeps the products its CPEs
  // name: they say which product the file is when another tool names the same file by that product (canonicalize).
  const products = PATHED.has(eco) ? cpeProducts(pkg) : [];
  return { input: input.id, target: input.kind === 'image' ? `${input.system}/${input.platform}` : 'source-tree',
    ecosystem: eco, component: name, version,
    purl: pkg.purl || null, scope: pkg.scope || null, isDev: pkg.isDev ?? null,
    locations: pkg.locations || pkg.manifestPaths || [], rawTarget: pkg.artifactTargetId || null, ...(products.length ? { products } : {}) };
}
// The components a tool identifies as a file rather than as a package: their file path names them.
const PATHED = new Set(['generic', 'binary']);
function cpeProducts(pkg) {
  const cpes = [...(Array.isArray(pkg.cpes) ? pkg.cpes : []), pkg.cpe].map(c => typeof c === 'string' ? c : c?.cpe).filter(c => typeof c === 'string');
  const products = cpes.map(c => /^cpe:2\.3:[aho]:(?:\\.|[^:\\])*:((?:\\.|[^:\\])+):/.exec(c)?.[1] || /^cpe:\/[aho]:[^:]*:([^:]+)/.exec(c)?.[1])
    .filter(p => p && p !== '*' && p !== '-').map(p => p.replace(/\\(.)/g, '$1').toLowerCase());
  return [...new Set(products)].slice(0, 20);
}
const filePaths = row => (Array.isArray(row.locations) ? row.locations : []).map(l => typeof l === 'string' ? l : l?.path)
  .filter(p => typeof p === 'string' && p).map(p => p.replace(/^\/+/, ''));
// A malicious-package advisory as the tool itself labels it: an OSV MAL- record (identifier or alias), GitHub's
// "Malware in <package>" advisory as Grype reports it, or an OSV record from the malicious-packages project.
const maliciousIds = ids => ids.some(id => typeof id === 'string' && /^MAL-\d{4}-\d+$/.test(id));
const componentKey = row => JSON.stringify([row.input, row.target, row.ecosystem, row.component, row.version]);
const findingKey = row => JSON.stringify([row.input, row.target, row.ecosystem, row.component, row.version, row.identifier]);

function normalize(tool, raw, inventory, input) {
  require('./container').checkData(raw); require('./container').checkData(inventory);
  const findings = [], components = [], notes = [], observations = [];
  const component = pkg => {
    if (components.length >= 100000) throw Error('Normalized component limit');
    const row = identity(pkg, input); components.push(row); return row;
  };
  const add = (pkg, vulnerability, aliases, detail = {}) => {
    if (!vulnerability) throw Error(`${tool}: missing vulnerability identifier`);
    const row = component(pkg);
    findings.push({ ...row, tool, identifier: vulnerability, aliases: (aliases || []).filter(a => typeof a === 'string'),
      severity: null, fix: { stated: null, versions: [], state: null }, ...detail });
  };
  let inventoryComplete = true;
  if (tool === 'vigievuln') {
    if (raw.schema !== 'fad-findings/1' || !Array.isArray(raw.cve)) throw Error('Unrecognized VigieVuln report');
    // A distribution status without a fix is stated once per source package, with the installed packages it
    // concerns: the other tools state it once per installed package.
    const installed = new Map();
    for (const c of inventory?.components || []) if (/^pkg:(?:rpm|deb|apk)\//.test(c.purl || '') && !installed.has(c.name)) installed.set(c.name, c);
    for (const f of raw.cve) {
      // A finding VigieVuln sets aside stays in cve[] with its status and reason (lib/findings/exposure.js: an older
      // kernel, a CVE the distribution dismisses, a package from another archive): stated, not reported, not missed.
      if (f.suppressed) {
        const packages = [f.dep || {}, ...(f.distributionStatus?.packages || []).map(name => name !== f.dep?.coord && installed.get(name))
          .filter(Boolean).map(c => ({ name: c.name, version: c.version, purl: c.purl }))];
        for (const pkg of packages) {
          const row = identity(pkg, input);
          for (const identifier of new Set([f.id, ...(Array.isArray(f.aliases) ? f.aliases : [])])) {
            if (typeof identifier !== 'string') continue;
            if (observations.length >= 200000) throw Error('Normalized observation limit');
            observations.push({ input: row.input, target: row.target, ecosystem: row.ecosystem, component: row.component, version: row.version,
              identifier, status: f.suppressionStatus || 'suppressed', code: f.suppressionStatus || 'suppressed', source: f.source || null,
              reason: f.suppressedReason || null });
          }
        }
        continue;
      }
      const detail = { severity: f.severity, source: f.source,
        fix: { stated: f.fixVersion ? true : null, versions: f.fixVersion ? [f.fixVersion] : [], state: f.distributionStatus?.state || null },
        withdrawn: f.withdrawn || null, disputed: f.disputed || null, evidence: f.applicabilityEvidence || [],
        covers: Array.isArray(f.upstream) ? f.upstream : [] };
      add(f.dep || {}, f.id, f.aliases, detail);
      for (const name of f.distributionStatus?.packages || []) {
        const sibling = name !== f.dep?.coord && installed.get(name);
        if (sibling) add({ name: sibling.name, version: sibling.version, purl: sibling.purl }, f.id, f.aliases, { ...detail, statedWith: f.dep?.coord });
      }
    }
    // The CVEs an erratum lists that the distribution's own records do not state for the installed release.
    for (const f of raw.cve) for (const identifier of Array.isArray(f.upstreamOmitted) ? f.upstreamOmitted : []) {
      if (typeof identifier !== 'string' || !f.dep) continue;
      if (observations.length >= 200000) throw Error('Normalized observation limit');
      const row = identity(f.dep, input);
      observations.push({ input: row.input, target: row.target, ecosystem: row.ecosystem, component: row.component, version: row.version,
        identifier, status: 'not-for-release', code: 'erratum-cve-other-release', source: 'distribution-records',
        reason: 'The erratum lists this CVE, but the distribution\'s own records do not state it for the installed release.' });
    }
    // What VigieVuln read about an advisory and did not count as a finding, with the status and reason it states
    // (kernel headers, a status the distribution has not decided…). A reference may report the same pair as a finding.
    for (const artifact of Array.isArray(raw.artifacts) ? raw.artifacts : []) for (const o of artifact.advisoryObservations || []) {
      const identifier = o.cveId || o.id;
      if (typeof identifier !== 'string') continue;
      const packages = o.dep ? [o.dep] : (Array.isArray(o.packages) ? o.packages : []).map(name => installed.get(name)).filter(Boolean)
        .map(c => ({ name: c.name, version: c.version, purl: c.purl }));
      for (const pkg of packages) {
        if (observations.length >= 200000) throw Error('Normalized observation limit');
        const row = identity(pkg, input);
        observations.push({ input: row.input, target: row.target, ecosystem: row.ecosystem, component: row.component, version: row.version,
          identifier, status: o.status || null, code: o.evidence?.code || null, reason: o.reason || null, source: o.source || null });
      }
    }
    // Go standard library advisories matched by version and set aside because the binary contains none of the
    // functions they name (lib/providers/osv/go-functions.js): stated, with their reason, in an info notice.
    // The notice is information: the report keeps it with the provenance notices, older reports with the warnings.
    const notices = [...(Array.isArray(raw.warnings) ? raw.warnings : []), ...(Array.isArray(raw.provenance?.notices) ? raw.provenance.notices : [])];
    for (const w of notices) if (w?.type === 'go-functions-absent') for (const item of Array.isArray(w.items) ? w.items : []) {
      if (!item?.component || typeof item.advisory !== 'string') continue;
      const row = identity(item.component, input);
      for (const identifier of [item.advisory, ...(Array.isArray(item.aliases) ? item.aliases : [])]) {
        if (typeof identifier !== 'string') continue;
        if (observations.length >= 200000) throw Error('Normalized observation limit');
        observations.push({ input: row.input, target: row.target, ecosystem: row.ecosystem, component: row.component, version: row.version,
          identifier, status: 'not-reachable', code: 'go-functions-absent', source: 'go-function-table',
          reason: 'Go standard library advisory matched by version: the binary\'s own function table holds none of the functions or packages it names.', detail: item.detail || null });
      }
    }
    // A C/C++ component assessed by product name and version whose NVD configurations or CVE records could not be
    // evaluated for its version (lib/codecs/cpp/conancenter-products.js): "they are not counted as clean". The warning
    // names the component and lists every record concerned, beyond the ten its message quotes.
    const UNDETERMINED = { 'conancenter-product-configurations-undetermined': a => a.undetermined,
      'conancenter-product-records-undetermined': a => a.records?.undetermined };
    for (const w of notices) {
      const list = Object.hasOwn(UNDETERMINED, w?.reason || '') && w.evidence?.productAssessment ? UNDETERMINED[w.reason](w.evidence.productAssessment) : null;
      const pkg = w?.evidence?.package;
      if (!Array.isArray(list) || typeof pkg?.name !== 'string') continue;
      const row = identity({ ecosystem: w.ecosystem, name: pkg.name, version: pkg.version, packageMetadata: { [w.ecosystem]: w.evidence } }, input);
      for (const identifier of list) {
        if (typeof identifier !== 'string') continue;
        if (observations.length >= 200000) throw Error('Normalized observation limit');
        observations.push({ input: row.input, target: row.target, ecosystem: row.ecosystem, component: row.component, version: row.version,
          identifier, status: 'undetermined', code: w.reason, source: w.source || null, reason: typeof w.message === 'string' ? w.message : null });
      }
    }
  } else if (tool === 'trivy') {
    if (raw.SchemaVersion !== 2 || !('ArtifactName' in raw)) throw Error('Unrecognized Trivy report');
    for (const r of raw.Results || []) {
      if (!Array.isArray(r.Packages)) inventoryComplete = false;
      for (const p of r.Packages || []) component({ name: p.Name, version: p.Version, ecosystem: r.Type,
        purl: p.Identifier?.PURL, locations: [r.Target] });
      for (const f of r.Vulnerabilities || []) add({ name: f.PkgName, version: f.InstalledVersion,
        ecosystem: r.Type, purl: f.PkgIdentifier?.PURL, locations: [r.Target] }, f.VulnerabilityID, f.VendorIDs,
      { ...(maliciousIds([f.VulnerabilityID, ...(Array.isArray(f.VendorIDs) ? f.VendorIDs : [])]) ? { malicious: true } : {}), severity: f.Severity, severitySource: f.SeveritySource, source: f.DataSource,
        fix: { stated: f.FixedVersion ? true : f.Status === 'will_not_fix' ? false : null,
          versions: f.FixedVersion ? [f.FixedVersion] : [], state: f.Status || null } });
    }
  } else if (tool === 'grype') {
    if (!Array.isArray(raw.matches) || !raw.descriptor) throw Error('Unrecognized Grype report');
    for (const m of raw.matches) add(m.artifact, m.vulnerability.id, (m.relatedVulnerabilities || []).map(v => v.id),
      { ...(maliciousIds([m.vulnerability.id, ...(m.relatedVulnerabilities || []).map(v => v.id)]) ||
          (/^GHSA-/.test(m.vulnerability.id) && /^Malware in \S/.test(m.vulnerability.description || '')) ? { malicious: true } : {}),
        severity: m.vulnerability.severity, source: m.vulnerability.dataSource,
        fix: { stated: m.vulnerability.fix?.versions?.length ? true : m.vulnerability.fix?.state === 'wont-fix' ? false : null,
          versions: m.vulnerability.fix?.versions || [], state: m.vulnerability.fix?.state || null }, evidence: m.matchDetails });
  } else if (tool === 'osv-scanner') {
    if (!Array.isArray(raw.results)) throw Error('Unrecognized OSV-Scanner report');
    for (const r of raw.results) for (const p of r.packages || []) {
      const pkg = { ...p.package, locations: [r.source?.path].filter(Boolean) }; component(pkg);
      for (const v of p.vulnerabilities || []) {
        const fixed = (v.affected || []).filter(a => a.package?.name === p.package.name)
          .flatMap(a => a.ranges || []).flatMap(r => r.events || []).filter(e => e.fixed).map(e => e.fixed);
        add(pkg, v.id, v.aliases, { ...(maliciousIds([v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])]) || v.database_specific?.['malicious-packages-origins'] ? { malicious: true } : {}),
          severity: v.severity || v.database_specific?.severity || null,
          source: 'OSV', withdrawn: v.withdrawn || null, disputed: v.database_specific?.disputed || null,
          covers: Array.isArray(v.upstream) ? v.upstream : [],
          fix: { stated: fixed.length ? true : null, versions: [...new Set(fixed)], state: null } });
      }
    }
  } else throw Error(`Unknown normalizer: ${tool}`);
  if (['vigievuln', 'grype'].includes(tool)) {
    if (!Array.isArray(inventory?.components)) { inventoryComplete = false; notes.push('Full inventory export missing; findings are only a lower bound.'); }
    else for (const c of inventory.components) component(c);
  }
  const unique = [...new Map(components.map(c => [componentKey(c), c])).values()];
  // A malicious-package advisory VigieVuln did not apply because the project resolves the package from elsewhere
  // (lib/findings/malware.js withoutForeignMalicious: a Git forge tarball, git+, file:…): stated in its source
  // limitations, for every malicious-package advisory matched by that name. Its statement names the package only.
  if (tool === 'vigievuln') for (const limitation of Array.isArray(raw.provenance?.sourceLimitations) ? raw.provenance.sourceLimitations : []) {
    const m = /^(MAL-\d{4}-\d+) designates the registry package ([^\s;]+); this project resolves \2 from (\S+), another artifact of the same name\. The malicious-package advisory was not applied\.$/
      .exec(typeof limitation?.message === 'string' ? limitation.message : '');
    if (!m) continue;
    for (const c of unique.filter(c => c.component === m[2] || (c.ecosystem === 'npm' && c.component === m[2].toLowerCase()))) {
      if (observations.length >= 200000) throw Error('Normalized observation limit');
      observations.push({ input: c.input, target: c.target, ecosystem: c.ecosystem, component: c.component, version: c.version,
        identifier: m[1], status: 'not-applied', code: 'malicious-package-other-artifact', source: limitation.source || null,
        reason: limitation.message, anyMaliciousAdvisory: true });
    }
  }
  // The test fixture directories VigieVuln did not read as the project's dependencies (lib/inventory/path-filter.js).
  const fixtureDirs = tool === 'vigievuln' ? (Array.isArray(raw.excludedDirs) ? raw.excludedDirs : [])
    .filter(e => e?.type === 'test-fixture' && typeof e.dir === 'string' && e.dir.trim()).map(e => e.dir.replace(/^\/+|\/+$/g, '')) : [];
  return { tool, findings, components: unique, inventoryComplete, notes, ...(tool === 'vigievuln' ? { observations, fixtureDirs } : {}),
    scanReliable: tool === 'vigievuln' ? raw.summary?.scanReliable ?? null : null,
    coverage: raw.warnings || [], databaseEvidence: raw.provenance || raw.descriptor?.db || raw.Metadata?.DB || null };
}

// An erratum (DLA, USN, RHSA…) or a tracker's temporary entry groups or precedes CVE identifiers: one tool reports the
// erratum where another reports its CVE. They are counted apart, never as a finding one tool has and another lacks.
const ERRATUM = /^(?:DLA|DSA|DTSA|USN|LSN|RHSA|RHBA|RHEA|ALSA|ALBA|ALEA|ELSA|RLSA|RLBA|RXSA|ALAS\d*|AZL|CGA|MGASA|MGAA|openEuler-SA|SUSE-[A-Z]+|openSUSE-[A-Z]+|TEMP)-/i;

// A file a reference names by its own catalogue name is VigieVuln's component for that file when VigieVuln identifies
// the same file, at the same version, as a compatible product: Grype's generic php-cli at /usr/local/bin/php is
// VigieVuln's binary php there (the product its CPE names, or the name it extends). Only file-identified components
// (generic, binary) are joined so, and only to one VigieVuln component.
function joinFiles(documents) {
  const own = documents.filter(d => d.tool === 'vigievuln');
  if (!own.length) return documents;
  const at = new Map(), exact = new Set();
  for (const row of own.flatMap(d => [...d.components, ...d.findings])) {
    if (!PATHED.has(row.ecosystem)) continue;
    exact.add(componentKey(row));
    for (const file of filePaths(row)) {
      const key = JSON.stringify([row.input, row.target, row.version, file]);
      if (!at.has(key)) at.set(key, new Map());
      at.get(key).set(JSON.stringify([row.ecosystem, row.component]), { ecosystem: row.ecosystem, component: row.component });
    }
  }
  if (!at.size) return documents;
  const compatible = (row, name) => { const theirs = String(row.component).toLowerCase(), ours = String(name).toLowerCase();
    return theirs === ours || (row.products || []).includes(ours) || theirs.startsWith(ours + '-') || ours.startsWith(theirs + '-'); };
  const join = row => {
    if (!PATHED.has(row.ecosystem) || exact.has(componentKey(row))) return row;
    const candidates = new Map();
    for (const file of filePaths(row)) for (const [key, c] of at.get(JSON.stringify([row.input, row.target, row.version, file])) || [])
      if (compatible(row, c.component)) candidates.set(key, c);
    if (candidates.size !== 1) return row;
    const [c] = candidates.values();
    return { ...row, ecosystem: c.ecosystem, component: c.component, rawComponent: row.component };
  };
  return documents.map(d => d.tool === 'vigievuln' ? d : { ...d, findings: d.findings.map(join), components: d.components.map(join) });
}

function canonicalize(documents, osvRecords = []) {
  // A distribution's own record of a CVE (DEBIAN-CVE-…, ALPINE-CVE-…, UBUNTU-CVE-…) is that CVE.
  const aliasId = id => { const m = /^[A-Z]+-(CVE-\d{4}-\d+)$/i.exec(id); return m ? m[1].toUpperCase() : id; };
  const names = f => [...new Set([f.identifier, ...(f.aliases || [])].filter(Boolean).map(aliasId))];
  // Errata never link two findings: one erratum covers several independent CVEs.
  const links = f => names(f).filter(id => !ERRATUM.test(id));
  const recordGroups = osvRecords.map(v => [v.id, ...(v.aliases || [])].filter(Boolean).map(aliasId).filter(id => !ERRATUM.test(id)));
  // A record derived from one vulnerability lists the identifiers it comes from in "upstream": a Chainguard record
  // (CGA-…) names the CVE and its GHSA side by side, as the Wolfi secfixes do, and Grype reports one finding for each.
  // An identifier listed with exactly one CVE, and with no other CVE in any record, is that CVE; a list naming several
  // CVEs (an erratum, a release note) joins nothing, and neither does an identifier two records pair with two CVEs.
  const paired = new Map();
  for (const list of [...osvRecords.map(v => v?.upstream), ...documents.flatMap(d => d.findings.map(f => f.covers))]) {
    if (!Array.isArray(list) || !list.length) continue;
    const ids = [...new Set(list.filter(id => typeof id === 'string').map(aliasId).filter(id => !ERRATUM.test(id)))];
    const cves = ids.filter(id => /^CVE-\d{4}-\d+$/.test(id));
    if (cves.length !== 1) continue;
    for (const id of ids) if (id !== cves[0]) { if (!paired.has(id)) paired.set(id, new Set()); paired.get(id).add(cves[0]); }
    if (paired.size > 1000000) throw Error('Upstream pairing limit');
  }
  const partners = new Map();
  for (const [id, cves] of paired) if (cves.size === 1) {
    const [cve] = cves;
    if (!partners.has(id)) partners.set(id, []);
    if (!partners.has(cve)) partners.set(cve, []);
    partners.get(id).push(cve); partners.get(cve).push(id);
  }
  documents = joinFiles(documents);
  // Two findings on the same component and version are the same finding when their identifiers or aliases meet:
  // one tool names the CVE, another the GHSA, a third a newer CVE with both as aliases.
  // An erratum whose record lists the CVE it covers states one finding per CVE, as the tools that report CVE do.
  let expanded = 0;
  documents = documents.map(doc => ({ ...doc, statedCount: doc.findings.length, findings: doc.findings.flatMap(f => {
    const ids = !links(f).length ? (f.covers || []).filter(id => /^CVE-\d{4}-\d+$/.test(id)) : [];
    expanded += ids.length || 1;
    if (expanded > 100000) throw Error('Canonical finding limit');
    return ids.length ? ids.map(id => ({ ...f, identifier: id, aliases: [], viaErratum: f.identifier })) : [f];
  }) }));
  const groups = new Map();
  for (const doc of documents) for (const f of doc.findings) {
    const key = componentKey(f);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  if (groups.size * recordGroups.length > 20000000) throw Error('Alias comparison work limit');
  const canonical = new Map(), unresolved = [];
  for (const [key, findings] of groups) {
    const parent = new Map();
    const find = id => {
      if (!parent.has(id)) parent.set(id, id);
      let root = id;
      while (parent.get(root) !== root) root = parent.get(root);
      while (parent.get(id) !== id) { const next = parent.get(id); parent.set(id, root); id = next; }
      return root;
    };
    const union = ids => { for (const id of ids.slice(1)) parent.set(find(id), find(ids[0])); };
    for (const f of findings) { const ids = links(f); ids.forEach(find); union(ids); }
    for (const ids of recordGroups) { const present = ids.filter(id => parent.has(id)); if (present.length > 1) union(present); }
    for (const id of [...parent.keys()]) for (const partner of partners.get(id) || []) if (parent.has(partner)) union([id, partner]);
    const members = new Map();
    for (const id of parent.keys()) { const root = find(id); if (!members.has(root)) members.set(root, []); members.get(root).push(id); }
    for (const ids of members.values()) {
      const cves = ids.filter(id => /^CVE-\d{4}-\d+$/.test(id)).sort();
      if (cves.length > 1) unresolved.push({ component: key, ids: ids.sort(), reason: 'several CVE identifiers joined by the tools\' own aliases; counted as one finding' });
      for (const id of ids) canonical.set(key + '\n' + id, cves[0] || ids.slice().sort()[0]);
    }
  }
  const normalized = documents.map(doc => {
    const rows = doc.findings.map(f => { const ids = links(f), key = componentKey(f);
      return ids.length ? { ...f, rawIdentifier: f.identifier, identifier: canonical.get(key + '\n' + ids[0]) }
        : { ...f, rawIdentifier: f.identifier, identifier: aliasId(f.identifier), erratum: true }; });
    const sets = new Map();
    for (const row of rows) {
      const key = findingKey(row);
      if (!sets.has(key)) sets.set(key, { ...row, observations: [] });
      sets.get(key).observations.push({ identifier: row.rawIdentifier, severity: row.severity, fix: row.fix, source: row.source });
    }
    const observations = (doc.observations || []).map(o => { const id = aliasId(o.identifier);
      return { ...o, identifier: canonical.get(componentKey(o) + '\n' + id) || id }; });
    return { ...doc, rawCount: doc.statedCount, findings: [...sets.values()], duplicateCount: rows.length - sets.size,
      ...(doc.observations ? { observations } : {}) };
  });
  return { documents: normalized, unresolved };
}

function compare(documents, statuses, adjudication = { verdicts: {} }) {
  // An incomplete VigieVuln report still states findings: it takes part, and the comparison says it was incomplete.
  const eligible = documents.filter(d => statuses[d.tool] === 'completed' || (d.tool === 'vigievuln' && statuses[d.tool] === 'partial'));
  const vv = eligible.find(d => d.tool === 'vigievuln');
  const refs = eligible.filter(d => d.tool !== 'vigievuln');
  if (!vv || !refs.length) return { comparable: false, reason: 'Requires a VigieVuln report and at least one completed reference scan',
    common: null, commonAll: null, onlyVigieVuln: null, missedByVigieVuln: null, absentNoted: null, absentOneReference: null,
    absentSeveralReferences: null, differences: [], byEcosystem: {}, pairwise: {}, errata: {} };
  const errata = Object.fromEntries(eligible.map(d => [d.tool, d.findings.filter(f => f.erratum).length]));
  const sets = new Map(eligible.map(d => [d.tool, new Map(d.findings.filter(f => !f.erratum).map(f => [findingKey(f), f]))]));
  const union = new Map(refs.flatMap(d => [...sets.get(d.tool)]));
  const inventories = new Map(eligible.map(d => [d.tool, { exact: new Set(d.components.map(componentKey)),
    names: new Set(d.components.map(c => JSON.stringify([c.ecosystem, c.component]))) }]));
  const own = sets.get('vigievuln'), differences = [], byEcosystem = Object.create(null);
  const noted = new Map((vv.observations || []).map(o => [findingKey(o), o]));
  const notedMalicious = new Map((vv.observations || []).filter(o => o.anyMaliciousAdvisory).map(o => [componentKey(o), o]));
  const malicious = key => notedMalicious.size ? refs.some(d => sets.get(d.tool).get(key)?.malicious) && notedMalicious.get(componentKey(union.get(key))) : null;
  // A finding the references read from a test fixture VigieVuln states it did not read: every location of it lies there.
  const fixtureDirs = (vv.fixtureDirs || []).map(dir => `/${dir}/`);
  const fixture = key => {
    if (!fixtureDirs.length) return null;
    const locations = refs.flatMap(d => sets.get(d.tool).get(key)?.locations || []).filter(l => typeof l === 'string' && l);
    const dirs = locations.map(l => fixtureDirs.find(dir => `/${l.replace(/^\/+/, '')}`.includes(dir)));
    const dir = locations.length && dirs.every(Boolean) && dirs[0];
    return dir ? { status: 'not-read', code: 'test-fixture', source: null,
      reason: 'In a test fixture directory: VigieVuln does not read its manifests as the project\'s dependencies and lists the directory among those it ignored.', directory: dir.slice(1, -1) } : null;
  };
  const absent = { absentNoted: 0, absentOneReference: 0, absentSeveralReferences: 0 };
  const count = (eco, key) => { byEcosystem[eco] ||= { common: 0, commonAll: 0, onlyVigieVuln: 0, missedByVigieVuln: 0, missedByAllReferences: 0 }; byEcosystem[eco][key]++; };
  let commonAll = 0, common = 0, missedByAllReferences = 0;
  for (const [key, row] of new Map([...own, ...union])) {
    const present = eligible.filter(d => sets.get(d.tool).has(key)).map(d => d.tool);
    if (present.length === eligible.length) { commonAll++; count(row.ecosystem, 'commonAll'); }
    if (own.has(key) && union.has(key)) { common++; count(row.ecosystem, 'common'); }
    const direction = !own.has(key) ? 'missedByVigieVuln' : !union.has(key) ? 'onlyVigieVuln' : null;
    if (!direction) continue;
    count(row.ecosystem, direction);
    if (direction === 'missedByVigieVuln' && present.length === refs.length) { missedByAllReferences++; count(row.ecosystem, 'missedByAllReferences'); }
    // Absent from VigieVuln's findings is one of three things: VigieVuln read the advisory and states why it is not a
    // finding; one reference alone reports it; several references report it.
    const observation = direction === 'missedByVigieVuln' ? noted.get(key) || malicious(key) || fixture(key) : null;
    if (direction === 'missedByVigieVuln') absent[observation ? 'absentNoted' : present.length > 1 ? 'absentSeveralReferences' : 'absentOneReference']++;
    const silent = eligible.filter(d => !present.includes(d.tool));
    const causes = [];
    for (const d of silent) {
      const inventoried = inventories.get(d.tool).exact.has(componentKey(row));
      const otherVersion = !inventoried && inventories.get(d.tool).names.has(JSON.stringify([row.ecosystem, row.component]));
      if (!inventoried) causes.push({ cause: otherVersion ? 'component inventoried at another version' : 'component not inventoried', tool: d.tool,
        evidence: d.inventoryComplete ? 'exact component/version absent from full export' : 'absent from partial inventory; not conclusive' });
      else causes.push({ cause: 'inventoried, advisory not reported', tool: d.tool,
        evidence: 'component/version inventoried; check raw source and affected ranges before choosing either cause' });
    }
    if (row.isDev || /test|dev/i.test(row.scope || '')) causes.push({ cause: 'development dependency scope', evidence: { scope: row.scope, isDev: row.isDev } });
    if (row.withdrawn || row.disputed) causes.push({ cause: 'withdrawn or disputed record', evidence: { withdrawn: row.withdrawn, disputed: row.disputed } });
    if (row.observations?.length > 1) causes.push({ cause: 'duplicate identifiers', evidence: row.observations.map(o => o.identifier) });
    const id = digest(key);
    differences.push({ id, direction, ...row, present, absent: silent.map(d => d.tool), causes,
      ...(observation ? { notedByVigieVuln: { status: observation.status, code: observation.code, reason: observation.reason, source: observation.source } } : {}),
      verdict: adjudication.verdicts?.[id] || { verdict: 'unreviewed' } });
  }
  // One line per reference: what both report, what only one of the two reports.
  const pairwise = Object.fromEntries(refs.map(d => { const theirs = sets.get(d.tool);
    const both = [...own.keys()].filter(k => theirs.has(k)).length;
    return [d.tool, { both, onlyVigieVuln: own.size - both, onlyReference: theirs.size - both }]; }));
  return { comparable: true, participants: eligible.map(d => d.tool), vigievulnIncomplete: statuses.vigievuln === 'partial', common, commonAll,
    allFourCompleted: eligible.length === 4, onlyVigieVuln: differences.filter(d => d.direction === 'onlyVigieVuln').length,
    missedByVigieVuln: differences.filter(d => d.direction === 'missedByVigieVuln').length, missedByAllReferences, ...absent,
    references: refs.map(d => d.tool), differences, byEcosystem, pairwise, errata };
}

module.exports = { identity, componentKey, findingKey, normalize, canonicalize, compare };
