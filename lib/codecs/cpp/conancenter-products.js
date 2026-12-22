'use strict';

// ConanCenter packages assessed by product name and version.
// The curated table (data/conancenter-cpe.json) says which recipe names are NVD
// products. For such a component, NVD is asked for every record naming the product
// and each configuration is evaluated at the declared version with the rules of the
// image product lane (lib/artifacts/product-advisories.js); the CVE records' own
// affected entries are read from the local CVE list (assessRecordLane below). A record
// whose version fields are not understood gives no finding and is listed as undetermined.
// The repository/OSV lane is independent: all lanes add up in the merge.
const { conanProduct, upstreamVersion } = require('../../providers/conancenter/products');
const { eligibility, repositoryNotice } = require('./conancenter');

const NAMESPACE = 'conancenter-product-nvd/1';

const ADVICE = {
	'conancenter-product-version-not-upstream': 'This version names a ConanCenter snapshot or a system package, not an upstream release; review the packaged source.',
	'conancenter-product-version-not-comparable': 'The version scheme of this release is not supported for this product; review the upstream advisories for this version.',
	'conancenter-product-cached-consultation-unavailable': 'Run an online scan to save the NVD consultation, then replay offline.',
	'conancenter-product-nvd-unavailable': 'Retry when NVD answers; without an API key NVD accepts five requests per thirty seconds.',
	'conancenter-product-consultation-stale': 'Retry online to refresh the saved NVD consultation.',
	'conancenter-product-relay-operation-unsupported': 'Update the configured relay to support the ConanCenter catalog of nvd/image-product, then retry.',
	'conancenter-product-configurations-undetermined': 'Review the listed NVD records for this version.',
	'conancenter-product-patches-not-interpreted': 'The ConanCenter recipe applies patches that are not interpreted; they may already fix some of the reported vulnerabilities.',
	'conancenter-product-records-undetermined': 'Review the listed CVE records for this version.',
	'conancenter-product-records-unavailable': 'Refresh the CVE list with an online scan (without --cve-offline and without a relay), then retry.',
};

function notice(dep, reason, detail, extra = {}) {
	const identity = dep.packageMetadata.cpp;
	return { type: 'dependency-coverage', capability: 'advisories', ecosystem: 'cpp', source: 'nvd', manifestPath: dep.manifestPaths?.[0],
		reason, component: dep.name, evidence: identity,
		message: `C/C++: ${dep.name}${dep.version ? ' ' + dep.version : ''} ${detail} ${ADVICE[reason]}`, ...extra };
}


// Repository-lane reasons that say why OSV could not be asked by repository. They
// stop being a gap of a component once it is assessed by product.
const SUPERSEDED = new Set(['conancenter-upstream-repository-unmapped', 'conancenter-version-entry-missing', 'conancenter-recipe-missing',
	'conancenter-upstream-version-alias-unverified', 'conancenter-patched-source-applicability-unknown']);

// A ConanCenter patch is usually a build fix and sometimes a security backport;
// the tool does not read patches, so it cannot tell.
function patchStatement(patches, several) {
	return patches === null ? 'The patches of the ConanCenter recipe for this version, if any, are not known.'
		: patches.length ? `The ConanCenter recipe applies ${patches.length} patch(es) that are not interpreted; they may already fix ${several ? 'some of the reported vulnerabilities' : 'this vulnerability'}.`
			: 'The ConanCenter recipe lists no patch for this version.';
}

async function assessConanProducts(deps, opts = {}) {
	const { consultProduct, readProductAnswer, relayRefusal, pacer } = require('../../artifacts/product-advisories');
	const { fresh } = require('../../cache/policy');
	const matches = [], coverage = [], answers = new Map(), pace = pacer(opts);
	// An older relay refuses the catalog before contacting NVD.
	const refused = relayRefusal('conancenter-product-relay-operation-unsupported', 'The relay does not support the ConanCenter product catalog');
	const targets = [...deps.values()].filter(d => d.ecosystem === 'cpp' && d.packageMetadata?.cpp?.package?.manager === 'conan' && conanProduct(d.name));
	// What the NVD lane established for each component the CVE record lane assesses next.
	const excluded = [], lanes = [];
	let done = 0, oldest = Infinity, replayed = 0;
	for (const dep of targets) {
		const identity = dep.packageMetadata.cpp, product = conanProduct(dep.name), cpes = [product.cpe, ...product.cpeAliases];
		const state = identity.productAssessment = { catalog: 'conancenter', cpe: product.cpe, ...(product.cpeAliases.length ? { aliases: product.cpeAliases } : {}),
			versionScheme: product.scheme.id, evidence: product.evidence, status: 'not-assessed', reason: null };
		const check = { collector: 'nvd-conancenter-product', source: 'nvd', product: dep.name, version: dep.version, cpe: product.cpe, scope: 'upstream-cpe-version', count: 0 };
		coverage.push(check);
		opts.onProgress?.(++done, targets.length);
		// The provenance gaps of the repository lane apply to this lane too, and are
		// already reported by it.
		const provenance = eligibility(identity);
		const reason = provenance || (!upstreamVersion(dep.version) ? 'conancenter-product-version-not-upstream'
			: !product.scheme.valid(dep.version) ? 'conancenter-product-version-not-comparable'
				: opts.nvd === false || opts.sourceProfile === 'eu' ? 'conancenter-product-nvd-excluded' : null);
		if (reason) {
			state.reason = reason;
			Object.assign(check, { execution: 'not-applicable', result: reason === 'conancenter-product-nvd-excluded' ? 'not-consulted' : 'indeterminate', expected: false, reason });
			// These are not retried gaps: the repository lane's own notice, or the
			// advisory coverage of the component, already keeps the report incomplete.
			if (reason === 'conancenter-product-nvd-excluded') {
				excluded.push(dep.name);
				lanes.push({ dep, product, nvd: { ran: false, records: new Set(), unaffected: new Set(), undetermined: new Set() } });
			} else if (!provenance) opts.onWarning?.(notice(dep, reason, `is not assessed by product name and version against NVD (${reason}).`, { severity: 'info' }));
			continue;
		}
		const records = new Map(), undetermined = new Set(), unaffected = new Set(), failures = [];
		let fetchedAt = Infinity, stale = false;
		for (const cpe of cpes) {
			const params = { catalog: 'conancenter', product: dep.name, cpe }, key = JSON.stringify(params);
			// One answer per product and run, whatever the number of versions declared.
			const read = () => {
				if (!answers.has(key)) answers.set(key, pace().then(() => readProductAnswer(params, opts, refused)));
				return answers.get(key);
			};
			try {
				const { saved, error, code } = await consultProduct({ ns: NAMESPACE, cpe, version: dep.version, scheme: product.scheme, read }, opts);
				for (const record of saved.value.records) if (!records.has(record.id)) records.set(record.id, { record, cpe, fetchedAt: saved.fetchedAt });
				for (const id of saved.value.unknown) undetermined.add(id);
				for (const id of Array.isArray(saved.value.unaffected) ? saved.value.unaffected : []) unaffected.add(id);
				fetchedAt = Math.min(fetchedAt, saved.fetchedAt);
				const old = saved.stale || !opts.offline && !fresh(saved.fetchedAt) && !opts.forceUpdate
					|| opts.maxAdvisoryAgeMs > 0 && Date.now() - saved.fetchedAt > opts.maxAdvisoryAgeMs;
				if (error || old) { stale = true; failures.push({ cpe, code: code === 'conancenter-product-relay-operation-unsupported' ? code : 'conancenter-product-consultation-stale', error: error || 'Saved NVD consultation is stale.' }); }
			} catch (error) {
				failures.push({ cpe, error: error.message, code: error.code === 'conancenter-product-relay-operation-unsupported' ? error.code
					: opts.offline ? 'conancenter-product-cached-consultation-unavailable' : 'conancenter-product-nvd-unavailable' });
			}
		}
		// A record established through one CPE is not undetermined for the component.
		for (const id of records.keys()) undetermined.delete(id);
		const consulted = Number.isFinite(fetchedAt), patches = Array.isArray(identity.conancenter?.patches) ? identity.conancenter.patches : null;
		for (const { record, cpe, fetchedAt: observedAt } of records.values()) matches.push({ dep, source: 'nvd', confidence: 'probable', cve: {
			...record,
			nvdRecordEvidence: { status: 'available', fetchedAt: observedAt, stale },
			fixVersion: null,
			identityEvidence: { catalog: 'conancenter', recipe: dep.name, cpe, evidence: product.evidence },
			advisorySource: 'https://nvd.nist.gov/vuln/detail/' + record.id,
			applicabilityEvidence: [{ kind: 'product-version', evidence: {
				observation: identity.observation, catalog: 'conancenter', recipe: dep.name, cpe, version: dep.version, versionScheme: product.scheme.id,
				productEvidence: product.evidence, fetchedAt: observedAt, advisoryId: record.id, patches,
				statement: 'Affected by product name and version in the NVD configuration of this record; build selection and runtime presence are not established. '
					+ patchStatement(patches, false),
			} }],
		} });
		Object.assign(state, { status: failures.length ? (consulted ? 'incomplete' : 'not-assessed') : 'assessed',
			reason: failures[0]?.code || (undetermined.size ? 'conancenter-product-configurations-undetermined' : null),
			findings: records.size, undetermined: [...undetermined].sort(), ...(consulted ? { fetchedAt } : {}), stale, patches });
		Object.assign(check, { execution: !consulted ? 'not-run' : failures.length ? 'partial' : 'completed',
			result: records.size ? 'affected' : failures.length || undetermined.size ? 'indeterminate' : 'no-match',
			...(consulted ? { fetchedAt } : {}), count: records.size, unknown: undetermined.size,
			...(undetermined.size ? { undecidableIds: state.undetermined, affectsAssessment: true } : {}),
			...(state.reason ? { reason: failures[0]?.error || 'Some CPE configuration conditions could not be established.' } : {}) });
		// A record not affected under one CPE and affected or undetermined under another is not "not affected".
		for (const id of [...records.keys(), ...undetermined]) unaffected.delete(id);
		lanes.push({ dep, product, nvd: { ran: consulted, records: new Set(records.keys()), unaffected, undetermined } });
		if (failures.length) {
			// Missing evidence is never a clean result: findings already established are
			// kept, the component is not counted as consulted and its gaps stay reported.
			opts.onWarning?.(notice(dep, failures[0].code, `${consulted ? 'is only partly assessed' : 'is not assessed'} by product name and version against NVD (${failures[0].code}; ${failures.map(f => `${f.cpe}: ${f.error}`).join('; ')}); no clean verdict is established.`));
			continue;
		}
		if (opts.offline) { replayed++; oldest = Math.min(oldest, fetchedAt); }
		// Dated: the oldest NVD answer this component was checked against (lib/freshness/verification.js).
		opts.onConsulted?.(dep, 'nvd', dep.version, Number.isFinite(fetchedAt) && fetchedAt > 1 ? fetchedAt : null);
		if (undetermined.size) opts.onWarning?.(notice(dep, 'conancenter-product-configurations-undetermined',
			`has ${undetermined.size} NVD record(s) naming ${cpes.join(' or ')} whose version conditions could not be evaluated (${state.undetermined.slice(0, 10).join(', ')}${undetermined.size > 10 ? ', …' : ''}); they are not counted as clean.`));
		// One notice per component says how it was assessed and what its patches mean.
		const pending = repositoryNotice(dep), count = `${records.size} finding(s)`;
		if (pending && SUPERSEDED.has(pending.reason)) {
			pending.severity = 'info';
			pending.supersededBy = check.collector;
			pending.message = `C/C++: ${dep.name} ${dep.version}: OSV was not asked by repository (${pending.reason}); `
				+ `the component is assessed by product name and version against NVD (${cpes.join(', ')}): ${count}.${records.size ? ' ' + patchStatement(patches, true) : ''}`;
		} else if (patches?.length && records.size) opts.onWarning?.(notice(dep, 'conancenter-product-patches-not-interpreted',
			`is assessed by product name and version against NVD (${cpes.join(', ')}): ${count}.`, { severity: 'info' }));
	}
	if (excluded.length) opts.onWarning?.({ type: 'dependency-coverage', capability: 'advisories', severity: 'info', ecosystem: 'cpp', source: 'nvd',
		reason: 'conancenter-product-nvd-excluded', count: excluded.length, components: [...new Set(excluded)].sort(),
		message: `C/C++: NVD is excluded by configuration (--no-nvd or the eu source profile); ${excluded.length} ConanCenter component(s) with a known NVD product are not assessed by product name and version: ${[...new Set(excluded)].sort().join(', ')}.` });
	if (replayed) opts.onWarning?.({ type: 'cache-freshness', severity: 'info', source: 'nvd', count: replayed, oldestFetchedAt: new Date(oldest).toISOString(),
		message: `NVD: saved product consultations were used offline for ${replayed} ConanCenter component(s); oldest collection ${new Date(oldest).toISOString()}.` });
	await assessRecordLane(lanes, matches, coverage, opts);
	return { matches, coverage };
}

// Second lane: what the CVE records themselves state as affected for the product, read from the local CVE
// list through its index (lib/advisories/product-records.js: an exact CPE of `cpes` or a declared CNA
// vendor/product pair, never a product name alone). NVD leaves most recent CVEs without a configuration, so
// the NVD lane cannot find them. Both lanes add up to one finding per CVE and component; each finding says
// what each lane established. A record the lane cannot evaluate is listed as undetermined, never clean.
async function assessRecordLane(lanes, matches, coverage, opts) {
	if (!lanes.length) return;
	const records = require('../../advisories/product-records');
	if (opts.disableCveProject) {
		for (const { dep } of lanes) {
			dep.packageMetadata.cpp.productAssessment.records = { status: 'not-consulted', reason: 'conancenter-product-records-excluded' };
			coverage.push({ collector: 'cve-record-conancenter-product', source: 'cveproject', product: dep.name, version: dep.version, scope: 'cve-record-affected', count: 0,
				execution: 'not-applicable', result: 'not-consulted', expected: false, reason: 'CVE list excluded by configuration.' });
		}
		const names = [...new Set(lanes.map(l => l.dep.name))].sort();
		opts.onWarning?.({ type: 'dependency-coverage', capability: 'advisories', severity: 'info', ecosystem: 'cpp', source: 'cveproject',
			reason: 'conancenter-product-records-excluded', count: names.length, components: names,
			message: `C/C++: the CVE list is excluded by configuration (the eu source profile); ${names.length} ConanCenter component(s) are not assessed against what the CVE records state as affected: ${names.join(', ')}.` });
		return;
	}
	// The scan refreshes the local list when it may (online, without a relay); a failed refresh is reported below.
	let refreshError = null;
	if (opts.refreshCveList) try { await opts.refreshCveList(lanes.map(lane => lane.product)); } catch (error) { refreshError = error.message; }
	let index;
	const unavailable = [];
	for (const { dep, product, nvd } of lanes) {
		const identity = dep.packageMetadata.cpp, state = identity.productAssessment;
		const check = { collector: 'cve-record-conancenter-product', source: 'cveproject', product: dep.name, version: dep.version, scope: 'cve-record-affected', count: 0 };
		coverage.push(check);
		const gap = reason => {
			if (state.status === 'assessed') state.status = 'incomplete';
			state.reason ||= 'conancenter-product-records-unavailable';
			unavailable.push({ dep, reason });
		};
		let list, results;
		try {
			list = records.localListState(opts.cacheDir, product, opts);
			if (['missing', 'outdated'].includes(list.state)) {
				Object.assign(check, { execution: 'not-run', result: 'indeterminate', reason: list.reason });
				state.records = { status: 'not-assessed', reason: list.reason };
				gap(refreshError ? `${list.reason} The refresh failed: ${refreshError}` : list.reason);
				continue;
			}
			index ||= require('../../providers/cveproject/download').loadCveIndex(opts.cacheDir);
			results = records.assessProductRecords(index, product, dep.version);
		} catch (error) {
			Object.assign(check, { execution: 'not-run', result: 'indeterminate', reason: error.message });
			state.records = { status: 'not-assessed', reason: error.message };
			gap(error.message);
			continue;
		}
		const verdicts = new Map(results.map(r => [r.id, r]));
		const recordLane = r => ({
			lane: 'cve-record', verdict: !r ? 'no-affected-entry' : r.verdict === true ? 'affected' : r.verdict === false ? 'not-affected' : 'undetermined',
			...(r ? { containers: r.evidence } : {}), ...(r?.reason && r.verdict === null ? { reason: r.reason } : {}),
			...(r?.containersDisagree ? { containersDisagree: true } : {})
		});
		const disagreements = new Set(), patches = Array.isArray(identity.conancenter?.patches) ? identity.conancenter.patches : null;
		// Findings the NVD lane established: the record lane adds its own verdict as evidence.
		for (const match of matches) {
			if (match.source !== 'nvd' || match.dep !== dep) continue;
			const r = verdicts.get(match.cve.id);
			if (r?.verdict === false) disagreements.add(match.cve.id);
			match.cve.applicabilityEvidence = [...(match.cve.applicabilityEvidence || []), { kind: 'product-applicability', evidence: {
				lanes: [{ lane: 'nvd-configuration', verdict: 'affected' }, recordLane(r)], ...(r?.verdict === false ? { disagreement: true } : {}) } }];
		}
		const found = results.filter(r => r.verdict === true && !nvd.records.has(r.id));
		for (const r of found) {
			if (nvd.unaffected.has(r.id)) disagreements.add(r.id);
			matches.push({ dep, source: 'CVEProject', confidence: 'probable', cve: {
				id: r.id, description: r.record.description || '', severity: r.record.severity || 'UNKNOWN', score: r.record.score ?? null,
				published: r.record.published || null, modified: r.record.modified || null, fixVersion: null,
				identityEvidence: { catalog: 'conancenter', recipe: dep.name, identity: [...new Set(r.evidence.flatMap(e => e.identity))], evidence: product.evidence },
				advisorySource: 'https://www.cve.org/CVERecord?id=' + r.id,
				cveRecordEvidence: { status: 'available', listBuiltAt: list.builtAt || null, fetchedAt: list.fetchedAt || null, localList: list.state },
				applicabilityEvidence: [{ kind: 'product-version', evidence: {
					observation: identity.observation, catalog: 'conancenter', recipe: dep.name, version: dep.version, versionScheme: product.scheme.id,
					productEvidence: product.evidence, advisoryId: r.id, patches, containers: r.evidence,
					statement: 'Affected by product name and version in the affected entries of this CVE record; build selection and runtime presence are not established. '
						+ patchStatement(patches, false),
				} }, { kind: 'product-applicability', evidence: {
					lanes: [{ lane: 'nvd-configuration', verdict: !nvd.ran ? 'not-consulted' : nvd.unaffected.has(r.id) ? 'not-affected' : nvd.undetermined.has(r.id) ? 'undetermined' : 'not-listed' }, recordLane(r)],
					...(nvd.unaffected.has(r.id) ? { disagreement: true } : {}) } }],
			} });
		}
		// A CVE some lane established, or one the NVD lane already lists as undetermined, is not listed twice.
		const undetermined = results.filter(r => r.verdict === null && !nvd.records.has(r.id) && !nvd.undetermined.has(r.id)).map(r => r.id);
		const usable = list.state === 'complete', affected = results.filter(r => r.verdict === true).length;
		state.records = { status: usable ? 'assessed' : 'incomplete', reason: list.reason || (undetermined.length ? 'conancenter-product-records-undetermined' : null),
			findings: found.length, concerned: results.length, undetermined, listBuiltAt: list.builtAt || null, fetchedAt: list.fetchedAt || null,
			...(disagreements.size ? { disagreements: [...disagreements].sort() } : {}) };
		// With NVD excluded by configuration, the component is assessed by this lane alone.
		if (usable && state.status === 'not-assessed' && state.reason === 'conancenter-product-nvd-excluded') state.status = 'assessed';
		if (state.status === 'assessed' && undetermined.length) state.reason ||= 'conancenter-product-records-undetermined';
		Object.assign(check, { execution: usable ? 'completed' : 'partial', result: affected ? 'affected' : !usable || undetermined.length ? 'indeterminate' : 'no-match',
			fetchedAt: list.fetchedAt, listBuiltAt: list.builtAt || null, concerned: results.length, count: affected,
			notAffected: results.filter(r => r.verdict === false).length, unknown: undetermined.length,
			...(undetermined.length ? { undecidableIds: undetermined, affectsAssessment: true } : {}),
			...(disagreements.size ? { disagreements: [...disagreements].sort() } : {}),
			reason: list.reason || (undetermined.length ? 'Some CVE record version statements could not be evaluated for this version.' : undefined) });
		if (!usable) gap(list.reason);
		else { const at = Number(list.fetchedAt) || Date.parse(list.fetchedAt || list.builtAt || ''); opts.onConsulted?.(dep, 'cveproject', dep.version, Number.isFinite(at) && at > 1 ? at : null); }
		if (undetermined.length) opts.onWarning?.(notice(dep, 'conancenter-product-records-undetermined',
			`has ${undetermined.length} CVE record(s) naming the product whose version statements could not be evaluated for this version (${undetermined.slice(0, 10).join(', ')}${undetermined.length > 10 ? ', …' : ''}); they are not counted as clean.`, { source: 'cveproject' }));
	}
	if (unavailable.length) {
		const names = [...new Set(unavailable.map(u => u.dep.name))].sort();
		opts.onWarning?.({ type: 'dependency-coverage', capability: 'advisories', ecosystem: 'cpp', source: 'cveproject',
			reason: 'conancenter-product-records-unavailable', count: names.length, components: names,
			message: `C/C++: ${names.length} ConanCenter component(s) are not fully assessed against what the CVE records state as affected (${unavailable[0].reason}): ${names.join(', ')}; no clean verdict is established. ${ADVICE['conancenter-product-records-unavailable']}` });
	}
}


module.exports = { assessConanProducts, NAMESPACE };
