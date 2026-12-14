'use strict';

// ConanCenter packages assessed against NVD by product name and version.
// The curated table (data/conancenter-cpe.json) says which recipe names are NVD
// products. For such a component, NVD is asked for every record naming the product
// and each configuration is evaluated at the declared version with the rules of the
// image product lane (lib/artifacts/product-advisories.js). A record whose version
// fields are not understood gives no finding and is listed as undetermined.
// The repository/OSV lane is independent: both lanes add up in the merge.
const { conanProduct, upstreamVersion } = require('../../providers/conancenter/products');
const { eligibility, repositoryNotice } = require('./conancenter');

const NAMESPACE = 'conancenter-product-nvd/1';
const WINDOW_MS = 30000;
const REFUSAL = /^params\.(?:catalog|product|cpe|version): |^Unknown ConanCenter product CPE$/;

const ADVICE = {
	'conancenter-product-version-not-upstream': 'This version names a ConanCenter snapshot or a system package, not an upstream release; review the packaged source.',
	'conancenter-product-version-not-comparable': 'The version scheme of this release is not supported for this product; review the upstream advisories for this version.',
	'conancenter-product-cached-consultation-unavailable': 'Run an online scan to save the NVD consultation, then replay offline.',
	'conancenter-product-nvd-unavailable': 'Retry when NVD answers; without an API key NVD accepts five requests per thirty seconds.',
	'conancenter-product-consultation-stale': 'Retry online to refresh the saved NVD consultation.',
	'conancenter-product-relay-operation-unsupported': 'Update the configured relay to support the ConanCenter catalog of nvd/image-product, then retry.',
	'conancenter-product-configurations-undetermined': 'Review the listed NVD records for this version.',
	'conancenter-product-patches-not-interpreted': 'The ConanCenter recipe applies patches that are not interpreted; they may already fix some of the reported vulnerabilities.',
};

function notice(dep, reason, detail, extra = {}) {
	const identity = dep.packageMetadata.cpp;
	return { type: 'dependency-coverage', capability: 'advisories', ecosystem: 'cpp', source: 'nvd', manifestPath: dep.manifestPaths?.[0],
		reason, component: dep.name, evidence: identity,
		message: `C/C++: ${dep.name}${dep.version ? ' ' + dep.version : ''} ${detail} ${ADVICE[reason]}`, ...extra };
}

// An older relay refuses the catalog before contacting NVD.
async function refused(response) {
	if (response.status !== 400 || !require('../../providers').hasProxyRoute()) return null;
	try {
		const chunks = []; let bytes = 0;
		for await (const chunk of response.body) {
			if ((bytes += chunk.length) > 4096) return null;
			chunks.push(Buffer.from(chunk));
		}
		if (REFUSAL.test(JSON.parse(Buffer.concat(chunks).toString('utf8')).error))
			return Object.assign(Error('The relay does not support the ConanCenter product catalog'), { code: 'conancenter-product-relay-operation-unsupported' });
	} catch { /* An unreadable refusal remains a provider gap. */ }
	return null;
}

// NVD's public rate limit is a rolling thirty-second window: five requests without
// an API key, fifty with one (same policy as lib/providers/nvd/enrich.js). A relay
// applies its own limits.
function pacer(opts) {
	const sent = [], sleep = opts.sleep || (ms => new Promise(resolve => setTimeout(resolve, ms)));
	return async () => {
		if (require('../../providers').hasProxyRoute()) return;
		const burst = require('../../config').getNvdApiKey() ? 50 : 5;
		if (sent.length >= burst) {
			const wait = sent[sent.length - burst] + WINDOW_MS - Date.now();
			if (wait > 0) await sleep(wait);
		}
		sent.push(Date.now());
	};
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
	const { consultProduct, readProductAnswer } = require('../../artifacts/product-advisories');
	const { fresh } = require('../../cache/policy');
	const matches = [], coverage = [], answers = new Map(), pace = pacer(opts);
	const targets = [...deps.values()].filter(d => d.ecosystem === 'cpp' && d.packageMetadata?.cpp?.package?.manager === 'conan' && conanProduct(d.name));
	const excluded = [];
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
			if (reason === 'conancenter-product-nvd-excluded') excluded.push(dep.name);
			else if (!provenance) opts.onWarning?.(notice(dep, reason, `is not assessed by product name and version against NVD (${reason}).`, { severity: 'info' }));
			continue;
		}
		const records = new Map(), undetermined = new Set(), failures = [];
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
		if (failures.length) {
			// Missing evidence is never a clean result: findings already established are
			// kept, the component is not counted as consulted and its gaps stay reported.
			opts.onWarning?.(notice(dep, failures[0].code, `${consulted ? 'is only partly assessed' : 'is not assessed'} by product name and version against NVD (${failures[0].code}; ${failures.map(f => `${f.cpe}: ${f.error}`).join('; ')}); no clean verdict is established.`));
			continue;
		}
		if (opts.offline) { replayed++; oldest = Math.min(oldest, fetchedAt); }
		opts.onConsulted?.(dep, 'nvd');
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
	return { matches, coverage };
}

module.exports = { assessConanProducts, NAMESPACE };
