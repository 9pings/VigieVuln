// Why a lookup got no usable answer, in one line, with what the user can do about it.
//
// A response is classified from its status, the proxy's own tag (x-fad-proxy) and, for an answer
// of the hosted proxy itself, the JSON error body it sends: `{error, code}` (the server's
// docs/SPEC-vigievuln-server.md §7.1). The machine-readable `code` is matched first; the English
// `error` texts of servers that predate codes stay recognised as a fallback. Only known codes and
// known messages are recognised: a response body is never rendered, whatever it says.

const BODY_LIMIT = 4096;
// The hosted proxy's refusals of the key itself, by JSON `code` or by their exact `error` text.
const PROXY_REFUSALS = [
	{code: 'terms_required', texts: ['current terms acceptance required'], class: 'proxy-terms',
		cause: 'the account behind the proxy key has not accepted the current terms of service',
		remedy: 'run `vigievuln login` (or open https://www.vigievuln.fr/account) and accept the current terms, then scan again'},
	{code: 'key_scope', texts: ['this key is limited to the proxy API'], class: 'proxy-key-scope',
		cause: 'the proxy key was sent to a service other than the proxy API',
		remedy: 'use the proxy key only as the proxy key (`--set-proxy-cache-token <key>`)'},
	{code: 'session_scope', texts: ['this account session is limited to project monitoring'], class: 'proxy-key-scope',
		cause: 'an account session token was given where a proxy key is expected',
		remedy: 'create a proxy key at https://www.vigievuln.fr/account and save it with `vigievuln --set-proxy-cache-token <key>`'},
	{code: 'verified_key_required', texts: ['a verified account proxy key is required'], class: 'proxy-key-scope',
		cause: 'this proxy accepts only keys of a verified account',
		remedy: 'verify your account at https://www.vigievuln.fr/account, then create a proxy key (`--set-proxy-cache-token <key>`)'},
	{code: 'account_required', texts: [], class: 'proxy-key-scope',
		cause: 'the proxy key is tied to no account',
		remedy: 'sign in with `vigievuln login`, or use a proxy key of your account (`--set-proxy-cache-token <key>`)'},
	{code: 'session_required', texts: [], class: 'proxy-key',
		cause: 'an account session is required and none was sent',
		remedy: 'sign in with `vigievuln login`'},
	{code: 'unauthorized', texts: ['sign in to download bundles', 'unauthorized'], class: 'proxy-key',
		cause: 'the proxy key is missing, invalid, expired or revoked',
		remedy: 'create a key from your verified account at https://www.vigievuln.fr/account, then `vigievuln --set-proxy-cache-token <key>`'},
];
const KEY_REFUSAL = PROXY_REFUSALS.find(r => r.code === 'unauthorized');
/** The refusal a body names: by its code, else (a server that predates codes) by its exact text. */
const refusalOf = body => !body ? null : PROXY_REFUSALS.find(r => body.code && r.code === body.code) || PROXY_REFUSALS.find(r => r.texts.includes(body.error)) || null;
const UPGRADE = {class: 'proxy-upgrade', cause: 'this VigieVuln version is older than the proxy accepts', remedy: 'update with `npm install -g vigievuln@latest`'};

function sourceInfo(sourceId) {
	const SOURCES = require('../scan/source-health').SOURCES;
	return SOURCES[sourceId] || {label: sourceId || 'the source', flag: ''};
}
function skipRemedy(sourceId) {
	const flag = sourceInfo(sourceId).flag;
	return /^--/.test(flag || '') ? `skip it with ${flag}` : null;
}
function nvdKey(sourceId) { return sourceId === 'nvd' ? 'with your own NVD key and without the proxy (`vigievuln --set-nvd-key <KEY>`, free)' : null; }
const join = parts => parts.filter(Boolean).join('; or ');

// The answers whose JSON body is the service's own (never a source's): a refusal of the proxy
// itself (no tag), an admission refusal (`denied`), an engine failure (`error`), a remembered
// absence (`negative`) and an answer of the service's mirrors (`mirror`). `pass` is the source's.
const SERVICE_TAGS = new Set(['denied', 'error', 'negative', 'mirror']);
const SERVICE_STATUSES = new Set([401, 403, 410, 426, 429, 500, 502, 503]);
/** Does this proxy answer carry a JSON error body of the service, worth reading for its code? */
function hasServiceBody(response) {
	const status = Number(response?.status), tag = response?.headers?.get?.('x-fad-proxy') || null;
	if (!SERVICE_STATUSES.has(status)) return false;
	return !tag ? true : SERVICE_TAGS.has(tag) && status !== 401 && status !== 403 && status !== 426;
}

const bodies = new WeakMap();
/** Read the JSON error body of a proxy answer: {code, error, rid} restricted to known shapes, or null. Read once per response. */
function proxyErrorBody(response) {
	if (!response || typeof response !== 'object') return Promise.resolve(null);
	let pending = bodies.get(response);
	if (!pending) { pending = readErrorBody(response); bodies.set(response, pending); }
	return pending;
}
async function readErrorBody(response) {
	try {
		if (typeof response.clone !== 'function' || response.bodyUsed) return null;
		if (!/json/i.test(response.headers?.get?.('content-type') || '')) return null;
		const reader = response.clone().body?.getReader?.();
		if (!reader) return null;
		const chunks = []; let size = 0;
		for (;;) {
			const {done, value} = await reader.read();
			if (done) break;
			size += value.length;
			// Not awaited: cancelling one branch of a cloned body settles only once both are cancelled.
			if (size > BODY_LIMIT) { void reader.cancel().catch(() => {}); return null; }
			chunks.push(Buffer.from(value));
		}
		const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
		if (!body || typeof body !== 'object') return null;
		// Codes are lower case, except CLI_UPGRADE_REQUIRED, kept as first published.
		return {
			...(typeof body.code === 'string' && (/^[a-z_]{1,40}$/.test(body.code) || body.code === 'CLI_UPGRADE_REQUIRED') ? {code: body.code} : {}),
			...(typeof body.error === 'string' && body.error.length <= 120 ? {error: body.error} : {}),
			...(typeof body.rid === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(body.rid) ? {rid: body.rid} : {}),
		};
	} catch { return null; }
}

function retryAfterSeconds(response, now = Date.now()) {
	return require('./request-failure').responseFailure(response, {now}).retryAfterSeconds ?? null;
}
/** "45s", "12 min", "2 h": a Retry-After as a person reads it. */
function waitText(seconds) {
	if (seconds < 120) return `${seconds}s`;
	if (seconds < 7200) return `${Math.ceil(seconds / 60)} min`;
	return `${Math.round(seconds / 3600)} h`;
}

// The answers of the service known by their code (§7.1), for a lookup of `label`. Each returns the
// failure, or null to let the status decide. `pacing`: a wait the lookup may make, never counted
// as a failure of the source while it waits; `noCircuit`: never opens the source's circuit;
// `answered`: an answer (an absence), not a failure at all.
const CODED = {
	rate_limited: ({status, retry}) => ({class: 'proxy-quota', scope: 'proxy',
		cause: `the request quota of this proxy key was reached${retry != null ? ` (retry after ${retry}s)` : ''}`, remedy: 'wait, and avoid running several scans with one key at the same time'}),
	upstream_quota: ({retry, sourceId}) => ({class: 'proxy-upstream-quota', scope: 'proxy', noCircuit: true,
		cause: `this proxy key's hourly allowance of requests to the sources is spent${retry != null ? ` (renewed in ${waitText(retry)})` : ''}; answers the proxy already holds still come`,
		remedy: join([`wait${retry != null ? ` ${waitText(retry)}` : ''} and run again: what was fetched is cached`, nvdKey(sourceId)])}),
	budget_exhausted: ({status, label, sourceId}) => ({class: 'proxy-source-budget', scope: 'source',
		cause: `the proxy's request budget towards ${label} is exhausted (HTTP ${status}, a server-side limit, not your key)`,
		remedy: join(['retry later', skipRemedy(sourceId), nvdKey(sourceId)])}),
	source_rate_limited: ({retry, label, sourceId}) => ({class: 'proxy-source-pacing', scope: 'source', noCircuit: true,
		cause: `${label} rate-limited the proxy moments ago; the proxy does not ask it again before ${retry != null ? `${waitText(retry)}` : 'its Retry-After'}`,
		remedy: join(['retry later', skipRemedy(sourceId)])}),
	capacity_reached: ({status, retry}) => ({class: 'proxy-capacity', scope: 'proxy', pacing: true,
		cause: `the proxy is at its capacity of concurrent requests (HTTP ${status}${retry != null ? `, retry after ${waitText(retry)}` : ''})`,
		remedy: 'retry later: what was fetched is cached'}),
	overloaded: ({status, retry}) => ({class: 'proxy-overloaded', scope: 'proxy', pacing: true,
		cause: `the proxy is overloaded (HTTP ${status}${retry != null ? `, retry after ${waitText(retry)}` : ''})`,
		remedy: 'retry later: what was fetched is cached'}),
	mirror_not_ready: ({retry, label, sourceId}) => ({class: 'proxy-mirror-not-ready', scope: 'proxy',
		cause: `the proxy's own copy of ${label} is not ready yet (being imported or rebuilt${retry != null ? `; retry after ${waitText(retry)}` : ''})`,
		remedy: join(['retry later', skipRemedy(sourceId)])}),
	source_unavailable: ({status, retry, label, sourceId}) => ({class: 'source-outage', scope: 'source',
		cause: `${label} gave the proxy no usable answer (HTTP ${status})${retry != null ? `; the proxy asks it again in ${waitText(retry)}` : ''}`,
		remedy: join(['retry later', skipRemedy(sourceId)])}),
	// A cap of the service on one answer (too many records for one lookup): the lookup has no answer, so
	// the lane that needed it is incomplete (a failure of completeness), but the source is not failing:
	// never an outage, never its circuit. Asking again gives the same answer.
	result_limit: ({label, sourceId}) => ({class: 'proxy-result-limit', scope: 'proxy', noCircuit: true,
		cause: `the proxy's answer for this lookup of ${label} exceeds its result limit (too many records for one query)`,
		remedy: join(['this lookup cannot be answered through the proxy as it stands; report it so the limit can be reviewed', skipRemedy(sourceId)])}),
	bulk_unavailable: () => ({class: 'proxy-bulk-unavailable', scope: 'proxy',
		cause: 'the proxy no longer relays this bulk download', remedy: 'update VigieVuln (`npm install -g vigievuln@latest`): current versions use targeted lookups'}),
	source_not_found: ({status, label}) => ({class: 'source-not-found', scope: 'source', answered: true,
		cause: `${label} has no such entry (HTTP ${status}, its answer, remembered by the proxy)`, remedy: null}),
	not_in_mirror: ({label}) => ({class: 'mirror-absent', scope: 'source', answered: true,
		cause: `the proxy's mirror of ${label} does not hold this record`, remedy: null}),
	internal_error: ({status, rid}) => ({class: 'proxy-outage', scope: 'proxy',
		cause: `the proxy failed (HTTP ${status}${rid ? `, reference ${rid}` : ''})`, remedy: rid ? 'retry later; if it persists, report the reference' : 'retry later'}),
	CLI_UPGRADE_REQUIRED: () => ({...UPGRADE, scope: 'proxy'}),
};
/** The classes a lookup may wait for (a Retry-After), counted against the source only when it ends refused. */
const PACING_CLASSES = new Set(['source-rate-limit', 'proxy-quota', 'proxy-capacity', 'proxy-overloaded']);

/**
 * Classify an unusable outcome. `response` or `error`; `viaProxy` when the request went
 * through a proxy route; `body` the result of proxyErrorBody for an answer of the proxy.
 * → {class, status, scope: 'proxy'|'source', cause, remedy, retryAfterSeconds?, code?, pacing?, noCircuit?, answered?}
 */
function classifyFailure({response = null, error = null, viaProxy = false, body = null, sourceId = null} = {}) {
	const label = sourceInfo(sourceId).label;
	if (error) {
		// A source out of the run since a network failure: that failure's code, not the internal one.
		const code = error.code === 'SOURCE_ALREADY_DOWN' && !Number.isInteger(error.status) ? error.original || 'network error' : error.code || error.cause?.code || '';
		if (code === 'SOURCE_TIME_BUDGET' || code === 'SCAN_TIME_BUDGET')
			return {class: 'time-budget', status: null, scope: 'source', cause: error.message, remedy: 'raise --timeout / --source-timeout, or run again: what was fetched is cached'};
		// A source taken out of the run earlier: the cause is the answer it gave then (a refusal is no network failure).
		if (code === 'SOURCE_ALREADY_DOWN' && Number.isInteger(error.status))
			return classifyFailure({response: {status: error.status, headers: {get: () => null}}, viaProxy, sourceId});
		if (code === 'PROXY_RETRY_SKIPPED')
			return {class: 'skipped', status: error.status || null, scope: 'source', cause: 'the retries were skipped from the keyboard', remedy: 'run again later'};
		if (error.name === 'TimeoutError' || /timeout|timed out|aborted/i.test(`${code} ${error.message}`))
			return {class: 'timeout', status: null, scope: viaProxy ? 'proxy' : 'source', cause: `${viaProxy ? 'the proxy' : label} did not answer in time`, remedy: 'check the connection; run again (what was fetched is cached)'};
		return {class: 'network', status: null, scope: viaProxy ? 'proxy' : 'source', cause: `no network answer from ${viaProxy ? 'the proxy' : label} (${String(code || error.message || 'network error').slice(0, 60)})`,
			remedy: 'check the connection or the corporate proxy (`--proxy <url>`)'};
	}
	const status = Number(response?.status) || null, tag = response?.headers?.get?.('x-fad-proxy') || null;
	const retry = response ? retryAfterSeconds(response) : null;
	const withRetry = retry != null ? {retryAfterSeconds: retry} : {};
	// The refusals of the key itself: by code first, else by the text of a server that predates codes.
	if (viaProxy && !tag && body && (status === 401 || status === 403)) {
		const known = refusalOf(body);
		if (known) return {class: known.class, status, scope: 'proxy', cause: known.cause, remedy: known.remedy, ...(body.code ? {code: body.code} : {})};
	}
	// The other answers of the service, by code. A body tagged `pass` is the source's: never read.
	if (viaProxy && body?.code && tag !== 'pass' && Object.hasOwn(CODED, body.code)) {
		const known = CODED[body.code]({status, retry, label, sourceId, rid: body.rid});
		if (known) return {...known, status, code: body.code, ...withRetry};
	}
	if (viaProxy && tag === 'negative' && (status === 404 || status === 410)) return {...CODED.source_not_found({status, label}), status};
	if (viaProxy && !tag && status === 401) return {class: 'proxy-key', status, scope: 'proxy', cause: KEY_REFUSAL.cause, remedy: KEY_REFUSAL.remedy};
	if (viaProxy && !tag && status === 403) return {class: 'proxy-refused', status, scope: 'proxy', cause: 'the proxy refused this key (HTTP 403)', remedy: 'check your account, terms and key with `vigievuln login`'};
	if (viaProxy && !tag && status === 426) return {...UPGRADE, status, scope: 'proxy'};
	if (viaProxy && !tag && status === 429) return {...CODED.rate_limited({status, retry}), status, ...withRetry};
	if (viaProxy && tag === 'denied') return {...CODED.budget_exhausted({status, label, sourceId}), status, ...withRetry};
	if (status === 429) return {class: 'source-rate-limit', status, scope: 'source', ...withRetry,
		cause: `${label} rate-limits requests (HTTP 429${retry != null ? `, retry after ${retry}s` : ''})`,
		remedy: join(['retry later', nvdKey(sourceId), skipRemedy(sourceId)])};
	if (status === 403) return {class: 'source-refused', status, scope: 'source',
		cause: sourceId === 'nvd' && !viaProxy ? 'NVD refused the request (HTTP 403: its public rate limit without a key)' : `${label} refused the request (HTTP 403)`,
		remedy: join([nvdKey(sourceId) && !viaProxy ? 'set a free NVD key (`vigievuln --set-nvd-key <KEY>`)' : null, skipRemedy(sourceId)]) || 'retry later'};
	if (viaProxy && !tag && status >= 500) return {class: 'proxy-outage', status, scope: 'proxy', ...withRetry,
		cause: `the proxy is unavailable (HTTP ${status})`, remedy: 'retry later, or scan with saved data (`--offline`)'};
	if (status >= 500) return {class: 'source-outage', status, scope: 'source', ...withRetry,
		cause: `${label}${viaProxy ? ' (through the proxy)' : ''} is unavailable (HTTP ${status})`, remedy: join(['retry later', skipRemedy(sourceId)])};
	return {class: 'http', status, scope: 'source', cause: `${label} answered HTTP ${status ?? '?'}`, remedy: 'retry later'};
}

/** The cause of a stale answer from the proxy: it served saved data because its refresh failed. */
function staleCause(response, sourceId) {
	const status = response?.headers?.get?.('x-fad-proxy-refresh-status'), cause = response?.headers?.get?.('x-fad-proxy-refresh-cause');
	const fetchedAt = response?.headers?.get?.('x-fad-proxy-fetched-at');
	const why = cause === 'rate-limit' ? `${sourceInfo(sourceId).label} rate-limited the proxy` : cause === 'admission' ? 'the proxy\'s request budget for this source is exhausted'
		: status ? `the source answered HTTP ${status}` : 'the proxy could not refresh it';
	return {class: 'source-stale', status: Number(status) || null, scope: 'source',
		cause: `the proxy served saved data${fetchedAt && Number.isFinite(Date.parse(fetchedAt)) ? ` from ${new Date(Date.parse(fetchedAt)).toISOString().slice(0, 10)}` : ''} because ${why}`,
		remedy: 'the report dates this data; run again later for a fresh answer'};
}

/** One line: "<label>: <cause>. <consequence> Remedy: <remedy>." */
function describe(sourceId, failure, consequence = '') {
	const label = sourceInfo(sourceId).label;
	return `${label}: ${failure.cause}.${consequence ? ' ' + consequence : ''}${failure.remedy ? ` Remedy: ${failure.remedy}.` : ''}`;
}

module.exports = {proxyErrorBody, hasServiceBody, classifyFailure, staleCause, describe, sourceInfo, waitText, PROXY_REFUSALS, PACING_CLASSES};
