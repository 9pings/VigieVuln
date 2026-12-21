'use strict';
// Why a lookup got no usable answer, in one line, with what the user can do about it.
//
// A response is classified from its status, the proxy's own tag (x-fad-proxy) and, for a
// refusal by the hosted proxy itself, the JSON error body it sends (lib/server.js of the server:
// `terms_required`, "this key is limited to the proxy API"...). Only known codes and known
// messages are recognised: a response body is never rendered, whatever it says.

const BODY_LIMIT = 4096;
// The hosted proxy's refusals, by JSON `code` or by their exact `error` text.
const PROXY_REFUSALS = [
	{match: b => b.code === 'terms_required' || b.error === 'current terms acceptance required', class: 'proxy-terms',
		cause: 'the account behind the proxy key has not accepted the current terms of service',
		remedy: 'run `vigievuln login` (or open https://www.vigievuln.fr/account) and accept the current terms, then scan again'},
	{match: b => b.error === 'this key is limited to the proxy API', class: 'proxy-key-scope',
		cause: 'the proxy key was sent to a service other than the proxy API',
		remedy: 'use the proxy key only as the proxy key (`--set-proxy-cache-token <key>`)'},
	{match: b => b.error === 'this account session is limited to project monitoring', class: 'proxy-key-scope',
		cause: 'an account session token was given where a proxy key is expected',
		remedy: 'create a proxy key at https://www.vigievuln.fr/account and save it with `vigievuln --set-proxy-cache-token <key>`'},
	{match: b => b.error === 'a verified account proxy key is required', class: 'proxy-key-scope',
		cause: 'this proxy accepts only keys of a verified account',
		remedy: 'verify your account at https://www.vigievuln.fr/account, then create a proxy key (`--set-proxy-cache-token <key>`)'},
	{match: b => b.error === 'sign in to download bundles' || b.error === 'unauthorized', class: 'proxy-key',
		cause: 'the proxy key is missing, invalid, expired or revoked',
		remedy: 'create a key from your verified account at https://www.vigievuln.fr/account, then `vigievuln --set-proxy-cache-token <key>`'},
];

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

/** Read the JSON error body of a proxy refusal: {code, error} restricted to known shapes, or null. */
async function proxyErrorBody(response) {
	try {
		if (!response || typeof response.clone !== 'function') return null;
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
		return {
			...(typeof body.code === 'string' && /^[a-z_]{1,40}$/.test(body.code) ? {code: body.code} : {}),
			...(typeof body.error === 'string' && body.error.length <= 120 ? {error: body.error} : {}),
		};
	} catch { return null; }
}

function retryAfterSeconds(response, now = Date.now()) {
	return require('./request-failure').responseFailure(response, {now}).retryAfterSeconds ?? null;
}

/**
 * Classify an unusable outcome. `response` or `error`; `viaProxy` when the request went
 * through a proxy route; `body` the result of proxyErrorBody for a proxy refusal.
 * → {class, status, scope: 'proxy'|'source', cause, remedy, retryAfterSeconds?}
 */
function classifyFailure({response = null, error = null, viaProxy = false, body = null, sourceId = null} = {}) {
	const label = sourceInfo(sourceId).label;
	if (error) {
		const code = error.code || error.cause?.code || '';
		if (code === 'SOURCE_TIME_BUDGET' || code === 'SCAN_TIME_BUDGET')
			return {class: 'time-budget', status: null, scope: 'source', cause: error.message, remedy: 'raise --timeout / --source-timeout, or run again: what was fetched is cached'};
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
	if (viaProxy && !tag && body) {
		const known = PROXY_REFUSALS.find(r => r.match(body));
		if (known && (status === 401 || status === 403)) return {class: known.class, status, scope: 'proxy', cause: known.cause, remedy: known.remedy};
	}
	if (viaProxy && !tag && status === 401) return {class: 'proxy-key', status, scope: 'proxy', cause: PROXY_REFUSALS[4].cause, remedy: PROXY_REFUSALS[4].remedy};
	if (viaProxy && !tag && status === 403) return {class: 'proxy-refused', status, scope: 'proxy', cause: 'the proxy refused this key (HTTP 403)', remedy: 'check your account, terms and key with `vigievuln login`'};
	if (viaProxy && !tag && status === 426) return {class: 'proxy-upgrade', status, scope: 'proxy', cause: 'this VigieVuln version is older than the proxy accepts', remedy: 'update with `npm install -g vigievuln@latest`'};
	if (viaProxy && !tag && status === 429) return {class: 'proxy-quota', status, scope: 'proxy', ...withRetry,
		cause: `the request quota of this proxy key was reached${retry != null ? ` (retry after ${retry}s)` : ''}`, remedy: 'wait, and avoid running several scans with one key at the same time'};
	if (viaProxy && tag === 'denied') return {class: 'proxy-source-budget', status, scope: 'source', ...withRetry,
		cause: `the proxy's request budget towards ${label} is exhausted (HTTP ${status}, a server-side limit, not your key)`,
		remedy: join(['retry later', skipRemedy(sourceId), nvdKey(sourceId)])};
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

module.exports = {proxyErrorBody, classifyFailure, staleCause, describe, sourceInfo, PROXY_REFUSALS};
