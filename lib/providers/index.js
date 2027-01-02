/**
 * The single entry point for public data lookups. Callers name the provider,
 * operation and subject; the provider owns HTTP details. The router chooses a
 * local semantic cache, the shared server, or a direct source request.
 */
const crypto = require("node:crypto");
const { requestKey, credentialScope, responseHeaders, cacheResponseHeaders, responseFetchedAt } = require("./common");
const providers = [
	require("./nvd"), require("./osv"), require("./packagist"), require("./epss"),
	require("./kev"), require("./eol"), require("./npm"), require("./pypi"),
	require("./cargo"), require("./conancenter"), require("./ruby"), require("./go"), require("./nuget"), require("./msrc"), require("./android"), require("./app-indicators"), require("./android-log"),
	require("./wordfence"), require("./wordpress"), require("./wpvulnerability"), require("./github"), require("./drupal"),
	require("./maven"), require("./hashid"), require("./osvdb"), require("./retire"),
	require("./euvd"), require("./certfr"), require("./gcve"), require("./vigievuln"), require("./alpine"), require("./debian"), require("./rubysec"), require("./redhat"), require("./azurelinux"), require("./wolfi"), require("./nginx"), require("./package-releases"), require("./freexian"), require("./mit-kerberos"),
];
const byId = new Map(providers.map(provider => [provider.id, provider]));
let route = { hosted: false, proxyUrl: null, token: null, store: null, hostedStore: null, health: null, fetcher: null, maxBodyBytes: 32 * 1024 * 1024,
	// Per-run network state (lib/providers/source-circuit.js): circuits and time budgets, the
	// resume watch, and whether a source the proxy fails may be asked directly.
	circuits: null, resumeWatch: null, directFallback: false, notify: null };
const inFlight = new Map();
let proxyThrottle = require('./proxy-throttle').createProxyThrottle();
// A clone keeps the classified cause of an unusable answer (lib/providers/failure-cause.js).
function copyResponse(response) {
	if (typeof response?.clone !== "function") return response;
	const copy = response.clone();
	if (response.vigievulnFailure) Object.defineProperty(copy, 'vigievulnFailure', {value: response.vigievulnFailure, enumerable: false});
	return copy;
}
// The circuits of the run, when its entry point installed them (lib/scan/network-run.js). A
// process that serves many runs (the server loads these modules) never has one per process.
function circuits() { return route.circuits || null; }
const notify = message => (route.notify || require('../ui').networkNotice)(message);
// The source a lookup belongs to: the provider's declaration, else the host of its request.
function sourceOf(provider, type, url) {
	const declared = typeof provider.source === 'function' ? provider.source(type) : provider.source;
	return declared || require('../scan/source-health').sourceForUrl(url)?.id || provider.id;
}
function circuitKeyOf(provider, type) { return (typeof provider.circuitKey === 'function' ? provider.circuitKey(type) : null) || provider.id; }
// An unusable answer: throttled, walled off or broken. A 404, any other answer and saved data are usable.
const unusable = status => status === 401 || status === 403 || status === 426 || status === 429 || status >= 500;
const PROXY_REFUSALS = new Set(['proxy-terms', 'proxy-key', 'proxy-key-scope', 'proxy-refused', 'proxy-upgrade']);
// The runs already told that the key's hourly allowance of upstream requests is spent (one line per run).
const quotaNoticed = new WeakSet();
// No network at all (lib/scan/source-health networkDown): one notice for the run, not one per source.
const networkNoticed = new WeakSet();
const STOPPED = new Set(['SOURCE_CIRCUIT_OPEN', 'PROXY_REFUSED', 'SCAN_TIME_BUDGET', 'SOURCE_TIME_BUDGET', 'SOURCE_DEFERRED']);
/** Does a lookup of this provider currently go to the source itself rather than through the proxy? */
function bypassesProxy(id, type) {
	if (!route.proxyUrl || !route.directFallback) return false;
	const provider = getProvider(id);
	if (!provider.directFallback) return false;
	const blocked = circuits()?.check(circuitKeyOf(provider, type));
	return !!blocked && blocked.reason !== 'time-budget';
}
/** Is this lookup no longer sent during the run (its circuit open, or no network at all)? A lane then has nothing to pace. */
function isStopped(id, type) {
	if ((route.health || require('../scan/source-health').activeHealth())?.networkDown?.()) return true;
	try { return !!circuits()?.check(circuitKeyOf(getProvider(id), type)); } catch { return false; }
}
/** "HTTP 403 — <probable cause> (remedy: …)" for an unusable answer of getResource. */
function failureText(response) {
	const failure = response?.vigievulnFailure;
	const status = `HTTP ${response?.status ?? '?'}`;
	return failure ? `${status} — ${failure.cause}${failure.remedy ? ` (remedy: ${failure.remedy})` : ''}` : status;
}
/** "nvd 12 answered, 3 failed · osv 4 answered" — the requests of this run, for progress lines. */
function networkSummary() {
	return (circuits()?.stats() || []).filter(s => s.sent || s.answered || s.failed || s.cached || s.deferred)
		.map(s => `${s.key} ${s.answered} answered${s.failed ? `, ${s.failed} failed` : ''}${s.cached ? `, ${s.cached} from cache` : ''}${s.skipped ? `, ${s.skipped} not made` : ''}${s.deferred ? `, ${s.deferred} deferred` : ''}${s.open ? ' (stopped)' : ''}`).join(' · ');
}

function configureResourceRoute(options = {}) {
	if (options.resetRateLimit) proxyThrottle = require('./proxy-throttle').createProxyThrottle();
	if (options.proxyUrl != null && !/^https?:\/\//i.test(String(options.proxyUrl)))
		throw new Error("proxy-cache URL must be http(s)");
	route = { ...route, ...options, proxyUrl: options.proxyUrl ? String(options.proxyUrl).replace(/\/+$/, "") : null };
	return route;
}
function hasProxyRoute() { return !!route.proxyUrl; }
function hasHostedProxy() { return !!route.proxyUrl && !!route.hosted; }
// The origin of data a lookup of `id` returns now: a provider whose proxy circuit opened and
// that is asked directly writes 'direct' data, never mistaken for proxy-confirmed data.
function resourceOrigin(id, type) { return route.proxyUrl && !(id && bypassesProxy(id, type)) ? `proxy:${crypto.createHash('sha256').update(route.proxyUrl).digest('hex')}` : 'direct'; }
function getProvider(id) {
	const provider = byId.get(id);
	if (!provider) throw new Error(`unknown data provider: ${id}`);
	return provider;
}
function providerKey(id, type, params, headers = {}) {
	const provider = getProvider(id);
	const scope = credentialScope(headers);
	return provider.key ? provider.key(type, params, scope) : requestKey(id, type, params, scope);
}
function cachedResponse(entry, tag = "hit", store, refreshStatus) {
	return new Response(store.readBody(entry), { status: 200,
		headers: { ...responseHeaders(new Headers(entry.responseHeaders || {})), "content-type": entry.contentType || "application/octet-stream", "x-fad-proxy": tag,
			"x-fad-proxy-fetched-at": new Date(entry.fetchedAt).toISOString(), ...(refreshStatus ? {"x-fad-proxy-reason":"refresh-failed", ...(Number.isInteger(refreshStatus) ? {"x-fad-proxy-refresh-status":String(refreshStatus)} : {})} : {}) } });
}
function persist(store, key, response, body, ttlMs) {
	if (!store || !response.ok || body.byteLength > route.maxBodyBytes) return;
	store.put(key, body, { fetchedAt: responseFetchedAt(response), ttlMs,
		contentType: response.headers.get("content-type") || "application/octet-stream",
		responseHeaders: cacheResponseHeaders(response.headers), bytes: body.byteLength });
}

async function getResource(id, type, params, options = {}) {
	const provider = getProvider(id);
	const failureKey = require('./common').failureKey(id, type, params);
	const revalidate = !options.offline && !!(options.forceRefresh || require('../cache/policy').shouldForceUpdate()) && provider.revalidateTypes?.includes(type);
	const request = provider.build(type, params);
	if (request.proxyOnly && (!route.proxyUrl || options.direct || options.urlOverride))
		throw new Error(`${id}.${type} requires a proxy; direct bulk fallback is unavailable`);
	const outboundHeaders = { ...request.init?.headers,
		...(options.headers instanceof Headers ? Object.fromEntries(options.headers.entries()) : options.headers || {}) };
	const headers = new Headers(outboundHeaders);
	const target = options.urlOverride || request.url;
	const key = providerKey(id, type, params, headers) + (options.urlOverride ? `:origin:${crypto.createHash("sha256").update(target).digest("hex")}` : "");
	const policy=require('../cache/policy');
	// A lookup sent elsewhere (a private registry) has a circuit of its own, per host: its refusals
	// never stop, nor blame, the public source of the provider.
	const overrideHost = options.urlOverride ? (() => { try { return new URL(target).host; } catch { return 'invalid-url'; } })() : null;
	const sourceId = sourceOf(provider, type, request.url), circuitKey = overrideHost ? `${circuitKeyOf(provider, type)}@${overrideHost}` : circuitKeyOf(provider, type);
	const label = overrideHost ? `${id} registry ${overrideHost}` : (typeof provider.label === 'function' ? provider.label(type) : provider.label) || require('./failure-cause').sourceInfo(sourceId).label;
	// The source named in a failure's cause: the private registry itself for a lookup sent there.
	const causeSource = overrideHost ? label : sourceId;
	const run = options.offline ? null : circuits();
	// A source whose circuit opened (or the proxy that refused the key) is not asked again; a
	// provider that allows it is then asked directly, when the run allows direct access.
	let blocked = run ? run.check(circuitKey) : null;
	const viaProxy0 = !!route.proxyUrl && !options.direct && !options.urlOverride;
	const goDirect = !!blocked && viaProxy0 && blocked.reason !== 'time-budget' && route.directFallback && provider.directFallback && !request.proxyOnly;
	if (goDirect) blocked = null;
	const viaProxy = viaProxy0 && !goDirect;
	// Only the dedicated, origin-scoped hosted store contains proxy-confirmed data.
	// Never mistake an older direct-source cache for a fresh hosted response.
	const store = options.urlOverride || options.streaming ? null : (hasHostedProxy() && !options.offline ? (goDirect ? (options.store || route.store) : route.hostedStore) : (options.store || route.store));
	const readStore = options.urlOverride || options.streaming ? null : (hasHostedProxy() && !options.offline ? route.hostedStore : (options.store || route.store));
	let entry = readStore?.get(key) || null;
	if (entry && id === "github" && type === "publisher-advisories" && !entry.responseHeaders) entry = null;
	// Offline: within its lifetime and --max-advisory-age, a saved answer is current.
	const cachedFresh = entry && (options.offline ? policy.withinTtl(entry.fetchedAt, entry.ttlMs, Date.now(), id) : policy.fresh(entry.fetchedAt, entry.ttlMs, Date.now(), id));
	if (entry && !options.forceRefresh && !revalidate && cachedFresh) {
		// Reused past its lifetime under --reuse-cache: the age of the data is stated, as a limit.
		if (!options.offline && !policy.withinTtl(entry.fetchedAt, entry.ttlMs, Date.now(), id)) route.health?.markStale?.(id, new Date(entry.fetchedAt).toISOString(), {reason: 'reuse-cache', requestKey: failureKey});
		run?.count(circuitKey, 'cached');
		return cachedResponse(entry,'hit',readStore);
	}
	if (options.offline) {
		// Saved data older than --max-advisory-age is no answer offline: as if nothing were saved
		// (online, it is no fallback either). Older data within the bound is served with its date.
		if (entry && policy.refreshPolicy().maxAgeMs && !policy.usableAge(entry.fetchedAt))
			throw Object.assign(new Error(`the cached ${id}.${type} result for ${JSON.stringify(params)} is older than --max-advisory-age`), {code: 'CACHE_TOO_OLD'});
		if (entry) {
			route.health?.markStale?.(id, new Date(entry.fetchedAt).toISOString(), {reason: 'offline', requestKey: failureKey});
			return cachedResponse(entry, "stale",readStore);
		}
		throw new Error(`no cached ${id}.${type} result for ${JSON.stringify(params)}`);
	}
	// Saved data old enough to be refused (--max-advisory-age) is no fallback either.
	const fallback = entry && policy.usableAge(entry.fetchedAt) ? entry : null;
	const serveStale = (status, reason = 'refresh-failed') => {
		route.health?.markStale?.(id, new Date(fallback.fetchedAt).toISOString(), {reason, requestKey: failureKey});
		run?.count(circuitKey, 'cached');
		return cachedResponse(fallback, "stale", readStore, status ?? true);
	};
	if (blocked) {
		if (blocked.reason === 'time-budget') run.count(circuitKey, 'skipped');
		if (fallback) return serveStale(null);
		if (route.health && !options.noSourceRetry && !overrideHost) route.health.markOutage(sourceId, {url: request.url, code: blocked.failure?.cause || blocked.reason, requestKey: failureKey, remedy: blocked.failure?.remedy});
		const error = new Error(`${label} is not asked ${blocked.reason === 'time-budget' ? 'any more' : 'again'} during this scan: ${blocked.failure?.cause || blocked.reason}`);
		throw Object.assign(error, {code: blocked.error?.code || 'SOURCE_CIRCUIT_OPEN', failure: blocked.failure, source: sourceId});
	}
	run?.touch(circuitKey, id);
	const flight = options.streaming ? null : inFlight.get(key);
	if (flight) {
		const result = await flight;
		return copyResponse(result);
	}
	// What to do with one attempt's outcome: count it against the source, and open its circuit
	// (or the proxy's, for a refusal by the proxy itself) at the threshold, saying so at once.
	const refusedBodies = new WeakMap();
	// The cause of an unusable answer (or of an answer the proxy tagged with a code, such as a
	// remembered absence or a bulk download it no longer relays), read once per response.
	async function classify({response, error}) {
		const fc = require('./failure-cause');
		if (response && refusedBodies.has(response)) return refusedBodies.get(response);
		const body = response && viaProxy && fc.hasServiceBody(response) ? await fc.proxyErrorBody(response) : null;
		const failure = fc.classifyFailure({response, error, viaProxy, body, sourceId: causeSource});
		if (response) refusedBodies.set(response, failure);
		return failure;
	}
	async function observe({response, error}, final = false) {
		if (!run) return;
		if (error && (STOPPED.has(error.code) || error.name === 'AbortError' && options.signal?.aborted)) return;
		if (response && !unusable(response.status)) { run.success(circuitKey); return; }
		const failure = await classify({response, error});
		if (viaProxy && PROXY_REFUSALS.has(failure.class)) {
			if (run.refuseProxy(failure)) notify(`⚠ VigieVuln proxy: ${failure.cause}. No lookup goes through the proxy during this scan${route.directFallback ? '; sources that allow it are asked directly' : ''}. Remedy: ${failure.remedy}.`);
			return;
		}
		// An absence the proxy answered for the source (its mirror does not hold the record): an answer.
		if (failure.answered) { run.success(circuitKey); return; }
		// The key's hourly allowance of upstream requests, or a source that rate-limited the proxy
		// moments ago: waiting is the remedy, the source is not failing. Never opens its circuit.
		if (failure.noCircuit) {
			run.count(circuitKey, 'limited');
			if (failure.class === 'proxy-upstream-quota' && !quotaNoticed.has(run)) {
				quotaNoticed.add(run);
				notify(`⚠ VigieVuln proxy: ${failure.cause}. Lookups that need a source wait for it or use saved data; the scan goes on. Remedy: ${failure.remedy}.`);
			}
			return;
		}
		// A rate limit the lookup can wait for is pacing: only a lookup that ends refused counts (final).
		if (require('./failure-cause').PACING_CLASSES.has(failure.class) && !final) { run.count(circuitKey, 'limited'); return; }
		const opened = run.failure(circuitKey, failureKey, failure, label);
		const down = opened && (route.health || require('../scan/source-health').activeHealth() || route.networkHealth)?.networkDown?.();
		if (down) {
			if (!networkNoticed.has(run)) { networkNoticed.add(run); notify(`⚠ No network (${down.code} for ${down.host}): the saved data is used; no source is asked again during this scan. Remedy: check the connection or the corporate proxy (\`--proxy <url>\`), or run with --offline.`); }
		} else if (opened) {
			const direct = viaProxy && route.directFallback && provider.directFallback;
			notify(`⚠ ${require('./failure-cause').describe(causeSource, failure, `${label} is not asked again during this scan${direct ? '; its remaining lookups go to the source directly' : '; the scan continues without it, from saved data where there is some'}.`)}`);
		}
	}
	const attemptSignals = base => {
		const extra = [run?.budgetSignal(circuitKey), route.resumeWatch?.signal()].filter(Boolean);
		if (!extra.length) return base;
		return base ? AbortSignal.any([base, ...extra]) : AbortSignal.any(extra);
	};
	const work = (async () => {
		try {
			const fetcher = options.fetcher || route.fetcher || globalThis.fetch;
			let conditional=false;
			let response;
			if (viaProxy) {
				const proxyHeaders = { "content-type": "application/json", "x-vigievuln-client-version": require('../../package.json').version };
				if (route.token) proxyHeaders["x-fad-proxy-token"] = route.token;
				const sendProxy = () => {
					const base = (options.signal || route.hosted || options.requestTimeoutMs) ? options.signal || AbortSignal.timeout(options.requestTimeoutMs || 15000) : null;
					const signal = attemptSignals(base);
					return fetcher(`${route.proxyUrl}/v1/resource`, { method: "POST", headers: proxyHeaders,
						redirect: "error", // Never forward a proxy credential to a redirected origin.
						body: JSON.stringify({ provider: id, type, params, headers: Object.fromEntries(headers.entries()), ...(revalidate ? {revalidate:true} : {}) }),
						...(signal ? { signal } : {}) });
				};
				// Saved data at hand: one refresh attempt, then the saved data, never a wait.
				const once = !!fallback || options.savedCopy === true;
				const callProxy = () => (route.proxyThrottle || proxyThrottle).request(sendProxy, options.signal, {label: `${id}.${type}`, scope: circuitKey,
					stopSignal: run ? AbortSignal.any([run.waitSignal(circuitKey), run.budgetSignal(circuitKey)]) : null, onAttempt: observe,
					retryDenied: options.retryProxyDenied !== false && !once, retryTransient: route.hosted && !options.noSourceRetry && !once,
					...(once ? {rateRetries: 0, waitBudgetMs: 0} : {}),
					...(!once && route.proxyRateLimitMaxWaitMs != null ? {waitBudgetMs:route.proxyRateLimitMaxWaitMs} : {}), ...(!once && route.proxyRateLimitMaxRetries != null ? {rateRetries:route.proxyRateLimitMaxRetries} : {})});
				response = route.health && !entry && !route.hosted && !options.noSourceRetry && options.savedCopy !== true
					? await require("../scan/source-health").guardedFetch({ health: route.health, requestKey: failureKey, handledRateLimit:true, onRetry:route.onRetry,
						fetch: callProxy, ...(route.sleep ? { sleep: route.sleep } : {}) })(request.url,
						options.signal ? { signal: options.signal } : undefined)
					: await callProxy();
			} else {
				const directHeaders={...outboundHeaders};
				if(entry && typeof store?.touch==='function' && store === readStore && (request.init?.method||'GET').toUpperCase()==='GET') {
					if(entry.responseHeaders?.etag){directHeaders['if-none-match']=entry.responseHeaders.etag;conditional=true;}
					else if(entry.responseHeaders?.['last-modified']){directHeaders['if-modified-since']=entry.responseHeaders['last-modified'];conditional=true;}
				}
				const health = require('../scan/source-health');
				const privatePom = id === 'maven' && options.urlOverride && options.requestTimeoutMs && !health.sourceForUrl(target);
				const host = privatePom && new URL(target).host;
				const sendDirect = () => fetcher(target, { ...request.init, headers: directHeaders,
					...(privatePom ? {[health.REQUEST_SOURCE]:{id:`maven:${host}`,label:`Maven POM (${host})`,flag:'check repository availability'}} : {}), [health.REQUEST_KEY]: failureKey,
					...(run && !goDirect ? {[health.STOP_SIGNAL]: run.waitSignal(circuitKey)} : {}),
					// A saved copy at hand (this store's, or the lane's own: options.savedCopy): one capped attempt, no retry.
					...(fallback || options.savedCopy === true ? {[health.SAVED_COPY]: health.REVALIDATION_MS} : {}),
					...(options.signal ? { signal: attemptSignals(options.signal) } : options.requestTimeoutMs ? {
						signal: attemptSignals(AbortSignal.timeout(options.requestTimeoutMs)), [health.ATTEMPT_TIMEOUT]: options.requestTimeoutMs,
					} : attemptSignals(null) ? {[health.EXTRA_SIGNAL]: attemptSignals(null)} : {}) });
				// A connection that died while the machine slept is sent again, once.
				try { response = await sendDirect(); }
				catch (error) { if (error?.code !== 'SYSTEM_RESUMED') throw error; response = await sendDirect(); }
				if (goDirect) run?.count(circuitKey, 'direct');
				await observe({response}, true);
			}
			if(response.status===304 && conditional) {
				const stamp=Date.now(),ttlMs=Math.min(provider.ttlMs||policy.DEFAULT_TTL_MS,policy.DEFAULT_TTL_MS);
				await store.touch(key,entry,{fetchedAt:stamp,ttlMs,responseHeaders:{...entry.responseHeaders,...cacheResponseHeaders(response.headers)}});
				const current=await store.get(key);
				if(!current)throw Error('cached resource disappeared during revalidation');
				return cachedResponse(current,'revalidated',store);
			}
			if (response.headers?.get?.("x-fad-proxy") === "stale")
				route.health?.markStale?.(id, response.headers.get("x-fad-proxy-fetched-at"),{reason:response.headers.get('x-fad-proxy-reason'),requestKey:failureKey,refreshStatus:response.headers.get('x-fad-proxy-refresh-status'),refreshCause:response.headers.get('x-fad-proxy-refresh-cause'),retryAfter:response.headers.get('retry-after')});
			// The cause of an unusable answer, and of a 410 of the proxy (a bulk download it no longer
			// relays, an absence it remembers): from the service's code when it sent one.
			const failure = unusable(response.status) || (viaProxy && response.status === 410) ? await classify({response}) : null;
			const failed = (response.status === 403 || response.status === 429 || response.status >= 500) && !failure?.answered;
			// A caller that asks again in smaller batches (statesResultLimit) reports itself what stays too large: no outage.
			if (hasHostedProxy() && viaProxy && route.health && !options.noSourceRetry && failed && !(options.statesResultLimit && failure?.class === 'proxy-result-limit')) {
				const source = require('../scan/source-health').sourceForUrl(request.url);
				// An answer the service named by its code is recorded with its cause (the key's hourly allowance, a source rate-limiting the proxy…).
				const code = failure?.code ? failure.cause : require('./request-failure').responseFailure(response,{viaProxy:true}).reason;
				if (source) route.health.markOutage(source.id, {url: request.url, code, requestKey: failureKey, ...(failure ? {cause: failure.cause, remedy: failure.remedy} : {})});
			}
			if (viaProxy && (response.status === 429 || require('./failure-cause').PACING_CLASSES.has(failure?.class))) await observe({response}, true);
			if (fallback && failed) return serveStale(response.status);
			// An absence the proxy answers for the source (source_not_found: HTTP 410, the source's 404 it
			// remembers; not_in_mirror: its mirror holds no such record) is an answer: every lane reads it as the
			// 404 it would have had directly, never as a failed lookup. The cause stays attached.
			if (viaProxy && !response.ok && failure?.answered) {
				try { await response.body?.cancel(); } catch { /* already consumed */ }
				response = new Response(null, {status: 404, statusText: 'Not Found', headers: response.headers});
			}
			// The probable cause travels with the response, for the error a caller renders.
			if (failure && !response.vigievulnFailure) Object.defineProperty(response, 'vigievulnFailure', {value: failure, enumerable: false});
			if (!response.ok || !store || options.noStore) return response;
			if (response.headers.get('x-fad-proxy') === 'stale') return response;
			// A mirror or batch without an upstream timestamp cannot establish freshness.
			if (hasHostedProxy() && viaProxy && (response.headers.get("x-fad-proxy") === "stale" || !Number.isFinite(Date.parse(response.headers.get("x-fad-proxy-fetched-at") || "")))) return response;
			const length = Number(response.headers.get("content-length"));
			if (Number.isFinite(length) && length > route.maxBodyBytes) return response;
			const body = Buffer.from(await response.clone().arrayBuffer());
			try { persist(store, key, response, body, Math.min(provider.ttlMs || policy.DEFAULT_TTL_MS, policy.DEFAULT_TTL_MS)); } catch { /* source result remains usable */ }
			return response;
		} catch (error) {
			if (error?.code === 'SCAN_TIME_BUDGET' || error?.code === 'SOURCE_TIME_BUDGET') run?.count(circuitKey, 'skipped');
			// Not sent: the source asked to wait longer than this lookup may wait. Counted, and said with
			// its cause (the Retry-After) and remedy, not as a bare code.
			const deferred = error?.code === 'SOURCE_DEFERRED';
			if (deferred) run?.count(circuitKey, 'deferred');
			if (!viaProxy && !STOPPED.has(error?.code)) await observe({error});
			if (fallback && !(error?.name === 'AbortError' && options.signal?.aborted)) return serveStale(null);
			const stopped = run && (STOPPED.has(error?.code) || run.check(circuitKey));
			if (route.health && !options.noSourceRetry && !options.urlOverride) {
				const { sourceForUrl } = require("../scan/source-health");
				const source = sourceForUrl(request.url);
				const failure = deferred ? {cause: `${label}: ${error.message.replace(/^[^:]*: /, '')}`, remedy: 'run again later: what was fetched is cached'}
					: stopped ? (error.failure || run.check(circuitKey)?.failure) : null;
				if (source) route.health.markOutage(source.id, { url: request.url, code: failure?.cause || error.code || error.message, requestKey: failureKey, ...(failure?.remedy ? {remedy: failure.remedy} : {}) });
			}
			if (stopped && !STOPPED.has(error?.code)) {
				const blockedNow = run.check(circuitKey);
				if (blockedNow) throw Object.assign(new Error(`${label} is not asked again during this scan: ${blockedNow.failure?.cause || blockedNow.reason}`), {code: blockedNow.error?.code || 'SOURCE_CIRCUIT_OPEN', failure: blockedNow.failure, source: sourceId, cause: error});
			}
			throw error;
		}
	})();
	if (!options.streaming) inFlight.set(key, work);
	let shared;
	try { shared = await work; return options.streaming ? shared : copyResponse(shared); }
	finally {
		if (!options.streaming) {
			inFlight.delete(key);
			// Every caller receives its own clone. Release the unconsumed source
			// branch after queued followers have cloned it, so large scans do not
			// retain one unused fetch stream per resource.
			if (typeof shared?.clone === "function" && shared.body)
				setImmediate(() => { try { shared.body.cancel().catch(() => {}); } catch { /* already consumed */ } });
		}
	}
}

module.exports = { providers, getProvider, providerKey, configureResourceRoute, getResource, hasProxyRoute, hasHostedProxy, resourceOrigin, bypassesProxy, isStopped, networkSummary, circuits, failureText };
