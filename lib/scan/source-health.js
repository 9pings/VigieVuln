/**
 * lib/scan/source-health.js — is this report complete, and if not, which source went dark?
 *
 * An audit tool's worst output is a scan that ran to completion with a quiet hole in it.
 * `lib/providers/maven/repo.js` already reasons this way for mirrors ("dropping Central would
 * silently turn a transient blip into a coverage hole"), but only Maven mirrors were
 * covered and nothing was ever reported. This generalises it to every remote source.
 *
 * The rule, ONLINE only:
 *   - a lookup served from the warm cache issues no request, so a source whose cache
 *     covers everything is silent even if the site is down. That is full coverage.
 *   - a request that gets no usable answer after the retry schedule is a hole. The scan reports incomplete coverage. A required discovery or structure failure returns exit 2
 *     before publishing reports.
 * Offline scans use cached evidence and apply the same required coverage checks.
 *
 * The retry schedule applies ONLY to single-endpoint sources. A request carrying an
 * AbortSignal comes from a caller with its own deadline and its own failover across
 * mirrors/registries, so it is passed straight through.
 *
 * A definitive 404/410 is an ANSWER, not an outage — it is precisely how private and
 * internal packages are detected (lib/inventory/private-deps.js). Only 403/429/5xx and transport
 * failures count against a host.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */

/** Remote sources, by id. `hosts` are matched as exact host or dot-suffix. */
const SOURCES = {
	mavenGoogle: {label:'Google Maven (Android)',flag:'check Google Maven availability',hosts:['dl.google.com','maven.google.com']},
	githubApi: { label: "GitHub publisher advisories", flag: "--prestashop-advisories <file> / --typo3-advisories <file>", hosts: ["api.github.com"] },
	cve:      { label: "CVE index (CVEProject)",   flag: "--cve-offline",   hosts: ["github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "codeload.github.com"] },
	wordfence: { label: "Wordfence", flag: "--wordfence-feed <file>", hosts: ["wordfence.com"] },
	wpvulnerability: { label: "WPVulnerability", flag: "check public advisory source availability", hosts: ["wpvulnerability.net"] },
	wordpress: { label: "WordPress checksums", flag: "--wp-checksums <file>", hosts: ["api.wordpress.org"] },
	drupalAdvisories: { label: "Drupal advisories", flag: "--drupal-advisories <file>", hosts: ["packages.drupal.org"] },
	osv:      { label: "OSV.dev",                  flag: "--no-osv",        hosts: ["api.osv.dev", "osv-vulnerabilities.storage.googleapis.com"] },
	nvd:      { label: "NVD (NIST)",               flag: "--no-nvd",        hosts: ["services.nvd.nist.gov", "nvd.nist.gov"] },
	epss:     { label: "EPSS (FIRST.org)",         flag: "--no-epss",       hosts: ["api.first.org", "epss.cyentia.com"] },
	kev:      { label: "CISA KEV",                 flag: "--no-kev",        hosts: ["cisa.gov"] },
	euvd:     { label: "ENISA EUVD",               flag: "--no-euvd",       hosts: ["euvdservices.enisa.europa.eu"] },
	certfr:   { label: "CERT-FR (ANSSI)",          flag: "--no-certfr",     hosts: ["cert.ssi.gouv.fr"] },
	eol:      { label: "endoflife.date",           flag: "--no-eol",        hosts: ["endoflife.date"] },
	maven:    { label: "Maven Central",            flag: "--no-transitive --no-all-libs", hosts: ["repo1.maven.org", "repo.maven.apache.org", "search.maven.org", "storage-download.googleapis.com"] },
	npm:      { label: "npm registry",             flag: "--no-npm",        hosts: ["registry.npmjs.org"] },
	pypi:     { label: "PyPI",                     flag: "--no-pypi",       hosts: ["pypi.org", "files.pythonhosted.org"] },
	nuget:    { label: "NuGet",                    flag: "--no-nuget",      hosts: ["api.nuget.org", "nuget.org"] },
	composer: { label: "Packagist",                flag: "--no-composer",   hosts: ["repo.packagist.org", "packagist.org"] },
	cargo:    { label: "crates.io", flag: "--no-cargo", hosts: ["index.crates.io"] },
	ruby:     { label: "RubyGems",                 flag: "--no-ruby",       hosts: ["rubygems.org"] },
	go:       { label: "Go module proxy",          flag: "--no-go",         hosts: ["proxy.golang.org"] },
	binary:   { label: "Binary identity (deps.dev + CIRCL)", flag: "--no-binaries", hosts: ["api.deps.dev", "deps.dev", "hashlookup.circl.lu"] },
};

/** Default retries before a source that does not answer stops the run (`--retries <n>`). */
const RETRY_ATTEMPTS = 5;
// Internal request metadata, consumed by guardedFetch and never sent as a header.
const REQUEST_KEY = Symbol('source-health-request-key');
const ATTEMPT_TIMEOUT = Symbol('per-attempt-timeout');
// A signal of the run (time budget, resume watch) that ends an attempt without making the
// request the caller's own deadline: the retry schedule still applies.
const EXTRA_SIGNAL = Symbol('run-signal');
// Aborts once the run no longer asks this source (its circuit opened): the attempt in flight ends by itself, no
// other is made. The schedule of a request already refused used to go on alone, 40 s for a source given up.
const STOP_SIGNAL = Symbol('source-stopped');
const RUN_STOPS = new Set(['SCAN_TIME_BUDGET', 'SOURCE_TIME_BUDGET', 'SOURCE_CIRCUIT_OPEN', 'PROXY_REFUSED', 'SOURCE_DEFERRED']);
const REQUEST_SOURCE = Symbol('source-for-request');
// A saved copy that still counts is at hand (lib/freshness/policy.js): the request is a revalidation,
// sent once within this many milliseconds, never retried; on failure the caller uses its saved copy.
const SAVED_COPY = Symbol('saved-copy-at-hand');
const REVALIDATION_MS = 30000;
let retryAttempts = RETRY_ATTEMPTS;

/**
 * Set the run-wide retry count (`--retries <n>`, default 5). 0 = no retry: the first
 * failed answer declares the source down. Anything that is not a non-negative integer is
 * refused rather than silently clamped — `--retries five` must not quietly mean 5 or 0.
 * → the value in force.
 */
function setRetryAttempts(n) {
	const v = typeof n === "string" && n.trim() !== "" ? Number(n) : n;
	if (!Number.isInteger(v) || v < 0) throw new Error(`--retries expects a non-negative integer, got "${n}"`);
	retryAttempts = v;
	return retryAttempts;
}
function getRetryAttempts() { return retryAttempts; }

/** 5 + n seconds: 6, 7, 8, 9, 10 for the default 5. ~40s before a host is declared dead, once per host. */
function retryDelaysMs(attempts = retryAttempts) {
	return Array.from({ length: attempts }, (_, i) => (5 + i + 1) * 1000);
}

/** "5 attempts, 6→10 s" — the schedule as the abort message prints it. */
function describeSchedule(attempts = retryAttempts) {
	if (!attempts) return "no retry";
	const d = retryDelaysMs(attempts).map(ms => ms / 1000);
	return `${attempts} attempt${attempts > 1 ? "s" : ""}, ${d.length > 1 ? `${d[0]}→${d[d.length - 1]}` : d[0]} s`;
}

function hostOf(url) {
	try { return new URL(String(url)).hostname.toLowerCase(); } catch { return null; }
}

/** The source a URL belongs to, or null when the host is none of ours (leave it alone). */
function sourceForUrl(url) {
	const host = hostOf(url);
	if (!host) return null;
	for (const [id, s] of Object.entries(SOURCES)) {
		if (s.hosts.some(h => host === h || host.endsWith("." + h))) return { id, ...s };
	}
	return null;
}

/**
 * "answered"    — the host spoke, including a definitive 404/410 or a 4xx we caused.
 * "unavailable" — throttled (429), walled off (403), broken (5xx), or no transport at all.
 */
function classifyResponse(res, err) {
	if (err) return "unavailable";
	if (!res) return "unavailable";
	const status = Number(res.status) || 0;
	if (status === 403 || status === 429 || status >= 500) return "unavailable";
	return "answered";
}

function errCode(res, err) {
	if (err) {
		const m = /\b(E[A-Z]{3,}|ENOTFOUND|ECONNREFUSED|ETIMEDOUT|UND_ERR_[A-Z_]+)\b/.exec(err.message || "");
		return m ? m[1] : (err.message || "network error").slice(0, 60);
	}
	return res?.headers?.get?.('x-fad-proxy') ? require('../providers/request-failure').responseFailure(res).reason : `HTTP ${res?.status ?? "?"}`;
}

// No network at all: the name resolver cannot be reached, or there is no route (a machine offline, a
// container without network). A host that does not exist answers ENOTFOUND, and a host that is down times
// out or refuses: neither is this.
const NO_NETWORK = new Set(["EAI_AGAIN", "ENETUNREACH", "ENETDOWN"]);
function noNetworkCode(err) {
	for (let e = err, depth = 0; e && depth < 4; e = e.cause, depth++) if (NO_NETWORK.has(e.code)) return e.code;
	return null;
}
// The one quick retry of a request that met no network before any host answered in this run.
const NO_NETWORK_RETRY_MS = 2000;

/** Per-run ledger of sources that went dark. */
function createSourceHealth() {
	const down = new Map();
	// Whether any host answered in this run, and once it is established that there is no network at all.
	let answered = false, noNetwork = null;
	// The hosts that could not be reached for want of a network (a resolver or route failure), before any answered.
	const silentHosts = new Set();
	const outageEvents = new Map();
	const stale = new Map();
	const staleEvents = new Map();
	const summarizeStale = (id, events) => {
		let result;
		for (const e of events) {
			const oldest = !result || (Number.isFinite(e.at) && (!result.at || e.at < result.at)) ? (Number.isFinite(e.at) ? e.at : null) : result.at;
			result = { id, at: oldest, ...((e.blocking || result?.blocking) ? { blocking: true } : {}), ...((e.refreshFailure || result?.refreshFailure) ? { refreshFailure: e.refreshFailure || result.refreshFailure } : {}) };
		}
		return result;
	};
	return {
		isDown: id => down.has(id),
		// A host answered (whatever its answer): the network works; a no-network verdict is lifted.
		noteAnswer() { answered = true; noNetwork = null; silentHosts.clear(); },
		hasAnswered: () => answered,
		markNetworkDown(code, host) { if (!answered && !noNetwork) noNetwork = { code, host, reason: `no network: ${code} for ${host}` }; },
		// A host still unreachable after its retry. One host is not the network (one broken DNS zone answers
		// EAI_AGAIN too): a second host failing so, before any answered, is. → true once the network is down.
		noteNoNetwork(code, host) { if (answered) return false; silentHosts.add(host); if (silentHosts.size >= 2) this.markNetworkDown(code, host); return !!noNetwork; },
		networkDown: () => noNetwork,
		markOutage(id, { url, code, requestKey, cause, remedy }) {
			const events = outageEvents.get(id) || [];
			events.push({ url, code, requestKey, ...(remedy ? {remedy} : {}) });
			outageEvents.set(id, events);
			let e = down.get(id);
			if (!e) { e = { id, url, codes: [], attempts: 0, requestKeys: [], unkeyed: false }; down.set(id, e); }
			e.attempts += 1;
			if (requestKey) { if (!e.requestKeys.includes(requestKey)) e.requestKeys.push(requestKey); } else e.unkeyed = true;
			if (code && !e.codes.includes(code)) e.codes.push(code);
			if (remedy && !e.remedy) e.remedy = remedy;
			return e;
		},
		degraded: () => [...down.values()],
		unreportedOutages: keys => {
			const described = new Set(keys || []), result = [];
			for (const [id, all] of outageEvents) {
				const events = all.filter(e => !e.requestKey || !described.has(e.requestKey));
				if (!events.length) continue;
				result.push({ id, url:events[0].url, codes:[...new Set(events.map(e=>e.code).filter(Boolean))], attempts:events.length, ...(events.find(e=>e.remedy) ? {remedy:events.find(e=>e.remedy).remedy} : {}),
					requestKeys:[...new Set(events.map(e=>e.requestKey).filter(Boolean))], unkeyed:events.some(e=>!e.requestKey) });
			}
			return result;
		},
		markStale(id, fetchedAt, { reason, requestKey, refreshStatus, refreshCause, retryAfter } = {}) {
			const at = Date.parse(fetchedAt || "");
			const status=Number(refreshStatus),validCause=['rate-limit','admission','upstream-http'].includes(refreshCause),retry=Number(retryAfter);
			const refreshFailure=validCause && Number.isInteger(status) && status>=400 && status<=599 ? {status,cause:refreshCause,...(retryAfter!=null && Number.isSafeInteger(retry)&&retry>=0&&retry<=604800?{retryAfterSeconds:retry}:{})} : null;
			const events = staleEvents.get(id) || [];
			events.push({requestKey, at, blocking:reason==='refresh-failed', refreshFailure});
			staleEvents.set(id, events);
			stale.set(id, summarizeStale(id, events));
		},
		stale: () => [...stale.values()],
		unreportedStale: keys => {const described=new Set(keys||[]);return [...staleEvents].map(([id,events])=>summarizeStale(id,events.filter(e=>!e.requestKey || !described.has(e.requestKey)))).filter(Boolean);},
	};
}

/**
 * The block printed instead of a report. Names the domain, codes, URL and flag.
 *
 * In English, like every other line this tool prints. It was the one French block in an
 * otherwise English terminal — so the operator who most needs to read it, the one whose run
 * just refused to write a report, got it in a language the rest of the output had not used.
 * `--lang` deliberately does not reach here: it chooses the language of the REPORT, which is
 * handed to a client, whereas this is a diagnostic for whoever launched the scan.
 */
function formatAbort(entries) {
	const lines = [];
	const many = entries.length > 1;
	lines.push(`${entries.length} source${many ? "s" : ""} unreachable — the report would be incomplete, nothing was written.`);
	lines.push("");
	for (const e of entries) {
		const s = SOURCES[e.id] || { label: e.id, flag: "", hosts: [] };
		lines.push(`  ${s.label} — ${s.hosts[0] || "?"}`);
		lines.push(`    codes    ${e.codes.join(", ") || "no response"}   (${describeSchedule()})`);
		lines.push(`    url      ${e.url}`);
		lines.push(`    skip     ${s.flag}`);
		lines.push("");
	}
	lines.push("  Re-run with the flag(s) above to audit without those sources,");
	lines.push("  or with --offline to use the cache only (zero network).");
	return lines.join("\n");
}

/**
 * Wrap a fetch so every request to a known source is retried on an outage, each retry
 * logged, and a host that never comes back is recorded once. Requests to hosts we do not
 * own pass through untouched. A host already marked down throws immediately rather than
 * burning the schedule again on each of the remaining lookups.
 */
function guardedFetch({ health, fetch: baseFetch = globalThis.fetch, sleep = ms => new Promise(r => setTimeout(r, ms)), onRetry = null, retries = null, requestKey = null, handledRateLimit = false } = {}) {
	// Read at wrap time: `--retries` is applied before the first guard is installed.
	const attempts = retries == null ? retryAttempts : retries;
	const delays = retryDelaysMs(attempts);
	// One recovery schedule per source, shared by every concurrent caller. The first request
	// to hit an outage owns the loop; the rest await its verdict instead of each sleeping
	// 40s of their own — on a 400-dependency reactor that difference is the whole run.
	const probes = new Map();
	function send(url, init) {
		const extra = init?.[EXTRA_SIGNAL];
		if (extra) { init = { ...init }; delete init[EXTRA_SIGNAL]; }
		if (!init?.[ATTEMPT_TIMEOUT]) return baseFetch(url, extra ? { ...init, signal: init?.signal ? AbortSignal.any([init.signal, extra]) : extra } : init);
		const { [ATTEMPT_TIMEOUT]: ms, ...rest } = init;
		return baseFetch(url, { ...rest, signal: extra ? AbortSignal.any([AbortSignal.timeout(ms), extra]) : AbortSignal.timeout(ms) });
	}

	/**
	 * Run the retry schedule for `src`, starting from the failure the caller already saw
	 * (so the first retry notice carries the real code, not a placeholder).
	 * → { alive: true, res } as soon as the host answers, or { alive: false } once exhausted.
	 */
	async function recover(src, url, init, first, key, stop) {
		let res = first.res, err = first.err;
		let remainingMs = Math.max(120000, delays.reduce((sum, delay) => sum + delay, 0));
		for (let attempt = 0; attempt < attempts; attempt++) {
			// No network before any host answered in this run (an offline machine, a container without network):
			// one retry within seconds, not the 40 s schedule of each source; still none, the network is down
			// for the run and every source fails at once (lib/scan/source-health guarded).
			const offline = noNetworkCode(err) && health.hasAnswered && !health.hasAnswered();
			if (stop?.aborted || offline && health.networkDown?.()) break;
			if (offline && attempt > 0) { if (health.noteNoNetwork) health.noteNoNetwork(noNetworkCode(err), hostOf(url)); else health.markNetworkDown?.(noNetworkCode(err), hostOf(url)); break; }
			const retryAfter = res && [429, 503].includes(res.status) ? require('../providers/request-failure').responseFailure(res).retryAfterSeconds : 0;
			const delayMs = offline ? NO_NETWORK_RETRY_MS : Math.max(delays[attempt], (retryAfter || 0) * 1000);
			const event = { source: src.id, label: src.label, attempt: attempt + 1, of: attempts, code: errCode(res, err), delayMs, url: String(url) };
			if (delayMs > remainingMs) {
				onRetry?.({ ...event, exhausted: true });
				break;
			}
			onRetry?.(event);
			remainingMs -= delayMs;
			if (res?.body && !res.body.locked) void res.body.cancel().catch(() => {});
			await untilStopped(sleep(delayMs), stop);
			if (stop?.aborted) break;
			res = null; err = null;
			try { res = await send(url, init); }
			catch (e) { err = e; }
			if (res) health.noteAnswer?.();
			if (err && RUN_STOPS.has(err.code)) break;
			if (classifyResponse(res, err) === "answered") return { alive: true, res };
			if (handledRateLimit && (res?.status === 429 || res?.status === 503 && res.headers?.get?.("x-fad-proxy") === "denied")) break;
		}
		health.markOutage(src.id, { url: String(url), code: errCode(res, err), requestKey:key });
		return { alive: false, res, err };
	}

	const untilStopped = (wait, stop) => !stop ? wait : new Promise((done, fail) => {
		const end = () => done();
		if (stop.aborted) return done(); // an aborted signal fires no event
		stop.addEventListener('abort', end, { once: true });
		wait.then(done, fail).finally(() => stop.removeEventListener('abort', end));
	});

	return async function guarded(url, init) {
		const key = init?.[REQUEST_KEY] || requestKey;
		if (init && Object.hasOwn(init, REQUEST_KEY)) { init = { ...init }; delete init[REQUEST_KEY]; }
		const stop = init?.[STOP_SIGNAL];
		if (init && Object.hasOwn(init, STOP_SIGNAL)) { init = { ...init }; delete init[STOP_SIGNAL]; }
		const src = init?.[REQUEST_SOURCE] || sourceForUrl(url?.url || url);
		if (init?.[REQUEST_SOURCE]) { init = { ...init }; delete init[REQUEST_SOURCE]; }
		if (!src) return send(url, init);
		// A caller that supplied an AbortSignal owns the deadline — and in fad every such
		// caller (lib/providers/maven/repo.js across mirrors, lib/providers/registries.js and the npm registry
		// across bases) also owns a FAILOVER to the next host. Retrying inside that budget
		// is futile once the signal has fired, and costs 40s of backoff per dead mirror
		// where the caller would have moved on immediately. Hand the outcome straight back
		// and let the rotation do its job; exhaustion is reported by the caller, not here.
		if (init?.[SAVED_COPY]) {
			// One attempt, capped: the saved copy answers if the source does not.
			const cap = Number(init[SAVED_COPY]) > 0 ? Number(init[SAVED_COPY]) : REVALIDATION_MS;
			init = { ...init }; delete init[SAVED_COPY];
			if (health.isDown(src.id) || health.networkDown?.()) throw Object.assign(new Error(`${src.label} not asked again this run: its saved copy is used`), { code: 'SOURCE_CIRCUIT_OPEN' });
			const timeout = AbortSignal.timeout(Math.min(cap, init[ATTEMPT_TIMEOUT] || cap));
			if (init[ATTEMPT_TIMEOUT]) delete init[ATTEMPT_TIMEOUT];
			init.signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
			let res = null, err = null;
			try { res = await send(url, init); } catch (e) { err = e; }
			if (res) health.noteAnswer?.();
			if (err && RUN_STOPS.has(err.code)) throw err;
			// No network before any host answered: one retry within seconds, as the other path does; a second host
			// failing so establishes that there is no network (one transient resolver error stops nothing).
			if (noNetworkCode(err) && health.hasAnswered && !health.hasAnswered()) {
				await sleep(NO_NETWORK_RETRY_MS);
				res = null; err = null;
				try { res = await send(url, init); } catch (e) { err = e; }
				if (res) { health.noteAnswer?.(); return res; }
				if (err && RUN_STOPS.has(err.code)) throw err;
				if (noNetworkCode(err) && !health.hasAnswered()) { if (health.noteNoNetwork) health.noteNoNetwork(noNetworkCode(err), hostOf(url)); else health.markNetworkDown?.(noNetworkCode(err), hostOf(url)); }
			}
			if (res) return res;
			throw err;
		}
		if (init?.signal && !init[ATTEMPT_TIMEOUT]) return send(url, init);
		if (health.isDown(src.id)) {
			const original = health.degraded().find(e => e.id === src.id)?.codes?.[0];
			health.markOutage(src.id, { url: String(url), code: 'source already unreachable', requestKey:key });
			// The answer that took the source out of the run (an HTTP status, a network code) stays its cause.
			const status = /^HTTP (\d{3})\b/.exec(String(original || ''))?.[1];
			throw Object.assign(new Error(`${src.label} already unreachable this run${original ? ` (${original})` : ''} (${src.flag} to scan without it)`),
				{ code: 'SOURCE_ALREADY_DOWN', ...(status ? { status: Number(status) } : original ? { original: String(original) } : {}) });
		}
		let res = null, err = null;
		try { res = await send(url, init); }
		catch (e) { err = e; }
		if (res) health.noteAnswer?.();
		// Stopped by the run itself (time budget, a source not asked again): nothing to retry.
		if (err && RUN_STOPS.has(err.code)) throw err;
		if (classifyResponse(res, err) === "answered") return res;
		// No network at all, established on an earlier source: this one is not retried either.
		if (noNetworkCode(err) && health.networkDown?.()) {
			health.markOutage(src.id, { url: String(url), code: errCode(res, err), requestKey: key });
			throw err;
		}
		if (handledRateLimit && res && (res.status === 429 || res.status === 503 && res.headers?.get?.('x-fad-proxy') === 'denied')) {
			health.markOutage(src.id, {url:String(url),code:errCode(res,err),requestKey:key});
			return res;
		}

		// A waiter's URL is not the one that was probed: once the source answers again, it is
		// re-issued. A source that answers can still refuse it: a rate window shared by every
		// caller (NVD allows 5 requests per 30 s without a key, and the scans of one machine share
		// it) lets the probe through and refuses the requests queued behind it. A request refused
		// as rate-limited (429, 503) joins the next recovery, up to the run's retry count, instead
		// of becoming a hole after one more refusal (an AlmaLinux image left 5 CVE records without
		// data that way). Any other refusal (a 403 wall, a 500) ends it at once, as before: such a
		// source is not asked again for each of its remaining lookups.
		for (let round = 0; ; round++) {
			let probe = probes.get(src.id);
			const owner = !probe;
			if (owner) {
				probe = recover(src, url, init, { res, err }, key, stop).finally(() => probes.delete(src.id));
				probes.set(src.id, probe);
			}
			const verdict = await probe;
			if (!verdict.alive) {
				if (owner) {
					if (verdict.err) throw verdict.err;
					return verdict.res;
				}
				health.markOutage(src.id, {url:String(url),code:errCode(res,err),requestKey:key});
				if (err) throw err;
				return res;
			}
			// The owner already holds the answer its own schedule produced.
			if (owner) return verdict.res;
			if (res?.body && !res.body.locked) void res.body.cancel().catch(() => {});
			res = null; err = null;
			try { res = await send(url, init); }
			catch (e) { err = e; }
			if (classifyResponse(res, err) === "answered") return res;
			// Refused otherwise, or still refused after every round the run allows: the host is up
			// but this lookup is genuinely holed — record it rather than return a silent gap.
			if (![429, 503].includes(res?.status) || round + 1 >= Math.max(1, attempts)) {
				health.markOutage(src.id, { url: String(url), code: errCode(res, err), requestKey:key });
				if (err) throw err;
				return res;
			}
		}
	};
}

/**
 * Classify one fan-out miss, as lib/providers/maven/repo.js and lib/providers/registries.js phrase it to their
 * `onMiss` hook: "HTTP <status>" or "network: <message>". A 404 (and an auth wall) is a
 * host that ANSWERED; only throttling, server errors and transport failures are not.
 */
function classifyMissReason(reason) {
	const m = /^HTTP (\d{3})$/.exec(String(reason || "").trim());
	if (!m) return "unavailable";                       // "network: …", or nothing at all
	return classifyResponse({ ok: false, status: Number(m[1]) }, null);
}

// Requests that carry the caller's own AbortSignal bypass the guard (the caller owns the
// deadline AND the failover), so the ledger cannot see them. The rotation reports its own
// exhaustion here instead: ONE lookup where no host could answer is the coverage hole.
let activeLedger = null;
function setActiveLedger(h) { activeLedger = h || null; }
/** The source health of the running scan (no network at all, sources down), or null. */
function activeHealth() { return activeLedger; }

/** Called by a fan-out loop that exhausted every host without a usable answer. */
function noteFanoutExhausted(url, reasons, { requestKey } = {}) {
	if (!activeLedger) return;
	const list = reasons || [];
	if (!list.length || list.some(r => classifyMissReason(r) === "answered")) return;
	const src = sourceForUrl(url);
	if (!src) return;
	activeLedger.markOutage(src.id, { url: String(url), code: String(list[0] || "no answer"), requestKey });
}

function displaySourceRetry(r) {
	const wait = `${Math.ceil(r.delayMs / 1000)}s`;
	const action = r.exhausted ? `retry wait of ${wait} exceeds the remaining budget`
		: `attempt ${r.attempt}/${r.of}, retrying in ${wait}`;
	require("../ui").networkNotice(`${r.label} — ${r.code}, ${action}`);
}

module.exports = {
	displaySourceRetry,
	SOURCES, sourceForUrl, classifyResponse, errCode, REQUEST_KEY, ATTEMPT_TIMEOUT, REQUEST_SOURCE, SAVED_COPY, REVALIDATION_MS,
	EXTRA_SIGNAL, STOP_SIGNAL, RETRY_ATTEMPTS, retryDelaysMs, setRetryAttempts, getRetryAttempts, describeSchedule,
	createSourceHealth, formatAbort, guardedFetch,
	classifyMissReason, noteFanoutExhausted, setActiveLedger, activeHealth,
};
