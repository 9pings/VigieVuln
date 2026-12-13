const path = require("node:path");

function parseSha1Response(body) {
	const response = body?.response;
	if (body?.responseHeader?.status !== 0 || !Number.isSafeInteger(response?.numFound) || response.numFound < 0
		|| response.start !== 0 || !Array.isArray(response.docs)
		|| response.docs.length !== Math.min(response.numFound, 20)) throw Error("invalid Maven Central SHA-1 response");
	const candidates = response.docs.map(doc => {
		if (![doc.g, doc.a, doc.v].every(value => typeof value === "string" && value.trim()))
			throw Error("incomplete Maven Central coordinate");
		return { groupId: doc.g, artifactId: doc.a, version: doc.v };
	});
	// numFound, not the page length, decides uniqueness. Never choose among multiple coordinates.
	return { status: response.numFound === 1 ? "unique" : response.numFound ? "ambiguous" : "none",
		numFound: response.numFound, candidates };
}

async function lookupSha1(sha1, opts = {}) {
	const { getResource, providerKey, hasHostedProxy } = require("..");
	const params = { sha1 };
	try {
		const store = opts.resourceStore || require("../../cache/proxy-cache").createCacheStore(
			path.join(require("../../cache/directory").getCacheDir(), "resource-cache"));
		const response = await getResource("maven", "sha1", params, {
			store, offline: !!opts.offline, fetcher: opts.fetcher, requestTimeoutMs: 15000,
		});
		if (!response.ok) throw Error(`HTTP ${response.status}`);
		const body = await response.text();
		const result = parseSha1Response(JSON.parse(body));
		const refreshFailed = response.headers.get("x-fad-proxy-reason") === "refresh-failed";
		// Keep validated hosted answers in the offline resource cache too. Online hosted
		// requests still use the router's separate, proxy-confirmed store.
		if (hasHostedProxy() && !opts.offline && !refreshFailed && response.headers.get("x-fad-proxy") !== "stale") {
			const fetchedAt = Date.parse(response.headers.get("x-fad-proxy-fetched-at") || "");
			if (Number.isFinite(fetchedAt)) {
				try { store.put(providerKey("maven", "sha1", params), Buffer.from(body), {
					fetchedAt, ttlMs: require("../../cache/policy").DEFAULT_TTL_MS, contentType: "application/json",
				}); } catch { /* The validated identity remains usable without persistence. */ }
			}
		}
		return { ...result, sha1, ...(refreshFailed ? { refreshFailed: true } : {}) };
	} catch (error) {
		return { status: "failed", sha1, error: error.message };
	}
}

module.exports = { lookupSha1, parseSha1Response };
