const { cveId, requestKey } = require("../common");
module.exports = {
	id: "nvd", ttlMs: 7 * 24 * 3600 * 1000, revalidateTypes: ['cve','cve-mirror','image-product'],
	// NVD and its git mirror are distinct upstreams: each has its own circuit. When the proxy
	// fails them, a run that allows direct access asks them directly (lib/providers/index.js).
	source: 'nvd', directFallback: true,
	circuitKey: type => type === 'cve-mirror' ? 'nvd-mirror' : 'nvd', circuitKeys: ['nvd', 'nvd-mirror'],
	label: type => type === 'cve-mirror' ? 'NVD mirror (fkie-cad/nvd-json-data-feeds)' : 'NVD (NIST)',
	key(type, params, scope) {
		if (type === "image-product") {
			const { catalog, product, version, cpe } = params;
			// A catalog asks for every record of a product: no version in its key.
			return requestKey("nvd", type, catalog === undefined ? { product, version, cpe } : { catalog, product, cpe }, scope);
		}
		return requestKey("nvd", type, type === "spip-advisories" ? {} : { id: cveId(params?.id) }, scope);
	},
	build(operation, params) {
		// Every record naming the product, for the runtimes and services of system scans
		// (catalog "image", lib/artifacts/product-advisories.js) and for ConanCenter packages
		// (catalog "conancenter", data/conancenter-cpe.json). NVD evaluates no version range
		// for a match string that carries a version, so the version is compared locally.
		if (operation === "image-product" && params?.catalog !== undefined) {
			const known = Object.keys(params).every(k => ["catalog", "product", "cpe"].includes(k));
			const image = params.catalog === "image";
			const product = !known ? null : image ? require("../../artifacts/product-catalog").upstreamProducts.get(params.product)
				: params.catalog === "conancenter" ? require("../conancenter/products").conanProduct(params.product) : null;
			if (!product?.cpe || typeof params.cpe !== "string" || ![product.cpe, ...(product.cpeAliases || [])].includes(params.cpe))
				throw Error(image ? "Unknown image product CPE" : "Unknown ConanCenter product CPE");
			const query = new URLSearchParams({virtualMatchString: "cpe:2.3:a:" + params.cpe, resultsPerPage: "2000", startIndex: "0"});
			return {url: "https://services.nvd.nist.gov/rest/json/cves/2.0?" + query};
		}
		// The versioned form of earlier clients, still served by a relay: it misses the records
		// whose configuration is a version range covering the version.
		if (operation === "image-product") {
			const product = require("../../artifacts/product-catalog").upstreamProducts.get(params?.product);
			const cpe = params?.cpe;
			if (!cpe || !product || ![product.cpe, ...(product.cpeAliases || [])].includes(cpe)) throw Error("Unknown image product CPE");
			if (typeof params.version !== "string" || !/^\d{1,8}(?:\.\d{1,8}){1,3}$/.test(params.version)) throw Error("Invalid image product version");
			const query = new URLSearchParams({virtualMatchString: "cpe:2.3:a:" + cpe + ":" + params.version, resultsPerPage: "2000", startIndex: "0"});
			return {url: "https://services.nvd.nist.gov/rest/json/cves/2.0?" + query};
		}
		if (operation === "spip-advisories") return {
			url: "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:spip:spip&resultsPerPage=2000&startIndex=0",
		};
		// fkie-cad/nvd-json-data-feeds: a daily git mirror of the NVD API 2.0, one file per CVE
		// holding the API's own `cve` object, bucketed by the id minus its last two digits
		// (CVE-2021-44228 → CVE-2021-442xx). No key, no 5-per-30s rate limit. lib/providers/nvd/enrich.js
		// falls back to it when NVD itself does not answer.
		if (operation === "cve-mirror") {
			const id = cveId(params?.id);
			if (!id) throw new Error("invalid NVD mirror request");
			const [, year, num] = /^CVE-(\d{4})-(\d{4,})$/.exec(id);
			return { url: `https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-${year}/CVE-${year}-${num.slice(0, -2)}xx/${id}.json` };
		}
		if (operation !== "cve" || !cveId(params?.id)) throw new Error("invalid NVD CVE request");
		return { url: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId(params.id))}` };
	},
};
