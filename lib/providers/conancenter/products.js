'use strict';

// The curated correspondence between ConanCenter recipe names and NVD products
// (data/conancenter-cpe.json). ConanCenter is one curated namespace, so a recipe name
// identifies one upstream project; an entry exists only when that project is a product
// NVD publishes configurations for. A name without an entry is never assessed by product.
// Loaded on first use: the image product lane owns the dotted numeric comparison.
const numeric = () => require('../../artifacts/product-advisories');

const NAME = /^[a-z0-9][a-z0-9_+-]{0,99}$/;
const CPE = /^[a-z0-9_.-]+:[a-z0-9_.-]+$/;
const NUMERIC = /^\d{1,8}(?:\.\d{1,8}){0,3}$/;
const SUFFIXED = /^(\d{1,8}(?:\.\d{1,8}){0,3})([a-z]{0,2})$/;

// The target software of a CPE criterion. A ConanCenter package is the C/C++
// library itself: a criterion for a binding published under the same product name
// (google:flatbuffers for Rust, google:protobuf for Ruby) names another packaging.
// An operating system is a deployment condition, assumed met as in the image
// product lane. Any other value is not understood.
const PLATFORMS = new Set(['windows', 'linux', 'linux_kernel', 'unix', 'macos', 'mac_os', 'mac_os_x', 'android', 'iphone_os', 'ipados', 'freebsd']);
const BINDINGS = new Set(['rust', 'ruby', 'python', 'node.js', 'go', 'golang', 'php', 'perl', 'lua', 'java', 'kotlin', '.net', 'r', 'dart', 'swift',
	'erlang', 'elixir', 'haskell', 'julia', 'wordpress', 'drupal', 'joomla\\!', 'jenkins', 'typo3']);
function packaging(target) {
	return target === '*' || target === '-' || PLATFORMS.has(target) ? true : BINDINGS.has(target) ? false : null;
}

// How the versions of a product are written and ordered. `numeric` is the dotted
// numeric comparison of the image product lane, which also reads a bound written
// as one number (NVD: FFmpeg "from 0.5 up to 9"). `letter-suffix` adds the release
// letters of OpenSSL before 3.0 (1.1.1 < 1.1.1a < 1.1.1t < 1.1.1u, 1.0.2z < 1.0.2za),
// which NVD writes the same way in its version bounds.
// Every record of the product is evaluated here, the oldest included: a criterion
// naming another release is decided (`otherReleases`), not left undetermined.
const schemes = {
	numeric: { id: 'numeric', otherReleases: true, packaging, valid: value => typeof value === 'string' && NUMERIC.test(value),
		compare: (a, b) => numeric().compare(a, b) },
	'letter-suffix': {
		id: 'letter-suffix', otherReleases: true, packaging,
		valid: value => typeof value === 'string' && SUFFIXED.test(value),
		compare(a, b) {
			const x = SUFFIXED.exec(a), y = SUFFIXED.exec(b);
			return numeric().compare(x[1], y[1]) || (x[2] < y[2] ? -1 : x[2] > y[2] ? 1 : 0);
		},
	},
};

// `cveProduct`: the vendor/product pairs under which CVE records name the project, taken from real
// records (lib/advisories/product-records.js); exact, never a product name alone, as in the image catalogue.
const PLACEHOLDER = new Set(['n/a', 'unknown', 'unspecified', '[unknown]', '*', '-']);
const pairs = list => list === undefined || Array.isArray(list) && list.length > 0 && list.every(pair => pair && Object.keys(pair).sort().join() === 'product,vendor'
	&& [pair.vendor, pair.product].every(value => typeof value === 'string' && value.trim() && value === value.trim() && value.length <= 100 && !PLACEHOLDER.has(value.toLowerCase())))
	&& new Set(list.map(pair => JSON.stringify([pair.vendor.toLowerCase(), pair.product.toLowerCase()]))).size === list.length;

const catalog = new Map();
for (const [name, entry] of Object.entries(require('../../../data/conancenter-cpe.json'))) {
	const keys = Object.keys(entry || {});
	if (!NAME.test(name) || !entry || keys.some(k => !['cpe', 'aliases', 'versionScheme', 'cveProduct', 'evidence'].includes(k)) || !pairs(entry.cveProduct)
		|| typeof entry.cpe !== 'string' || !CPE.test(entry.cpe) || entry.cpe.length > 100
		|| entry.aliases !== undefined && (!Array.isArray(entry.aliases) || !entry.aliases.length
			|| entry.aliases.some(a => typeof a !== 'string' || !CPE.test(a) || a.length > 100 || a === entry.cpe)
			|| new Set(entry.aliases).size !== entry.aliases.length)
		|| entry.versionScheme !== undefined && !Object.hasOwn(schemes, entry.versionScheme)
		|| typeof entry.evidence !== 'string' || !/^https?:\/\/[^\s]+$/.test(entry.evidence))
		throw Error('Invalid ConanCenter product entry ' + name);
	catalog.set(name, { name, cpe: entry.cpe, cpeAliases: entry.aliases || [], evidence: entry.evidence,
		scheme: schemes[entry.versionScheme || 'numeric'], ...(entry.cveProduct ? { cveProduct: entry.cveProduct } : {}) });
}

function conanProduct(name) {
	return typeof name === 'string' && catalog.get(name) || null;
}

// A Conan version that does not name an upstream release: a ConanCenter snapshot
// date (cci.20231129, 0.0.0.cci20250710) or a system package placeholder.
function upstreamVersion(version) {
	return typeof version === 'string' && !/(^|[.-])cci([.-]|\d|$)/i.test(version) && !/^system$/i.test(version);
}

module.exports = { catalog, conanProduct, schemes, upstreamVersion, packaging };
