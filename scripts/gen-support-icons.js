#!/usr/bin/env node
/**
 * scripts/gen-support-icons.js — regenerate docs/assets/icons/ (the icons of the README
 * support table).
 *
 * DEV-TIME ONLY, no network, no dependency. Every icon is the same tile (a white rounded
 * square with a thin grey outline, the way a mobile application icon is drawn) with the
 * product's own logo, in its own colours, centred in it. The logo is the vector content of
 * an upstream SVG file vendored byte for byte in docs/assets/icons/upstream/ (checked
 * against the SHA-256 recorded below), nested unchanged in a group that scales and centres
 * it. Its identifiers are prefixed with the icon name, so that every icon file is
 * self-contained. The sources, in order of preference:
 *   - devicon, the full-colour `original` variant (MIT);
 *   - the logo file the project publishes itself, under the licence it is published with;
 *   - a Simple Icons glyph vendored in docs/assets/coverage/, filled with one colour, for a
 *     logo that is one flat colour;
 *   - for what is not a brand (or has no usable logo), an original drawing defined here.
 *
 * The output is deterministic: running the script twice gives byte-identical files. It
 * also writes docs/assets/icons/SOURCES.md and copies the Simple Icons licence.
 *
 * Usage:  node scripts/gen-support-icons.js [--check] [--sizes]
 *   --check  write nothing; exit 1 when a generated file differs from what would be written
 *            or a vendored file differs from its recorded checksum.
 *   --sizes  also print the size each logo takes in the tile.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT = path.join(__dirname, "..");
const GLYPHS = path.join(ROOT, "docs", "assets", "coverage");
const OUT = path.join(ROOT, "docs", "assets", "icons");
const UPSTREAM = path.join(OUT, "upstream");

const SI_VERSION = "16.0.0";
const SI_COMMIT = "28241d80f8422eaed317ef968ad1e40b6d0d9163";
const SI_RAW = `https://raw.githubusercontent.com/simple-icons/simple-icons/${SI_COMMIT}`;
const DEVICON_COMMIT = "32fe1d3b3f36ad11f90ab94f7db59738139c2bf6";
const DEVICON_RAW = `https://raw.githubusercontent.com/devicons/devicon/${DEVICON_COMMIT}`;
const JOOMLA_COMMIT = "4e499c2ce3fcab9055e081c42420068e1f2cff1d";
const SPIP_COMMIT = "bb0538e83ecf58dfcd2bd0005042397cea30846d";
const REDMINE_COMMIT = "2afe855c4e9cd955b648972d09cc20d76dabbf4c";

// ── The tile: decided once, applied to every icon ────────────────────────────────────
const SIZE = 96;
const TILE = { inset: 1, radius: 21, fill: "#ffffff", stroke: "#d0d7de", strokeWidth: 2 };
// The bounding box of a logo fits the central BOX × BOX square (inner margin (96 − BOX) / 2).
// A logo that fills its bounding box (a disc, a square) is drawn smaller, so that every logo
// carries about the same amount of ink: its scale is the smallest of the two limits below,
// then corrected by the logo's own `adjust` when the eye disagrees with the rule. The box is
// the box of the ink: shapes painted white (invisible on the white tile) do not count.
const BOX = 50;      // longest side of the bounding box, in tile units
const AREA = 42;     // side of the square whose area the bounding box may not exceed
// The logo sits above the centre; the tile's lower band carries the short name, in a semibold sans with a white
// outline (paint-order stroke) so that it stays readable where it meets the logo.
const LOGO_CY = 40;
const LABEL = { y: 86, size: 15, width: 86, fill: "#24292f", halo: "#ffffff", haloWidth: 3.5,
	font: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif" };
/** The name printed on the tile: `label`, else the title before any " (" or " /". */
const shortName = icon => icon.label || icon.title.replace(/ \(.*$/, "").replace(/ \/.*$/, "");

// ── Vendored upstream files (docs/assets/icons/upstream/) ────────────────────────────
// `file` is the path under upstream/, `url` the exact origin at a pinned commit.
const deviconFile = (name, variant, sha256) => ({
	file: `devicon/${name}-${variant}.svg`, url: `${DEVICON_RAW}/icons/${name}/${name}-${variant}.svg`, licence: "MIT", sha256,
});
const VENDORED = [
	deviconFile("maven", "original", "eb546e1cfd7c0df769193160d2a03e1ec5243ae68eef48c70934a24ece6bbe31"),
	deviconFile("gradle", "original", "2caf72625f88b8062f38ee4bed0193f5fe910b6ec73951e239584d55c1bde55a"),
	deviconFile("npm", "original", "348709a9c0ed8fc6663413bfb9984360ec12d747183177d1a78eb795f89c5cc3"),
	deviconFile("yarn", "original", "98f289573da1bdde48ed718babc1fb2ca8bbdeef66b56cd60d64dba72b20d7f6"),
	deviconFile("pnpm", "original", "92032f79684805a7ee223dfc833a13e903632c1ca259fe39b6e69e0e4b3c38b4"),
	deviconFile("composer", "original", "146892e50267d38ca99b406d70b7ad5bd0da8a968763116bbc4d610ade115e92"),
	deviconFile("python", "original", "71493b4a732f0532b3a03a7a95da3ee11a65766367c8303b901ffbe7bf91a3a2"),
	deviconFile("nuget", "original", "c4480a073e9c51666f1f419f5fc67b25c875224dbe99fa8be8ad8a8c25e86227"),
	deviconFile("go", "original", "2d4558b96d3ec71d0d922a62668cb2ea5a5d83ed7d4caf6b0479b3266f795a2f"),
	deviconFile("rust", "original", "16c6c6a98e990944fc5e1cc64cc8fc7b8be3a662ec4ee7951b7995d2e52f5e12"),
	deviconFile("cplusplus", "original", "7ff8253551235e3a6b002a7c2bd6e3190d85113a64fcb40f2254473caeb025d4"),
	deviconFile("drupal", "original", "1fdbb906efb26f93bf62c53b1cee93f99fbf8f663a6596b0c52bb7c264b18960"),
	deviconFile("symfony", "original", "9efe9dd777673188b8ee15afad54c0f097ad73ecaf9510ff2acc17a40ce80004"),
	deviconFile("laravel", "original", "b293960cd642537d2b19a1442168a396f25bdd31eb10f4f92447623cfc5730df"),
	deviconFile("typo3", "original", "38c1d24cf980964d0ef12ab62f3e709d81959fdc781f51a91ce51fb40279dd93"),
	deviconFile("magento", "original", "24c228541199247cfdedbce632e6d80116825fe97d912d686e5fa0759259e80e"),
	deviconFile("ghost", "original", "4ab9622f4a9c5d0435d5fed74b370ac02e2dcc1f3ba2e9a18c833ce8a4c33491"),
	deviconFile("prestashop", "original", "e3009717cf82b049bbd62edb4bad9922a148d744e481948b0803c77e8301284a"),
	deviconFile("docker", "original", "3fd830ea69431ed7a0b8d068cd5b34ad3f00a1a78195d50f13ff56713f2462e1"),
	deviconFile("debian", "original", "09b14c9813a322b58b11aa5390fb1a2b4e9bfd02868321482f1a19534a66ec54"),
	deviconFile("ubuntu", "original", "af8ddf6c709f61d1b7ac00d5417cf389ad23db2258f0776e0c7854f37105caed"),
	deviconFile("redhat", "original", "c7ec409610e7c222191166a5fe7bd52b57e6d057cb8e51ee44d12a2743401e21"),
	deviconFile("opensuse", "original", "f23084ff594f24042a64d096f255e4ce865695c713c23ea64ff9d4454cc0dd9c"),
	deviconFile("almalinux", "original", "bc82554bde812764d0c9a919ed57d1848111cbba48a65d49fb5aa4b82d82f99b"),
	deviconFile("rockylinux", "original", "748f3c1ab46ef03a01b9f315fee680e660366e4d7eaec4dc54c215187b208e13"),
	deviconFile("azure", "original", "7923db83e3f9755bd412241a683fa996fb7a9d0259b5084de449e6be92f7ca20"),
	deviconFile("windows11", "original", "11ac9b1e84c8c36c21629d03f26ce699b7d2e56bf702ea2e8eb2637cd2271c56"),
	deviconFile("android", "original", "d6c8aa6c2b94c90ff02c1b7e89f9cf863d54db59b459b8b287c19bfb8e664c41"),
	{ file: "devicon/LICENSE", url: `${DEVICON_RAW}/LICENSE`, licence: "MIT", sha256: "121194741d4a915b9f5890fdd6dd95121f9b1f816517c792358d72d7c838d664" },
	{
		file: "joomla/login.svg", licence: "GPL-2.0-or-later",
		url: `https://raw.githubusercontent.com/joomla/joomla-cms/${JOOMLA_COMMIT}/build/media_source/templates/administrator/atum/images/logos/login.svg`,
		sha256: "187c83de959a3683aa94f5fa243e327c2a0b1ae96175a3612047ed926190a300",
	},
	{ file: "joomla/LICENSE.txt", url: `https://raw.githubusercontent.com/joomla/joomla-cms/${JOOMLA_COMMIT}/LICENSE.txt`, licence: "GPL-2.0-or-later", sha256: "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643" },
	{ file: "spip/spip.svg", url: `https://git.spip.net/spip/spip/-/raw/${SPIP_COMMIT}/spip.svg`, licence: "GPL-3.0-or-later", sha256: "98dac2e3f86aed0313e26ea84755476c89ab0fbb41664d7fea942cc4ce15e159" },
	{ file: "spip/LICENSE", url: `https://git.spip.net/spip/spip/-/raw/${SPIP_COMMIT}/LICENSE`, licence: "GPL-3.0-or-later", sha256: "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903" },
	{ file: "redmine/redmine_logo.svg", url: `https://raw.githubusercontent.com/edavis10/redmine_logo/${REDMINE_COMMIT}/redmine_logo.svg`, licence: "CC-BY-SA-2.5", sha256: "ed9792f7e43bcfdd6a97217bd5effe477fe20aa074904bd6a44e036815d5d6c2" },
	{ file: "redmine/COPYRIGHT", url: `https://raw.githubusercontent.com/edavis10/redmine_logo/${REDMINE_COMMIT}/COPYRIGHT`, licence: "CC-BY-SA-2.5", sha256: "60a607a2aa8cf4770b57feb972e53a1e0d408bf8788dda2f286fe8c1a9321800" },
];

// ── Original drawings (not brands), on a 64 × 64 design canvas ───────────────────────
// They go through the same parser and the same placement as the upstream logos.
const DRAWINGS = {
	// Layers of an image: the top one is there, solid; the ones a distribution would bring
	// are dotted. A dash of 0.1 with round caps is a dot; eight gaps make one chevron.
	distroless: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">`
		+ `<path fill="#4f8ef7" d="M6 18L32 5L58 18L32 31Z"/>`
		+ `<path fill="#2563c9" d="M6 18L32 31V39L6 26Z"/>`
		+ `<path fill="#1a4fa8" d="M58 18L32 31V39L58 26Z"/>`
		+ `<path fill="none" stroke="#5b8ff0" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="0.1 7.167" d="M6 35L32 48L58 35M6 46L32 59L58 46"/>`
		+ `</svg>`,
	// A disk drive: case, platter, hub and spindle, the head arm on its pivot, an activity light.
	vmdisk: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">`
		+ `<rect x="10" y="4" width="44" height="56" rx="7" fill="#3e5c8a"/>`
		+ `<circle cx="32" cy="27" r="16.5" fill="#e6ecf3"/>`
		+ `<circle cx="32" cy="27" r="5" fill="#93a3b8"/>`
		+ `<circle cx="32" cy="27" r="2" fill="#3e5c8a"/>`
		+ `<path fill="none" stroke="#f5a623" stroke-width="4" stroke-linecap="round" d="M46.5 51.5L37 35.5"/>`
		+ `<circle cx="46.5" cy="51.5" r="4.5" fill="#f5a623"/>`
		+ `<rect x="15" y="51" width="9" height="3.5" rx="1.75" fill="#7bd88f"/>`
		+ `</svg>`,
	// A bill of materials: a sheet with a folded corner and a list of three components.
	sbom: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">`
		+ `<path fill="#13957b" d="M16 4H40L52 16V56A4 4 0 0 1 48 60H16A4 4 0 0 1 12 56V8A4 4 0 0 1 16 4Z"/>`
		+ `<path fill="#8edbc6" d="M40 4V12A4 4 0 0 0 44 16H52Z"/>`
		+ `<rect x="18" y="24" width="7" height="7" rx="1.5" fill="#ffc83d"/>`
		+ `<rect x="18" y="35" width="7" height="7" rx="1.5" fill="#ff7a59"/>`
		+ `<rect x="18" y="46" width="7" height="7" rx="1.5" fill="#7cc6ff"/>`
		+ `<rect x="29" y="25.5" width="17" height="4" rx="2" fill="#ffffff"/>`
		+ `<rect x="29" y="36.5" width="17" height="4" rx="2" fill="#ffffff"/>`
		+ `<rect x="29" y="47.5" width="13" height="4" rx="2" fill="#ffffff"/>`
		+ `</svg>`,
};

// ── The icons ─────────────────────────────────────────────────────────────────────────
// `from`: where the logo comes from (see the helpers). `adjust` corrects the optical weight
// of a logo the two limits misjudge; `dx`/`dy` nudge a logo whose visual centre is not the
// centre of its box (tile units). `note` is written in SOURCES.md.
const devicon = (name, variant = "original") => ({ kind: "devicon", file: `devicon/${name}-${variant}.svg`, variant });
const owner = (file, extra) => ({ kind: "owner", file, ...extra });
const glyph = (slug, hex, why, extra) => ({ kind: "glyph", slug, hex, why, ...extra });
const drawing = (what) => ({ kind: "drawing", what });

const ICONS = [
	// ecosystems
	{ name: "maven", title: "Maven", from: devicon("maven") },
	{ name: "gradle", title: "Gradle", from: devicon("gradle") },
	{ name: "npm", title: "npm", from: devicon("npm"), adjust: 0.92 },
	{ name: "yarn", title: "Yarn", from: devicon("yarn") },
	{ name: "pnpm", title: "pnpm", from: devicon("pnpm"), adjust: 0.92 },
	{ name: "composer", title: "Composer (PHP)", from: devicon("composer") },
	// the box counts the faint shadow under the logo: the visible logo is lowered back to the centre
	{ name: "python", title: "PyPI (Python)", from: devicon("python"), dy: 1.4 },
	{ name: "nuget", title: "NuGet (.NET)", from: devicon("nuget") },
	{ name: "go", title: "Go modules", label: "Go", from: devicon("go") },
	{
		name: "rubygems", title: "RubyGems / Bundler",
		from: glyph("rubygems", "E9573F", "devicon has Ruby but not RubyGems; the RubyGems logo is one flat red"),
	},
	{ name: "rust", title: "Rust / Cargo", from: devicon("rust") },
	{ name: "cplusplus", title: "C/C++ (Conan, Meson wraps, git submodules)", from: devicon("cplusplus") },
	// CMS and frameworks
	{
		name: "wordpress", title: "WordPress",
		from: glyph("wordpress", "21759B", "devicon's colour WordPress logo carries the wordmark and its `plain` mark is grey; the W mark is one flat colour, WordPress blue"),
	},
	{ name: "drupal", title: "Drupal", from: devicon("drupal") },
	{ name: "symfony", title: "Symfony", from: devicon("symfony") },
	{ name: "laravel", title: "Laravel", from: devicon("laravel"), adjust: 1.12 },
	{ name: "typo3", title: "TYPO3", from: devicon("typo3") },
	{
		name: "spip", title: "SPIP",
		from: owner("spip/spip.svg", {
			colour: "e00d6f",
			what: "the whole logo; the file draws it in `currentColor`, given here the magenta `#e00d6f` of the logo on www.spip.net",
		}),
	},
	{ name: "joomla", title: "Joomla", from: owner("joomla/login.svg", { what: "the whole file: the four-colour Joomla mark" }) },
	{ name: "magento", title: "Magento (Adobe Commerce)", from: devicon("magento") },
	{ name: "ghost", title: "Ghost", from: devicon("ghost"), adjust: 1.08 },
	{ name: "prestashop", title: "PrestaShop", from: devicon("prestashop") },
	{
		name: "redmine", title: "Redmine",
		from: owner("redmine/redmine_logo.svg", {
			// the arch only: its seven coloured polygons. Left out: the wordmark (text in an
			// embedded font, with its style element) and the grey copies drawn under the arch.
			keep: (el) => el.name === "polygon" && el.attr.fill !== "#4D4D4D",
			what: "the arch: the seven polygons in four reds; the wordmark (text in an embedded font) and the grey copies under the arch are left out",
		}),
	},
	// systems and images
	{ name: "docker", title: "Docker / OCI images", from: devicon("docker") },
	{ name: "debian", title: "Debian", from: devicon("debian"), adjust: 1.06 },
	{ name: "ubuntu", title: "Ubuntu", from: devicon("ubuntu"), adjust: 0.9 },
	{
		name: "alpine", title: "Alpine Linux", label: "Alpine",
		from: glyph("alpinelinux", "0D597F", "devicon has no Alpine Linux; the Alpine Linux mark is one flat blue"),
	},
	{ name: "redhat", title: "Red Hat (RHEL, UBI)", from: devicon("redhat") },
	{
		name: "suse", title: "SUSE",
		from: glyph("suse", "30BA78", "devicon has openSUSE only; the SUSE chameleon is one flat colour, the jungle green `#30BA78` it is drawn in on www.suse.com (Simple Icons records the darker pine green `#0C322C`)"),
	},
	{ name: "opensuse", title: "openSUSE", from: devicon("opensuse") },
	{
		name: "chainguard", title: "Wolfi / Chainguard",
		from: glyph("chainguard", "4445E7", "devicon has neither Chainguard nor Wolfi; the Chainguard logo is one flat colour (it is drawn in one colour on www.chainguard.dev)"),
	},
	{ name: "almalinux", title: "AlmaLinux", from: devicon("almalinux") },
	{ name: "rockylinux", title: "Rocky Linux", label: "Rocky", from: devicon("rockylinux") },
	{ name: "azurelinux", title: "Azure Linux / CBL-Mariner", from: devicon("azure") },
	{ name: "distroless", title: "Distroless images", label: "Distroless", from: drawing("image layers: the top one solid, the lower ones dotted") },
	{ name: "windows", title: "Windows", from: devicon("windows11"), adjust: 0.92 },
	{ name: "android", title: "Android", from: devicon("android") },
	{ name: "vmdisk", title: "VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI)", from: drawing("a disk drive: case, platter, head arm, activity light") },
	{ name: "sbom", title: "Publisher SBOMs (SPDX, CycloneDX)", label: "SBOM", from: drawing("a sheet with a folded corner holding a list of three components") },
];

// ── A small XML reader: enough for the SVG files above ───────────────────────────────

/** Parse an XML document into { name, attrs: [[k, v]…], attr: {k: v}, children } nodes; text as { text }. */
function parseXml(text, label) {
	const doc = { name: "#document", attrs: [], attr: {}, children: [] };
	const stack = [doc];
	const ATTR = /\s*([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/y;
	const NAME = /<([A-Za-z_][\w:.-]*)/y;
	let i = 0;
	const fail = (why) => { throw new Error(`${label}: ${why} at ${i}`); };
	while (i < text.length) {
		const top = stack[stack.length - 1];
		if (text.startsWith("<!--", i)) { const j = text.indexOf("-->", i); if (j < 0) fail("open comment"); i = j + 3; continue; }
		if (text.startsWith("<![CDATA[", i)) {
			const j = text.indexOf("]]>", i);
			if (j < 0) fail("open CDATA");
			top.children.push({ text: text.slice(i + 9, j), cdata: true });
			i = j + 3;
			continue;
		}
		if (text.startsWith("<?", i)) { const j = text.indexOf("?>", i); if (j < 0) fail("open declaration"); i = j + 2; continue; }
		if (text.startsWith("<!", i)) {
			// DOCTYPE, with its internal subset
			let depth = 0, j = i;
			for (; j < text.length; j++) {
				if (text[j] === "[") depth++;
				else if (text[j] === "]") depth--;
				else if (text[j] === ">" && depth === 0) break;
			}
			i = j + 1;
			continue;
		}
		if (text.startsWith("</", i)) {
			const j = text.indexOf(">", i);
			const name = text.slice(i + 2, j).trim();
			const el = stack.pop();
			if (!el || el.name !== name) fail(`</${name}> does not close <${el && el.name}>`);
			i = j + 1;
			continue;
		}
		if (text[i] === "<") {
			NAME.lastIndex = i;
			const m = NAME.exec(text);
			if (!m) fail("tag name expected");
			let j = i + m[0].length;
			const attrs = [];
			let selfClosing = false;
			for (;;) {
				while (/\s/.test(text[j])) j++;
				if (text.startsWith("/>", j)) { selfClosing = true; j += 2; break; }
				if (text[j] === ">") { j++; break; }
				ATTR.lastIndex = j;
				const a = ATTR.exec(text);
				if (!a) { i = j; fail("attribute expected"); }
				attrs.push([a[1], a[2] !== undefined ? a[2] : a[3]]);
				j = ATTR.lastIndex;
			}
			const el = { name: m[1], attrs, attr: Object.fromEntries(attrs), children: [] };
			top.children.push(el);
			if (!selfClosing) stack.push(el);
			i = j;
			continue;
		}
		const j = text.indexOf("<", i);
		const end = j < 0 ? text.length : j;
		top.children.push({ text: text.slice(i, end) });
		i = end;
	}
	if (stack.length !== 1) throw new Error(`${label}: <${stack[stack.length - 1].name}> is not closed`);
	const svgs = doc.children.filter((c) => c.name === "svg");
	if (svgs.length !== 1) throw new Error(`${label}: one root <svg> expected`);
	return svgs[0];
}

const isText = (node) => "text" in node;
const walk = (node, fn) => { fn(node); if (!isText(node)) for (const c of node.children) walk(c, fn); };

// Elements that carry no drawing and are left out; elements that must never be copied.
const DROPPED = new Set(["title", "desc", "metadata", "sodipodi:namedview"]);
const FORBIDDEN = new Set(["script", "image", "foreignObject", "a", "iframe", "audio", "video", "animate", "set", "animateTransform", "animateMotion"]);
// Presentation attributes of the root <svg> that its content inherits.
const INHERITED = ["fill", "fill-rule", "fill-opacity", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "stroke-opacity", "clip-rule", "color", "opacity"];

/**
 * The content of an upstream root <svg>, cleaned: no comment, title or editor metadata, no
 * whitespace-only text, identifiers prefixed with `prefix`. A <style> element is accepted only
 * when nothing kept uses it (an @font-face for left-out text): resolving class rules is not
 * needed by any file here, so a file that would need it is refused rather than half-rendered.
 */
function cleanContent(svg, prefix, keep, label) {
	let children = svg.children.filter((c) => !isText(c) || c.text.trim() !== "");
	if (keep) children = children.filter((c) => !isText(c) && keep(c));
	const kept = { name: "#content", attrs: [], attr: {}, children };
	const styles = [];
	const ids = new Set();
	const strip = (node) => {
		node.children = node.children.filter((c) => {
			if (isText(c)) {
				if (c.text.trim() === "") return false;
				throw new Error(`${label}: text content in <${node.name}> is not supported`);
			}
			if (FORBIDDEN.has(c.name)) throw new Error(`${label}: <${c.name}> is not allowed`);
			if (c.name === "text" || c.name === "tspan") throw new Error(`${label}: <text> would need a font`);
			if (c.name === "style") { styles.push(c); return false; }
			return !DROPPED.has(c.name);
		});
		for (const c of node.children) strip(c);
	};
	strip(kept);
	walk(kept, (n) => {
		if (isText(n)) return;
		if (n.attr.id) ids.add(n.attr.id);
		if (n.attr.class && styles.length) throw new Error(`${label}: class "${n.attr.class}" would need its <style> resolved`);
		for (const [k, v] of n.attrs) if (/^on/i.test(k) || /javascript:/i.test(v)) throw new Error(`${label}: script in attribute ${k}`);
	});
	for (const s of styles) {
		const css = s.children.map((c) => c.text || "").join("");
		if (css.replace(/@font-face\s*\{[^}]*\}/g, "").trim() !== "") throw new Error(`${label}: a <style> with rules is not supported`);
	}
	// prefix the identifiers and every reference to them; refuse any external reference
	const ref = (id) => {
		if (!ids.has(id)) throw new Error(`${label}: reference to an unknown id #${id}`);
		return `${prefix}-${id}`;
	};
	walk(kept, (n) => {
		if (isText(n)) return;
		n.attrs = n.attrs
			.filter(([k]) => !/^(inkscape|sodipodi):/.test(k) && !/^data-/.test(k) && k !== "xml:space")
			.map(([k, v]) => {
				if (k === "id") return [k, `${prefix}-${v}`];
				if (k === "href" || k === "xlink:href") {
					if (!v.startsWith("#")) throw new Error(`${label}: external reference ${v}`);
					return [k, `#${ref(v.slice(1))}`];
				}
				if (/url\(/.test(v)) {
					return [k, v.replace(/url\(\s*(['"]?)([^)'"]*)\1\s*\)/g, (_, q, target) => {
						if (!target.startsWith("#")) throw new Error(`${label}: external reference ${target}`);
						return `url(#${ref(target.slice(1))})`;
					})];
				}
				return [k, v];
			});
		n.attr = Object.fromEntries(n.attrs);
	});
	return kept.children;
}

function serialise(node) {
	if (isText(node)) throw new Error("text node left in the output");
	const attrs = node.attrs.map(([k, v]) => ` ${k}="${v.replace(/[\t\n\r]+/g, " ").replace(/"/g, "&quot;").replace(/</g, "&lt;")}"`).join("");
	const inner = node.children.map(serialise).join("");
	return inner ? `<${node.name}${attrs}>${inner}</${node.name}>` : `<${node.name}${attrs}/>`;
}

// ── Geometry: the box of the ink of an SVG fragment ──────────────────────────────────

function round(value, digits) {
	const f = 10 ** digits;
	const r = Math.round(value * f) / f;
	return Object.is(r, -0) ? 0 : r;
}

const ID = [1, 0, 0, 1, 0, 0];
/** m · n: apply n, then m. */
const mul = (m, n) => [
	m[0] * n[0] + m[2] * n[1], m[1] * n[0] + m[3] * n[1],
	m[0] * n[2] + m[2] * n[3], m[1] * n[2] + m[3] * n[3],
	m[0] * n[4] + m[2] * n[5] + m[4], m[1] * n[4] + m[3] * n[5] + m[5],
];
const apply = (m, x, y) => [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
const NUMBER = /[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?/g;
const numbers = (s) => (s.match(NUMBER) || []).map(Number);

function parseTransform(s) {
	let m = ID;
	if (!s) return m;
	for (const [, fn, args] of s.matchAll(/(matrix|translate|scale|rotate|skewX|skewY)\s*\(([^)]*)\)/g)) {
		const a = numbers(args);
		let t;
		if (fn === "matrix") t = a;
		else if (fn === "translate") t = [1, 0, 0, 1, a[0], a[1] || 0];
		else if (fn === "scale") t = [a[0], 0, 0, a.length > 1 ? a[1] : a[0], 0, 0];
		else if (fn === "rotate") {
			const r = (a[0] * Math.PI) / 180, c = Math.cos(r), sn = Math.sin(r);
			t = [c, sn, -sn, c, 0, 0];
			if (a.length === 3) t = mul(mul([1, 0, 0, 1, a[1], a[2]], t), [1, 0, 0, 1, -a[1], -a[2]]);
		} else if (fn === "skewX") t = [1, 0, Math.tan((a[0] * Math.PI) / 180), 1, 0, 0];
		else t = [1, Math.tan((a[0] * Math.PI) / 180), 0, 1, 0, 0];
		m = mul(m, t);
	}
	return m;
}

const emptyBox = () => ({ x0: Infinity, y0: Infinity, x1: -Infinity, y1: -Infinity });
const isEmpty = (b) => !(b.x1 >= b.x0 && b.y1 >= b.y0);
function addPoint(box, x, y) {
	if (x < box.x0) box.x0 = x;
	if (x > box.x1) box.x1 = x;
	if (y < box.y0) box.y0 = y;
	if (y > box.y1) box.y1 = y;
}
function union(a, b) {
	if (isEmpty(b)) return a;
	if (isEmpty(a)) return { ...b };
	return { x0: Math.min(a.x0, b.x0), y0: Math.min(a.y0, b.y0), x1: Math.max(a.x1, b.x1), y1: Math.max(a.y1, b.y1) };
}
function intersect(a, b) {
	const r = { x0: Math.max(a.x0, b.x0), y0: Math.max(a.y0, b.y0), x1: Math.min(a.x1, b.x1), y1: Math.min(a.y1, b.y1) };
	return isEmpty(r) ? emptyBox() : r;
}

/** Split a path into commands, reading the two flags of an arc as single characters. */
function parsePath(d) {
	const out = [];
	let i = 0;
	const n = d.length;
	const sep = () => { while (i < n && /[\s,]/.test(d[i])) i++; };
	const number = () => {
		sep();
		const m = /^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?/.exec(d.slice(i, i + 40));
		if (!m) throw new Error(`path: number expected at ${i}: "${d.slice(i, i + 12)}"`);
		i += m[0].length;
		return Number(m[0]);
	};
	const flag = () => {
		sep();
		const c = d[i++];
		if (c !== "0" && c !== "1") throw new Error(`path: arc flag expected at ${i - 1}`);
		return Number(c);
	};
	const moreNumbers = () => { sep(); return i < n && /[-+.\d]/.test(d[i]); };
	const ARITY = { m: 2, l: 2, h: 1, v: 1, c: 6, s: 4, q: 4, t: 2, a: 7, z: 0 };
	let cmd = null;
	for (;;) {
		sep();
		if (i >= n) break;
		if (/[a-zA-Z]/.test(d[i])) cmd = d[i++];
		else if (!cmd) throw new Error("path: command expected");
		const key = cmd.toLowerCase();
		if (!(key in ARITY)) throw new Error(`path: unknown command ${cmd}`);
		if (key === "z") { out.push({ cmd, args: [] }); continue; }
		do {
			const args = [];
			if (key === "a") args.push(number(), number(), number(), flag(), flag(), number(), number());
			else for (let k = 0; k < ARITY[key]; k++) args.push(number());
			out.push({ cmd, args });
			if (cmd === "M") cmd = "L";
			if (cmd === "m") cmd = "l";
		} while (moreNumbers());
	}
	return out;
}

function cubicExtrema(p0, p1, p2, p3) {
	// roots of the derivative of a cubic Bézier coordinate, inside ]0, 1[
	const a = -p0 + 3 * p1 - 3 * p2 + p3, b = 2 * (p0 - 2 * p1 + p2), c = p1 - p0;
	const ts = [];
	if (Math.abs(a) < 1e-12) { if (Math.abs(b) > 1e-12) ts.push(-c / b); }
	else {
		const disc = b * b - 4 * a * c;
		if (disc >= 0) { const r = Math.sqrt(disc); ts.push((-b + r) / (2 * a), (-b - r) / (2 * a)); }
	}
	return ts.filter((t) => t > 0 && t < 1).map((t) => {
		const u = 1 - t;
		return u * u * u * p0 + 3 * u * u * t * p1 + 3 * u * t * t * p2 + t * t * t * p3;
	});
}

/** Points of an elliptical arc (endpoint parameterisation), dense enough for a bounding box. */
function arcPoints(x1, y1, rx, ry, phiDeg, fa, fs2, x2, y2) {
	rx = Math.abs(rx); ry = Math.abs(ry);
	if (rx === 0 || ry === 0 || (x1 === x2 && y1 === y2)) return [[x2, y2]];
	const phi = (phiDeg * Math.PI) / 180, cos = Math.cos(phi), sin = Math.sin(phi);
	const dx = (x1 - x2) / 2, dy = (y1 - y2) / 2;
	const xp = cos * dx + sin * dy, yp = -sin * dx + cos * dy;
	const lambda = (xp * xp) / (rx * rx) + (yp * yp) / (ry * ry);
	if (lambda > 1) { const s = Math.sqrt(lambda); rx *= s; ry *= s; }
	const num = rx * rx * ry * ry - rx * rx * yp * yp - ry * ry * xp * xp;
	const den = rx * rx * yp * yp + ry * ry * xp * xp;
	const co = (fa === fs2 ? -1 : 1) * Math.sqrt(Math.max(0, num / den));
	const cxp = (co * rx * yp) / ry, cyp = (-co * ry * xp) / rx;
	const cx = cos * cxp - sin * cyp + (x1 + x2) / 2, cy = sin * cxp + cos * cyp + (y1 + y2) / 2;
	const angle = (ux, uy, vx, vy) => Math.atan2(ux * vy - uy * vx, ux * vx + uy * vy);
	const t1 = angle(1, 0, (xp - cxp) / rx, (yp - cyp) / ry);
	let dt = angle((xp - cxp) / rx, (yp - cyp) / ry, (-xp - cxp) / rx, (-yp - cyp) / ry);
	if (!fs2 && dt > 0) dt -= 2 * Math.PI;
	if (fs2 && dt < 0) dt += 2 * Math.PI;
	const pts = [];
	const steps = 360;
	for (let k = 1; k <= steps; k++) {
		const t = t1 + (dt * k) / steps;
		const ex = rx * Math.cos(t), ey = ry * Math.sin(t);
		pts.push([cos * ex - sin * ey + cx, sin * ex + cos * ey + cy]);
	}
	pts.push([x2, y2]);
	return pts;
}

/** Bounding box of a path drawn through the affine matrix m (an affine image of a Bézier is the Bézier of the images). */
function pathBox(d, m = ID) {
	let x = 0, y = 0, sx = 0, sy = 0, px = null, py = null, prev = "";
	const box = emptyBox();
	const add = (ax, ay) => { const [tx, ty] = apply(m, ax, ay); addPoint(box, tx, ty); };
	// an extreme widens one axis; it is added with the start point's other coordinate, already in the box
	const curve = (x1, y1, x2, y2, x3, y3) => {
		const [a0, b0] = apply(m, x, y), [a1, b1] = apply(m, x1, y1), [a2, b2] = apply(m, x2, y2), [a3, b3] = apply(m, x3, y3);
		for (const ex of cubicExtrema(a0, a1, a2, a3)) addPoint(box, ex, b0);
		for (const ey of cubicExtrema(b0, b1, b2, b3)) addPoint(box, a0, ey);
		x = x3; y = y3; add(x, y);
	};
	for (const { cmd, args } of parsePath(d)) {
		const rel = cmd === cmd.toLowerCase();
		const ox = rel ? x : 0, oy = rel ? y : 0;
		const key = cmd.toLowerCase();
		if (key === "m") { x = ox + args[0]; y = oy + args[1]; sx = x; sy = y; add(x, y); }
		else if (key === "l") { x = ox + args[0]; y = oy + args[1]; add(x, y); }
		else if (key === "h") { x = ox + args[0]; add(x, y); }
		else if (key === "v") { y = oy + args[0]; add(x, y); }
		else if (key === "z") { x = sx; y = sy; }
		else if (key === "c" || key === "s") {
			let x1, y1, k = 0;
			if (key === "c") { x1 = ox + args[0]; y1 = oy + args[1]; k = 2; }
			else if (prev === "c" || prev === "s") { x1 = 2 * x - px; y1 = 2 * y - py; }
			else { x1 = x; y1 = y; }
			const x2 = ox + args[k], y2 = oy + args[k + 1], x3 = ox + args[k + 2], y3 = oy + args[k + 3];
			px = x2; py = y2;
			curve(x1, y1, x2, y2, x3, y3);
		} else if (key === "q" || key === "t") {
			let x1, y1, k = 0;
			if (key === "q") { x1 = ox + args[0]; y1 = oy + args[1]; k = 2; }
			else if (prev === "q" || prev === "t") { x1 = 2 * x - px; y1 = 2 * y - py; }
			else { x1 = x; y1 = y; }
			const x3 = ox + args[k], y3 = oy + args[k + 1];
			// a quadratic Bézier as a cubic one
			const c1x = x + (2 / 3) * (x1 - x), c1y = y + (2 / 3) * (y1 - y);
			const c2x = x3 + (2 / 3) * (x1 - x3), c2y = y3 + (2 / 3) * (y1 - y3);
			px = x1; py = y1;
			curve(c1x, c1y, c2x, c2y, x3, y3);
		} else if (key === "a") {
			const x2 = ox + args[5], y2 = oy + args[6];
			for (const [ax, ay] of arcPoints(x, y, args[0], args[1], args[2], args[3], args[4], x2, y2)) add(ax, ay);
			x = x2; y = y2;
		}
		prev = key;
	}
	return box;
}

const ellipsePath = (cx, cy, rx, ry) => `M${cx - rx} ${cy}A${rx} ${ry} 0 1 0 ${cx + rx} ${cy}A${rx} ${ry} 0 1 0 ${cx - rx} ${cy}Z`;
const NOT_RENDERED = new Set(["defs", "clipPath", "mask", "linearGradient", "radialGradient", "pattern", "filter", "symbol", "marker", "style"]);
const WHITE = /^(#fff|#ffffff|white)$/i;

/** Paint and visibility of an element, inherited from its parent. */
function paintOf(el, parent) {
	const css = {};
	if (el.attr.style) for (const decl of el.attr.style.split(";")) {
		const k = decl.indexOf(":");
		if (k > 0) css[decl.slice(0, k).trim()] = decl.slice(k + 1).trim();
	}
	const get = (p) => (css[p] !== undefined ? css[p] : el.attr[p]);
	const sw = get("stroke-width");
	return {
		fill: get("fill") !== undefined ? get("fill") : parent.fill,
		stroke: get("stroke") !== undefined ? get("stroke") : parent.stroke,
		strokeWidth: sw !== undefined ? parseFloat(sw) : parent.strokeWidth,
		hidden: parent.hidden || get("display") === "none" || get("visibility") === "hidden" || get("opacity") === "0",
		clip: get("clip-path"), mask: get("mask"),
	};
}
const inks = (paint) => paint && paint !== "none" && !WHITE.test(paint) && paint !== "transparent";

/**
 * Box of the ink of `nodes` drawn through m. `geometry` (inside a clip path or a mask)
 * counts every shape whatever its paint. `byId` resolves <use>, clip-path and mask.
 */
function inkBox(nodes, m, parent, byId, geometry, label) {
	let box = emptyBox();
	for (const el of nodes) {
		if (isText(el) || NOT_RENDERED.has(el.name)) continue;
		const paint = paintOf(el, parent);
		if (paint.hidden) continue;
		const mt = mul(m, parseTransform(el.attr.transform));
		const a = el.attr;
		const num = (k) => (a[k] === undefined ? 0 : parseFloat(a[k]));
		let local = emptyBox();
		if (el.name === "g" || el.name === "switch") {
			local = inkBox(el.children, mt, paint, byId, geometry, label);
		} else if (el.name === "use") {
			const href = a.href || a["xlink:href"];
			const target = href && byId.get(href.slice(1));
			if (!target) throw new Error(`${label}: <use> of an unknown element ${href}`);
			const mu = mul(mt, [1, 0, 0, 1, num("x"), num("y")]);
			local = inkBox(target.name === "symbol" ? target.children : [target], mu, paint, byId, geometry, label);
		} else {
			const fillInk = geometry || inks(paint.fill);
			const strokeInk = !geometry && inks(paint.stroke);
			if (!fillInk && !strokeInk) continue;
			let d = null;
			if (el.name === "path") d = a.d || "";
			else if (el.name === "rect") {
				const w = num("width"), h = num("height");
				if (w > 0 && h > 0) d = `M${num("x")} ${num("y")}h${w}v${h}h${-w}z`;
			} else if (el.name === "circle") { if (num("r") > 0) d = ellipsePath(num("cx"), num("cy"), num("r"), num("r")); }
			else if (el.name === "ellipse") { if (num("rx") > 0 && num("ry") > 0) d = ellipsePath(num("cx"), num("cy"), num("rx"), num("ry")); }
			else if (el.name === "line") d = `M${num("x1")} ${num("y1")}L${num("x2")} ${num("y2")}`;
			else if (el.name === "polygon" || el.name === "polyline") {
				const p = numbers(a.points || "");
				if (p.length >= 4) d = `M${p.join(" ")}`;
			} else throw new Error(`${label}: <${el.name}> is not supported`);
			if (!d) continue;
			local = pathBox(d, mt);
			if (strokeInk) {
				const half = ((paint.strokeWidth === undefined ? 1 : paint.strokeWidth) / 2) * Math.sqrt(Math.abs(mt[0] * mt[3] - mt[1] * mt[2]));
				local = { x0: local.x0 - half, y0: local.y0 - half, x1: local.x1 + half, y1: local.y1 + half };
			}
		}
		// a clip path or a mask limits the ink to the box of its own content
		for (const prop of ["clip", "mask"]) {
			const v = paint[prop];
			if (!v || v === "none" || isEmpty(local)) continue;
			const id = /url\(#([^)]+)\)/.exec(v);
			const target = id && byId.get(id[1]);
			if (!target) throw new Error(`${label}: unknown ${prop} ${v}`);
			local = intersect(local, inkBox(target.children, mt, { fill: "#000" }, byId, true, label));
		}
		box = union(box, local);
	}
	return box;
}

// ── Reading the sources ──────────────────────────────────────────────────────────────

function sha256(bytes) {
	return crypto.createHash("sha256").update(bytes).digest("hex");
}

function readVendored(file) {
	const entry = VENDORED.find((v) => v.file === file);
	if (!entry) throw new Error(`upstream/${file}: not recorded in VENDORED`);
	const bytes = fs.readFileSync(path.join(UPSTREAM, file));
	if (sha256(bytes) !== entry.sha256) throw new Error(`upstream/${file}: not the file recorded (SHA-256 differs)`);
	return { text: bytes.toString("utf8"), entry };
}

/** SHA-256 recorded for each vendored glyph in docs/assets/coverage/SOURCES.md. */
function recordedGlyphs() {
	const text = fs.readFileSync(path.join(GLYPHS, "SOURCES.md"), "utf8");
	return new Map([...text.matchAll(/^\| `([^`]+)` \|.*\| `([0-9a-f]{64})` \|$/gm)].map((m) => [m[1], m[2]]));
}

function readGlyph(slug, recorded) {
	const bytes = fs.readFileSync(path.join(GLYPHS, `${slug}.svg`));
	const sum = sha256(bytes);
	if (recorded.get(`${slug}.svg`) !== sum) throw new Error(`${slug}.svg: not the file recorded in docs/assets/coverage/SOURCES.md`);
	return { text: bytes.toString("utf8"), sha256: sum };
}

/** The user space of a root <svg>: its viewBox, or its width and height. */
function viewBoxOf(svg, label) {
	const v = svg.attr.viewBox ? numbers(svg.attr.viewBox) : [0, 0, parseFloat(svg.attr.width), parseFloat(svg.attr.height)];
	if (v.length !== 4 || !v.every(Number.isFinite)) throw new Error(`${label}: no usable viewBox`);
	return { x0: v[0], y0: v[1], x1: v[0] + v[2], y1: v[1] + v[3] };
}

// ── Assembly ───────────────────────────────────────────────────────────────────────

function escapeXml(s) {
	return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function tile(title, body, name) {
	const { inset, radius, fill, stroke, strokeWidth } = TILE;
	// A semibold sans glyph is about 0.62 em wide: a longer name is narrowed to the label width.
	const fitted = name && name.length * LABEL.size * 0.62 > LABEL.width ? ` textLength="${LABEL.width}" lengthAdjust="spacingAndGlyphs"` : "";
	const label = name ? `<text x="${SIZE / 2}" y="${LABEL.y}" text-anchor="middle" font-family="${escapeXml(LABEL.font)}" font-size="${LABEL.size}" font-weight="600"`
		+ ` fill="${LABEL.fill}" stroke="${LABEL.halo}" stroke-width="${LABEL.haloWidth}" stroke-linejoin="round" paint-order="stroke"${fitted}>${escapeXml(name)}</text>` : "";
	const side = SIZE - 2 * inset;
	const xlink = /\bxlink:href=/.test(body) ? ' xmlns:xlink="http://www.w3.org/1999/xlink"' : "";
	return `<svg xmlns="http://www.w3.org/2000/svg"${xlink} width="${SIZE}" height="${SIZE}" viewBox="0 0 ${SIZE} ${SIZE}" role="img" aria-label="${escapeXml(title)}">`
		+ `<title>${escapeXml(title)}</title>`
		+ `<rect x="${inset}" y="${inset}" width="${side}" height="${side}" rx="${radius}" fill="${fill}" stroke="${stroke}" stroke-width="${strokeWidth}"/>`
		+ body
		+ label
		+ "</svg>\n";
}

/** One icon: the logo of `svgText` centred in the tile; `wrap` adds attributes to the placing group. */
function placeLogo(icon, svgText, label, { keep, wrap = [] } = {}) {
	const svg = parseXml(svgText, label);
	const view = viewBoxOf(svg, label);
	const content = cleanContent(svg, icon.name, keep, label);
	const byId = new Map(); // by prefixed identifier, as the references now read
	walk({ children: content, attrs: [], attr: {} }, (n) => { if (!isText(n) && n.attr.id) byId.set(n.attr.id, n); });
	const root = { fill: "#000", stroke: "none", strokeWidth: 1, hidden: false };
	const inherited = INHERITED.filter((k) => svg.attr[k] !== undefined).map((k) => [k, svg.attr[k]]);
	for (const [k, v] of [...inherited, ...wrap]) {
		if (k === "fill") root.fill = v;
		if (k === "stroke") root.stroke = v;
		if (k === "stroke-width") root.strokeWidth = parseFloat(v);
	}
	let box = inkBox(content, ID, root, byId, false, label);
	if (isEmpty(box)) throw new Error(`${label}: no ink found`);
	// The upstream root clips its content to its viewBox; the nesting group does not. A spill
	// of a fraction of a unit (an edge on the border) is invisible: the box is cut to the
	// viewBox. A real spill would need a clip and is refused.
	if (svg.attr.overflow !== "visible") {
		const slack = 0.005 * Math.max(view.x1 - view.x0, view.y1 - view.y0);
		if (box.x0 < view.x0 - slack || box.y0 < view.y0 - slack || box.x1 > view.x1 + slack || box.y1 > view.y1 + slack) {
			throw new Error(`${label}: ink outside the viewBox would need a clip (${JSON.stringify(box)})`);
		}
		box = intersect(box, view);
	}
	const w = box.x1 - box.x0, h = box.y1 - box.y0;
	const fit = Math.min(BOX / w, BOX / h, AREA / Math.sqrt(w * h));
	const scale = round(fit * (icon.adjust || 1), 4);
	const tx = round(SIZE / 2 - scale * (box.x0 + w / 2) + (icon.dx || 0), 2);
	const ty = round(LOGO_CY - scale * (box.y0 + h / 2) + (icon.dy || 0), 2);
	const attrs = [["transform", `translate(${tx} ${ty}) scale(${scale})`], ...inherited.filter(([k]) => !wrap.some(([w2]) => w2 === k)), ...wrap];
	const group = { name: "g", attrs, attr: Object.fromEntries(attrs), children: content };
	return { svg: tile(icon.title, serialise(group), shortName(icon)), placed: { w: round(w * scale, 1), h: round(h * scale, 1) } };
}

function buildIcon(icon, recorded) {
	const from = icon.from;
	if (from.kind === "devicon" || from.kind === "owner") {
		const { text, entry } = readVendored(from.file);
		const wrap = from.colour ? [["color", `#${from.colour}`]] : [];
		return { ...placeLogo(icon, text, `upstream/${from.file}`, { keep: from.keep, wrap }), entry };
	}
	if (from.kind === "glyph") {
		const { text, sha256: sum } = readGlyph(from.slug, recorded);
		return { ...placeLogo(icon, text, `coverage/${from.slug}.svg`, { wrap: [["fill", `#${from.hex}`]] }), sha256: sum };
	}
	return placeLogo(icon, DRAWINGS[icon.name], `drawing ${icon.name}`);
}

// ── SOURCES.md ─────────────────────────────────────────────────────────────────────

function sourcesDocument(rows, licenceSha) {
	const link = (entry) => `[\`${path.posix.basename(entry.file)}\`](${entry.url})`;
	const local = (entry) => `[\`upstream/${entry.file}\`](upstream/${entry.file})`;
	const of = (kind) => rows.filter((r) => r.from.kind === kind);
	const lines = [
		"# Support-table icon sources",
		"",
		"Names and logos are trademarks of their respective owners, shown only to indicate compatibility. No endorsement is implied.",
		"",
		"Generated by `scripts/gen-support-icons.js`; do not edit by hand. Every icon is a 96 × 96 SVG: the same white rounded tile (corner radius "
			+ `${TILE.radius}, ${TILE.strokeWidth}-unit outline \`${TILE.stroke}\`) with the product's logo, in its own colours, centred in it. `
			+ "The logo is the vector content of an upstream SVG file, unchanged (gradients, masks and clip paths included) and nested in a group that scales and centres it; "
			+ "its identifiers are prefixed with the icon name so that every file is self-contained. No raster image, font, script or external reference.",
		"",
		"The upstream files are stored byte for byte in [`upstream/`](upstream/), with their licences; the generator refuses a file whose SHA-256 differs from the one below. "
			+ "Each icon is distributed under the licence of the logo it contains.",
		"",
		"## Logos from devicon",
		"",
		`[devicon](https://github.com/devicons/devicon), commit \`${DEVICON_COMMIT}\`, MIT licence (${local(VENDORED.find((v) => v.file === "devicon/LICENSE"))}). `
			+ "Every logo below is the `original` variant, devicon's full-colour logo without a separate wordmark (see the notes under the table). "
			+ "Some of these logos are one flat colour in reality (Gradle, NuGet, Yarn, Rust, Symfony, Laravel, TYPO3, Magento, Ghost, Debian, openSUSE, Rocky Linux, Windows): devicon draws them so.",
		"",
		"| Icon | Shown as | Upstream file at the pinned commit | Vendored as | SHA-256 | Licence |",
		"| --- | --- | --- | --- | --- | --- |",
		...of("devicon").map((r) => `| \`${r.name}.svg\` | ${r.title} | ${link(r.entry)} | ${local(r.entry)} | \`${r.entry.sha256}\` | MIT |`),
		"",
		"Notes. `azurelinux.svg` shows the Azure logo: devicon has no Azure Linux, and the Azure Linux penguin icon is published by Microsoft only as a 48-pixel PNG "
			+ "([microsoft/azurelinux](https://github.com/microsoft/azurelinux/tree/3.0/assets)), under its trademark guidelines. "
			+ "`redhat.svg` is devicon's Red Hat logo, the hat with the Shadowman that Red Hat used until 2019. "
			+ "`go.svg` is devicon's `original` Go logo, the gopher; the Go brand logo is the cyan “GO” wordmark. "
			+ "`composer.svg`: Composer's logo is an illustration that includes the word “Composer”; devicon has no colour variant without it.",
		"",
		"## Logo files published by the projects",
		"",
		"devicon has no logo for SPIP, Joomla or Redmine. These icons use the logo file the project publishes itself, under the licence it is published with.",
		"",
		"| Icon | Shown as | Upstream file at the pinned commit | Vendored as | What is used | SHA-256 | Licence |",
		"| --- | --- | --- | --- | --- | --- | --- |",
		...of("owner").map((r) => `| \`${r.name}.svg\` | ${r.title} | ${link(r.entry)} | ${local(r.entry)} | ${r.from.what} | \`${r.entry.sha256}\` | ${r.entry.licence} |`),
		"",
		`Origins. SPIP: \`spip.svg\` at the root of the SPIP repository (\`spip/spip\` on git.spip.net, commit \`${SPIP_COMMIT}\`), whose licence is GPL-3.0-or-later (${local(VENDORED.find((v) => v.file === "spip/LICENSE"))}). `
			+ `Joomla: the logo of the administrator login page in the Joomla repository (\`joomla/joomla-cms\`, branch 5.4-dev, commit \`${JOOMLA_COMMIT}\`), whose licence is GPL-2.0-or-later (${local(VENDORED.find((v) => v.file === "joomla/LICENSE.txt"))}). `
			+ `Redmine: the logo repository the [Redmine logo page](https://www.redmine.org/projects/redmine/wiki/Logo) points to (\`edavis10/redmine_logo\`, commit \`${REDMINE_COMMIT}\`); `
			+ `“Redmine Logo is Copyright (C) 2009 Martin Herr and is licensed under the Creative Commons Attribution-Share Alike 2.5 Generic license” (${local(VENDORED.find((v) => v.file === "redmine/COPYRIGHT"))}). `
			+ "`spip.svg` and `joomla.svg` are distributed under the GPL licence of their logo, `redmine.svg` under CC-BY-SA-2.5.",
		"",
		"## One-colour logos from Simple Icons",
		"",
		"These logos are one flat colour in reality, and devicon has no colour version of them. The mark is the "
			+ `[Simple Icons](https://github.com/simple-icons/simple-icons) glyph vendored byte for byte in [\`../coverage/\`](../coverage/SOURCES.md), version **${SI_VERSION}**, commit \`${SI_COMMIT}\`, `
			+ "filled with the colour of the logo. The collection is released under CC0-1.0 ([LICENSE-SIMPLE-ICONS.txt](LICENSE-SIMPLE-ICONS.txt)), which grants no trademark right.",
		"",
		"| Icon | Shown as | Upstream glyph at the pinned commit | Colour | Why one colour | SHA-256 of the upstream glyph | Collection licence |",
		"| --- | --- | --- | --- | --- | --- | --- |",
		...of("glyph").map((r) => `| \`${r.name}.svg\` | ${r.title} | [\`${r.from.slug}.svg\`](${SI_RAW}/icons/${r.from.slug}.svg) | \`#${r.from.hex}\` | ${r.from.why} | \`${r.sha256}\` | CC0-1.0 |`),
		"",
		"## Original drawings",
		"",
		"VM disks, publisher SBOMs and distroless images have no logo of their own. Their icons are original drawings made for this project, defined in the generator, "
			+ "in colour; none reproduces or imitates a logo. They are distributed under the licence of this repository (Apache-2.0).",
		"",
		"| Icon | Shown as | Drawing |",
		"| --- | --- | --- |",
		...of("drawing").map((r) => `| \`${r.name}.svg\` | ${r.title} | ${r.from.what} |`),
		"",
		"## Licence files",
		"",
		"| File | Origin at the pinned commit | SHA-256 | Licence |",
		"| --- | --- | --- | --- |",
		...VENDORED.filter((v) => !v.file.endsWith(".svg")).map((v) => `| ${local(v)} | [${v.file.split("/")[0]}](${v.url}) | \`${v.sha256}\` | ${v.licence} |`),
		`| [\`LICENSE-SIMPLE-ICONS.txt\`](LICENSE-SIMPLE-ICONS.txt) | [Simple Icons ${SI_VERSION}](${SI_RAW}/LICENSE.md) | \`${licenceSha}\` | CC0-1.0 |`,
		"",
	];
	return lines.join("\n");
}

function main() {
	const check = process.argv.includes("--check");
	const files = new Map();
	const names = new Set();
	const rows = [];
	const recorded = recordedGlyphs();
	let problems = 0;

	// every vendored file is the one recorded, and nothing else lies in upstream/
	for (const v of VENDORED) readVendored(v.file);
	const vendoredFiles = new Set(VENDORED.map((v) => v.file));
	const listed = (dir, rel = "") => fs.readdirSync(dir, { withFileTypes: true })
		.flatMap((e) => (e.isDirectory() ? listed(path.join(dir, e.name), `${rel}${e.name}/`) : [`${rel}${e.name}`]));
	for (const f of fs.existsSync(UPSTREAM) ? listed(UPSTREAM) : []) {
		if (!vendoredFiles.has(f)) { console.error(`not recorded: docs/assets/icons/upstream/${f}`); problems++; }
	}

	for (const icon of ICONS) {
		if (names.has(icon.name)) throw new Error(`duplicate icon name ${icon.name}`);
		names.add(icon.name);
		const built = buildIcon(icon, recorded);
		files.set(`${icon.name}.svg`, built.svg);
		rows.push({ ...icon, entry: built.entry, sha256: built.sha256, placed: built.placed });
	}
	const used = new Set(rows.filter((r) => r.entry).map((r) => r.entry.file));
	for (const v of VENDORED) {
		if (v.file.endsWith(".svg") && !used.has(v.file)) { console.error(`vendored but unused: upstream/${v.file}`); problems++; }
	}
	const licence = fs.readFileSync(path.join(GLYPHS, "LICENSE-SIMPLE-ICONS.txt"));
	files.set("LICENSE-SIMPLE-ICONS.txt", licence);
	files.set("SOURCES.md", sourcesDocument(rows, sha256(licence)));

	let stale = 0;
	if (!check) fs.mkdirSync(OUT, { recursive: true });
	for (const [name, content] of files) {
		const target = path.join(OUT, name);
		const wanted = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
		const current = fs.existsSync(target) ? fs.readFileSync(target) : null;
		if (current && current.equals(wanted)) continue;
		stale++;
		if (check) console.error(`stale: docs/assets/icons/${name}`);
		else fs.writeFileSync(target, wanted);
	}
	const extra = fs.readdirSync(OUT).filter((f) => f !== "upstream" && !files.has(f));
	for (const f of extra) console.error(`not generated: docs/assets/icons/${f}`);
	if (process.argv.includes("--sizes")) for (const r of rows) console.log(`${r.name}\t${r.placed.w} × ${r.placed.h}`);
	console.log(`${files.size} files, ${stale} ${check ? "stale" : "written"} (docs/assets/icons/)`);
	if (problems || (check && (stale || extra.length))) process.exit(1);
}

main();
