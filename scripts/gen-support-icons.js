#!/usr/bin/env node
/**
 * scripts/gen-support-icons.js — regenerate docs/assets/icons/ (the icons of the README
 * support table).
 *
 * DEV-TIME ONLY, no network, no dependency. Every icon is the same tile (a white rounded
 * square with a thin grey outline, the way a mobile application icon is drawn) with one
 * mark centred in it:
 *   - a Simple Icons glyph vendored byte for byte in docs/assets/coverage/ (see its
 *     SOURCES.md), placed from its real bounding box and filled with the brand colour
 *     recorded by Simple Icons at the pinned commit;
 *   - or, where Simple Icons has no mark, an original pictogram or lettering drawn here,
 *     in one neutral colour. These are not brand logos.
 *
 * The output is deterministic: running the script twice gives byte-identical files. It
 * also writes docs/assets/icons/SOURCES.md and copies the Simple Icons licence.
 *
 * Usage:  node scripts/gen-support-icons.js [--check] [--sizes]
 *   --check  write nothing; exit 1 when a committed file differs from what would be written.
 *   --sizes  also print the size each brand mark takes in the tile.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT = path.join(__dirname, "..");
const GLYPHS = path.join(ROOT, "docs", "assets", "coverage");
const OUT = path.join(ROOT, "docs", "assets", "icons");

const SI_VERSION = "16.0.0";
const SI_COMMIT = "28241d80f8422eaed317ef968ad1e40b6d0d9163";
const SI_RAW = `https://raw.githubusercontent.com/simple-icons/simple-icons/${SI_COMMIT}`;

// ── The tile: decided once, applied to every icon ────────────────────────────────────
const SIZE = 96;
const TILE = { inset: 1, radius: 21, fill: "#ffffff", stroke: "#d0d7de", strokeWidth: 2 };
// The bounding box of a mark fits the central BOX × BOX square (inner margin (96 − BOX) / 2).
// A mark that fills its bounding box (a disc, a square) is drawn smaller, so that every mark
// carries about the same amount of ink: its scale is the smallest of the two limits below,
// then corrected by the mark's own `adjust` when the eye disagrees with the rule.
const BOX = 60;      // longest side of the bounding box, in tile units
const AREA = 50;     // side of the square whose area the bounding box may not exceed
const NEUTRAL = "#57606a"; // original pictograms and letterings

// ── Brand marks: file name → vendored glyph, colour (Simple Icons `hex`), tuning ─────
// `adjust` corrects the optical weight of a mark the two limits misjudge (a solid square
// looks heavier than a thin line drawing of the same box); `dx`/`dy` nudge a mark whose
// visual centre is not the centre of its bounding box. `license` is the licence Simple
// Icons records for the mark itself, when it records one.
const BRANDS = [
	// ecosystems
	{ name: "maven", title: "Maven", glyph: "apachemaven", hex: "C71A36", license: "Apache-2.0" },
	{ name: "gradle", title: "Gradle", glyph: "gradle", hex: "02303A" },
	{ name: "npm", title: "npm", glyph: "npm", hex: "CB3837", adjust: 0.9 },
	{ name: "yarn", title: "Yarn", glyph: "yarn", hex: "2C8EBB", license: "CC-BY-4.0", adjust: 0.96 },
	{ name: "pnpm", title: "pnpm", glyph: "pnpm", hex: "F69220", adjust: 0.9 },
	{ name: "composer", title: "Composer (PHP)", glyph: "composer", hex: "885630", adjust: 1.08 },
	{ name: "python", title: "PyPI (Python)", glyph: "python", hex: "3776AB" },
	{ name: "nuget", title: "NuGet (.NET)", glyph: "nuget", hex: "004880" },
	{ name: "go", title: "Go modules", glyph: "go", hex: "00ADD8", adjust: 1.1 },
	{ name: "rubygems", title: "RubyGems / Bundler", glyph: "rubygems", hex: "E9573F" },
	{ name: "rust", title: "Rust / Cargo", glyph: "rust", hex: "000000", license: "CC-BY-SA-4.0" },
	{ name: "cplusplus", title: "C/C++ (Conan, Meson wraps, git submodules)", glyph: "cplusplus", hex: "00599C" },
	// CMS and frameworks
	{ name: "wordpress", title: "WordPress", glyph: "wordpress", hex: "21759B" },
	{ name: "drupal", title: "Drupal", glyph: "drupal", hex: "0678BE" },
	{ name: "symfony", title: "Symfony", glyph: "symfony", hex: "000000", adjust: 0.94 },
	{ name: "laravel", title: "Laravel", glyph: "laravel", hex: "FF2D20", adjust: 1.1 },
	{ name: "prestashop", title: "PrestaShop", glyph: "prestashop", hex: "DF0067" },
	{ name: "typo3", title: "TYPO3", glyph: "typo3", hex: "FF8700" },
	{ name: "joomla", title: "Joomla", glyph: "joomla", hex: "5091CD" },
	{ name: "ghost", title: "Ghost", glyph: "ghost", hex: "15171A" },
	{ name: "redmine", title: "Redmine", glyph: "redmine", hex: "B32024", license: "CC-BY-SA-2.5" },
	// systems and images
	{ name: "docker", title: "Docker / OCI images", glyph: "docker", hex: "2496ED" },
	{ name: "debian", title: "Debian", glyph: "debian", hex: "A81D33", license: "CC-BY-SA-3.0", adjust: 1.06 },
	{ name: "ubuntu", title: "Ubuntu", glyph: "ubuntu", hex: "E95420" },
	{ name: "alpine", title: "Alpine Linux", glyph: "alpinelinux", hex: "0D597F" },
	{ name: "redhat", title: "Red Hat (RHEL, UBI)", glyph: "redhat", hex: "EE0000" },
	{ name: "almalinux", title: "AlmaLinux", glyph: "almalinux", hex: "000000" },
	{ name: "rockylinux", title: "Rocky Linux", glyph: "rockylinux", hex: "10B981", license: "CC-BY-SA-4.0" },
	{ name: "suse", title: "SUSE", glyph: "suse", hex: "0C322C", adjust: 1.05 },
	{ name: "opensuse", title: "openSUSE", glyph: "opensuse", hex: "73BA25" },
	{ name: "chainguard", title: "Wolfi / Chainguard", glyph: "chainguard", hex: "4445E7" },
	{ name: "android", title: "Android", glyph: "android", hex: "3DDC84", license: "CC-BY-3.0", adjust: 1.05 },
];

// ── Original pictograms and letterings (no Simple Icons mark at the pinned commit) ───
// Drawn on the 96 × 96 canvas with strokes of one width; `body` is the SVG fragment.
const STROKE = 5;
const line = (d, width = STROKE, dash = "") =>
	`<path fill="none" stroke="${NEUTRAL}" stroke-width="${width}" stroke-linecap="round" stroke-linejoin="round"${dash && ` stroke-dasharray="${dash}"`} d="${d}"/>`;
const solid = (d) => `<path fill="${NEUTRAL}" d="${d}"/>`;
const circle = (cx, cy, r) => `M${cx} ${cy - r}a${r} ${r} 0 1 0 0 ${2 * r}a${r} ${r} 0 1 0 0 ${-2 * r}z`;

// A monoline alphabet of the few capitals needed, on a 10-unit cap height; `w` is the
// advance of the centre line. Drawn for this set: no font is read or embedded.
const LETTERS = {
	A: { w: 7.4, d: "M0 10L3.7 0L7.4 10M1.33 6.4H6.07" },
	E: { w: 5.4, d: "M5.4 0H0V10H5.4M0 5H4.6" },
	G: { w: 7.6, d: "M6.71 1.79A3.8 5 0 1 0 7.6 5H4.5" },
	I: { w: 0, d: "M0 0V10" },
	L: { w: 5.2, d: "M0 0V10H5.2" },
	M: { w: 8, d: "M0 10V0L4 6L8 0V10" },
	P: { w: 6, d: "M0 10V0H3.1A2.9 2.9 0 0 1 3.1 5.8H0" },
	S: { w: 6, d: "M5.7 2.3C5.3 .9 4.3 0 3 0C1.4 0 .3 1.1 .3 2.6C.3 4.1 1.5 4.6 3 5C4.6 5.4 5.8 6 5.8 7.5C5.8 9 4.6 10 3 10C1.6 10 .6 9.2 .2 7.8" },
	Z: { w: 6.4, d: "M0 0H6.4L0 10H6.4" },
};

/** A letter path (absolute M, L, H, V, C and unrotated A only) moved and scaled into tile units. */
function place(d, ox, oy, sx, sy) {
	const X = (v) => round(ox + v * sx, 2), Y = (v) => round(oy + v * sy, 2);
	return parsePath(d).map(({ cmd, args: a }) => {
		if (cmd === "M" || cmd === "L" || cmd === "C") return cmd + a.map((v, k) => (k % 2 ? Y(v) : X(v))).join(" ");
		if (cmd === "H") return `H${X(a[0])}`;
		if (cmd === "V") return `V${Y(a[0])}`;
		if (cmd === "A" && a[2] === 0) return `A${round(a[0] * sx, 2)} ${round(a[1] * sy, 2)} 0 ${a[3]} ${a[4]} ${X(a[5])} ${Y(a[6])}`;
		throw new Error(`lettering: unsupported command ${cmd}`);
	}).join("");
}

/** A word of LETTERS as one stroked path centred in the tile; `width` and `cap` measure the centre lines. */
function lettering(word, { width, cap, gap = 3.3, weight = STROKE }) {
	const letters = [...word].map((c) => LETTERS[c]);
	const units = letters.reduce((sum, l) => sum + l.w, 0) + gap * (letters.length - 1);
	const sx = width / units, sy = cap / 10;
	let x = 0, d = "";
	for (const l of letters) {
		d += place(l.d, (SIZE - width) / 2 + x * sx, (SIZE - cap) / 2, sx, sy);
		x += l.w + gap;
	}
	return line(d, weight);
}

const ORIGINALS = [
	{
		name: "spip", title: "SPIP", what: "lettering “SPIP”",
		body: lettering("SPIP", { width: 57, cap: 22 }),
	},
	{
		name: "magento", title: "Magento (Adobe Commerce)", what: "lettering “MAGE”",
		body: lettering("MAGE", { width: 62, cap: 20, gap: 3.4, weight: 4.5 }),
	},
	{
		name: "azurelinux", title: "Azure Linux / CBL-Mariner", what: "lettering “AZL”",
		body: lettering("AZL", { width: 54, cap: 22, gap: 3.6 }),
	},
	{
		// A house window: frame, cross bars and a sill. Not the four-squares logo of a publisher.
		name: "windows", title: "Windows", what: "pictogram of a window (frame, cross bars, sill)",
		body: line("M27 23.5h42a2 2 0 0 1 2 2V66H25V25.5a2 2 0 0 1 2-2zM48 23.5V66M25 44.75h46") + line("M20 71.5h56", 6),
	},
	{
		// Layers of an image: the top one is there, the ones a distribution would bring are dotted.
		// A dash of 0.1 with round caps is a dot; three gaps of 9.69 make one side of a layer.
		name: "distroless", title: "Distroless images", what: "pictogram of image layers, the lower ones dotted",
		body: solid("M48 19a3 3 0 0 1 1.34.32l24 12a3 3 0 0 1 0 5.36l-24 12a3 3 0 0 1-2.68 0l-24-12a3 3 0 0 1 0-5.36l24-12A3 3 0 0 1 48 19z")
			+ line("M22 48l26 13l26-13M22 61l26 13l26-13", STROKE, "0.1 9.59"),
	},
	{
		// A disk drive: case, platter, spindle, and the head arm on its pivot. The arm passes
		// beside the spindle: pointed at the centre, it reads as a magnifying glass.
		name: "vmdisk", title: "VM disks (RAW, QCOW2, VHD/VHDX, VMDK, VDI)", what: "pictogram of a disk drive",
		body: line("M30 20.5h36a6 6 0 0 1 6 6v43a6 6 0 0 1-6 6H30a6 6 0 0 1-6-6v-43a6 6 0 0 1 6-6z")
			+ line(circle(48, 43, 13.5) + "M62.5 65.5L41 52.5", 4.5)
			+ solid(circle(48, 43, 3.5) + circle(62.5, 65.5, 4)),
	},
	{
		// A bill of materials: a sheet with a folded corner and a list.
		name: "sbom", title: "Publisher SBOMs (SPDX, CycloneDX)", what: "pictogram of a document holding a list",
		body: line("M31 20.5h22.5l15 15V72a3.5 3.5 0 0 1-3.5 3.5H31a3.5 3.5 0 0 1-3.5-3.5V24a3.5 3.5 0 0 1 3.5-3.5zM53.5 20.5v15h15")
			+ line("M46.5 49h13M46.5 62h13", 4.5)
			+ solid(circle(37.5, 49, 2.8) + circle(37.5, 62, 2.8)),
	},
];

// ── Geometry of an SVG path: its bounding box ───────────────────────────────────────

function round(value, digits) {
	const f = 10 ** digits;
	const r = Math.round(value * f) / f;
	return Object.is(r, -0) ? 0 : r;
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

/** Bounding box { x0, y0, x1, y1 } of a filled path. */
function pathBox(d) {
	let x = 0, y = 0, sx = 0, sy = 0, px = null, py = null, prev = "";
	const box = { x0: Infinity, y0: Infinity, x1: -Infinity, y1: -Infinity };
	const add = (ax, ay) => {
		if (ax < box.x0) box.x0 = ax;
		if (ax > box.x1) box.x1 = ax;
		if (ay < box.y0) box.y0 = ay;
		if (ay > box.y1) box.y1 = ay;
	};
	// the extremes of a Bézier curve: only the extreme coordinate of each axis matters
	const curve = (x1, y1, x2, y2, x3, y3) => {
		for (const ex of cubicExtrema(x, x1, x2, x3)) { if (ex < box.x0) box.x0 = ex; if (ex > box.x1) box.x1 = ex; }
		for (const ey of cubicExtrema(y, y1, y2, y3)) { if (ey < box.y0) box.y0 = ey; if (ey > box.y1) box.y1 = ey; }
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

// ── Assembly ───────────────────────────────────────────────────────────────────────

function tile(title, body) {
	const { inset, radius, fill, stroke, strokeWidth } = TILE;
	const side = SIZE - 2 * inset;
	return `<svg xmlns="http://www.w3.org/2000/svg" width="${SIZE}" height="${SIZE}" viewBox="0 0 ${SIZE} ${SIZE}" role="img" aria-label="${escapeXml(title)}">`
		+ `<title>${escapeXml(title)}</title>`
		+ `<rect x="${inset}" y="${inset}" width="${side}" height="${side}" rx="${radius}" fill="${fill}" stroke="${stroke}" stroke-width="${strokeWidth}"/>`
		+ body
		+ "</svg>\n";
}

function escapeXml(s) {
	return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/** SHA-256 recorded for each vendored glyph in docs/assets/coverage/SOURCES.md. */
function recordedChecksums() {
	const text = fs.readFileSync(path.join(GLYPHS, "SOURCES.md"), "utf8");
	return new Map([...text.matchAll(/^\| `([^`]+)` \|.*\| `([0-9a-f]{64})` \|$/gm)].map((m) => [m[1], m[2]]));
}

function readGlyph(glyph, recorded) {
	const file = path.join(GLYPHS, `${glyph}.svg`);
	const bytes = fs.readFileSync(file);
	const svg = bytes.toString("utf8");
	const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
	if (recorded.get(`${glyph}.svg`) !== sha256) throw new Error(`${glyph}.svg: not the file recorded in docs/assets/coverage/SOURCES.md`);
	if (!/viewBox="0 0 24 24"/.test(svg)) throw new Error(`${glyph}.svg: a 24 × 24 viewBox is expected`);
	const paths = [...svg.matchAll(/<path\b[^>]*\bd="([^"]+)"/g)].map((m) => m[1]);
	if (paths.length !== 1) throw new Error(`${glyph}.svg: one path is expected, found ${paths.length}`);
	return { d: paths[0], sha256 };
}

function brandIcon(brand, recorded) {
	const { d, sha256 } = readGlyph(brand.glyph, recorded);
	const box = pathBox(d);
	const w = box.x1 - box.x0, h = box.y1 - box.y0;
	const fit = Math.min(BOX / w, BOX / h, AREA / Math.sqrt(w * h));
	const scale = round(fit * (brand.adjust || 1), 3);
	const tx = round(SIZE / 2 - scale * (box.x0 + w / 2) + (brand.dx || 0), 2);
	const ty = round(SIZE / 2 - scale * (box.y0 + h / 2) + (brand.dy || 0), 2);
	const body = `<path fill="#${brand.hex}" transform="translate(${tx} ${ty}) scale(${scale})" d="${d}"/>`;
	return { svg: tile(brand.title, body), sha256, placed: { w: round(w * scale, 1), h: round(h * scale, 1) } };
}

function sourcesDocument(brandRows, licenceSha) {
	const lines = [
		"# Support-table icon sources",
		"",
		"Names and logos are trademarks of their respective owners, shown only to indicate compatibility. No endorsement is implied.",
		"",
		"Generated by `scripts/gen-support-icons.js`; do not edit by hand. Every icon is a 96 × 96 SVG: the same white rounded tile (corner radius "
			+ `${TILE.radius}, ${TILE.strokeWidth}-unit outline \`${TILE.stroke}\`) with one mark centred in it. No raster image, font, script or external reference.`,
		"",
		"## Marks taken from Simple Icons",
		"",
		`The marks below are the [Simple Icons](https://github.com/simple-icons/simple-icons) glyphs vendored byte for byte in [\`../coverage/\`](../coverage/SOURCES.md), version **${SI_VERSION}**, commit \`${SI_COMMIT}\`. `
			+ "The glyph path is unchanged; it is scaled and centred from its bounding box and filled with the colour Simple Icons records for the brand at that commit (`data/simple-icons.json`). "
			+ "The collection is released under CC0-1.0 ([LICENSE-SIMPLE-ICONS.txt](LICENSE-SIMPLE-ICONS.txt)), which grants no trademark right. "
			+ "The last column gives the licence Simple Icons records for the logo itself (`license` in its data file) when it records one; it applies to that mark, whatever the licence of the collection. "
			+ "No artwork comes from any other site or collection.",
		"",
		"| Icon | Shown as | Upstream glyph at the pinned commit | Colour | SHA-256 of the upstream glyph | Collection licence | Licence of the logo recorded by Simple Icons |",
		"| --- | --- | --- | --- | --- | --- | --- |",
		...brandRows.map((r) => `| \`${r.name}.svg\` | ${r.title} | [\`${r.glyph}.svg\`](${SI_RAW}/icons/${r.glyph}.svg) | \`#${r.hex}\` | \`${r.sha256}\` | CC0-1.0 | ${r.license || "—"} |`),
		`| \`LICENSE-SIMPLE-ICONS.txt\` | — | [Simple Icons ${SI_VERSION} licence](${SI_RAW}/LICENSE.md) | — | \`${licenceSha}\` | CC0-1.0 | — |`,
		"",
		"## Original pictograms and letterings",
		"",
		`Simple Icons ${SI_VERSION} has no mark for SPIP, Magento, Azure Linux, Windows or distroless images; VM disks and publisher SBOMs are not brands. Their icons are original drawings made for this project, defined in the generator, in one neutral colour (\`${NEUTRAL}\`). `
			+ "They are generic pictograms, or the name in a monoline lettering drawn for this set (no font is used); none reproduces or imitates a logo. They are distributed under the licence of this repository.",
		"",
		"| Icon | Shown as | Drawing |",
		"| --- | --- | --- |",
		...ORIGINALS.map((o) => `| \`${o.name}.svg\` | ${o.title} | ${o.what} |`),
		"",
	];
	return lines.join("\n");
}

function main() {
	const check = process.argv.includes("--check");
	const files = new Map();
	const names = new Set();
	const claim = (name) => { if (names.has(name)) throw new Error(`duplicate icon name ${name}`); names.add(name); };

	const brandRows = [];
	const recorded = recordedChecksums();
	for (const brand of BRANDS) {
		claim(brand.name);
		const { svg, sha256, placed } = brandIcon(brand, recorded);
		files.set(`${brand.name}.svg`, svg);
		brandRows.push({ ...brand, sha256, placed });
	}
	for (const original of ORIGINALS) {
		claim(original.name);
		files.set(`${original.name}.svg`, tile(original.title, original.body));
	}
	const licence = fs.readFileSync(path.join(GLYPHS, "LICENSE-SIMPLE-ICONS.txt"));
	files.set("LICENSE-SIMPLE-ICONS.txt", licence);
	files.set("SOURCES.md", sourcesDocument(brandRows, crypto.createHash("sha256").update(licence).digest("hex")));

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
	const extra = fs.existsSync(OUT) ? fs.readdirSync(OUT).filter((f) => !files.has(f)) : [];
	for (const f of extra) console.error(`not generated: docs/assets/icons/${f}`);
	if (process.argv.includes("--sizes")) for (const r of brandRows) console.log(`${r.name}\t${r.placed.w} × ${r.placed.h}`);
	console.log(`${files.size} files, ${stale} ${check ? "stale" : "written"} (docs/assets/icons/)`);
	if (check && (stale || extra.length)) process.exit(1);
}

main();
