'use strict';

// What the CVE records state as affected for installed Android applications. data/android-app-products.json ties a
// package name to the exact vendor/product pairs its publisher's CVE records use; a package outside it is not
// assessed. Most of those products also exist on other systems and each publisher writes its versions in its own
// way, so an `affected` entry is first read as its publisher means it, then evaluated by product-records.js.
// Whatever that reading cannot settle gives no verdict, never "not affected".
const records = require('./product-records');

const PACKAGE = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/;
const READINGS = new Set(['ranges', 'chromium', 'webview', 'gecko', 'samsung', 'whatsapp']);
const SCHEMES = new Set(['dotted', 'four-numbers', 'build-date']);
// How a pair's entry is tied to Android: the product is the Android application itself, or is shared between
// systems and the record must name Android, in `platforms` or as the target software of a CPE (`stated`).
const PLATFORM = new Set(['product', 'stated']);
const text = (value, max = 200) => typeof value === 'string' && value.trim() === value && value.length > 0 && value.length <= max;

function loadTable(table) {
  const apps = new Map();
  for (const [name, entry] of Object.entries(table)) {
    const fail = why => { throw Error(`Invalid Android application entry ${name}: ${why}`); };
    if (!PACKAGE.test(name)) fail('package name');
    if (!entry || Object.keys(entry).some(k => !['name', 'cveProduct', 'reading', 'versionScheme', 'engine', 'regional', 'majorLines', 'evidence'].includes(k))) fail('fields');
    if (!text(entry.name)) fail('name');
    if (!READINGS.has(entry.reading || 'ranges') || !SCHEMES.has(entry.versionScheme || 'dotted')) fail('reading');
    if (entry.engine !== undefined && !['Chromium', 'Gecko'].includes(entry.engine)) fail('engine');
    // Records whose version belongs to the edition of another region, which the record does not say.
    if (entry.regional !== undefined && (!Array.isArray(entry.regional) || entry.regional.some(id => !/^CVE-\d{4}-\d{4,}$/.test(id)))) fail('regional');
    if (!text(entry.evidence, 400) || !/^https:\/\/\S+$/.test(entry.evidence)) fail('evidence');
    if (!Array.isArray(entry.cveProduct) || !entry.cveProduct.length || entry.cveProduct.some(p => !p || !text(p.vendor) || !text(p.product)
      || Object.keys(p).some(k => !['vendor', 'product', 'platform'].includes(k)) || !PLATFORM.has(p.platform || 'product'))) fail('cveProduct');
    apps.set(name, Object.freeze({ id: name, name: entry.name, cveProduct: entry.cveProduct, reading: entry.reading || 'ranges',
      versionScheme: entry.versionScheme || 'dotted', engine: entry.engine || null, regional: entry.regional || [], majorLines: entry.majorLines === true, evidence: entry.evidence }));
  }
  return apps;
}
const applications = loadTable(require('../../data/android-app-products.json'));

// ---- Versions --------------------------------------------------------------------------------------------

// Teams writes 1416/1.0.0.2026224502, its records 1.0.0.… or 1.0.76.…: only the last number, a date, is ordered.
function buildDate(value) {
  const m = /^(?:\d+\/)?\d+(?:\.\d+)*\.(20\d{2})(\d{6})$/.exec(value);
  return m ? `${m[1]}.${Number(m[2])}` : null;
}
/**
 * The release an installed versionName states, as dotted numbers, or null: its leading number, whatever build
 * notes follow ("55.1.15-34 [0] [PR] 1047245551", "26.49.34 (260800-…)", "16.9.50.ve.x86_64"). A pre-release is not its release.
 */
function installedVersion(app, versionName) {
  if (typeof versionName !== 'string' || versionName.length > 200) return null;
  const value = versionName.trim();
  if (app.versionScheme === 'build-date') return buildDate(value);
  const m = /^v?(\d{1,9}(?:\.\d{1,9}){0,5})(?=$|[\s(\-+_]|\.[a-z])(.*)$/s.exec(value);
  if (!m || /(?:^|[^a-z])(?:alpha|beta|rc|dev|nightly|canary|preview|snapshot|debug)(?:[^a-z]|$)/i.test(m[2].replace(/\d+/g, ' '))) return null;
  if (app.versionScheme === 'four-numbers' && m[1].split('.').length !== 4) return null;
  return m[1];
}
const numbers = value => value.split('.').map(Number);
function compare(a, b) {
  const x = numbers(a), y = numbers(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return Math.sign((x[i] || 0) - (y[i] || 0));
  return 0;
}
const DOTTED = /^\d{1,9}(?:\.\d{1,9}){0,5}$/;
const OPEN = /^(?:unspecified|-|n\/a|0)?$/i;

// One statement in the form product-records.js evaluates: "before X" and "< X" as a range from 0, an open lower
// bound as 0, no "v" in front of a number, no version type the numbers do not need.
function plainStatement(app, statement) {
  if (!statement || typeof statement !== 'object') return statement;
  const clean = value => {
    if (typeof value !== 'string') return value;
    const bare = value.trim().replace(/^v(?=\d)/i, '');
    return app.versionScheme === 'build-date' ? buildDate(bare) || bare : bare;
  };
  const out = { ...statement, [records.WRITTEN]: statement };
  delete out.versionType;
  for (const k of ['version', 'lessThan', 'lessThanOrEqual']) if (out[k] != null) out[k] = clean(out[k]);
  if (Array.isArray(out.changes)) out.changes = out.changes.map(c => c && typeof c === 'object' ? { ...c, at: clean(c.at) } : c);
  const ranged = out.lessThan != null || out.lessThanOrEqual != null;
  if (!ranged) {
    const value = typeof out.version === 'string' ? out.version : '';
    const before = /^(?:all versions )?(?:before|prior to|<)(?: version| firefox)?\s*v?(\d+(?:\.\d+)*)$/i.exec(value);
    const between = /^>=\s*v?(\d+(?:\.\d+)*)\s*,\s*<\s*v?(\d+(?:\.\d+)*)$/.exec(value);
    const through = /^(\d+(?:\.\d+)+) and earlier$/i.exec(value);
    if (before) { out.version = '0'; out.lessThan = clean(before[1]); }
    else if (between) { out.version = between[1]; out.lessThan = between[2]; }
    else if (through) { out.version = '0'; out.lessThanOrEqual = through[1]; }
    else if (/^all(?: versions)?$/i.test(out.version || '')) { out.version = '0'; out.lessThan = '*'; }
  } else if (OPEN.test(out.version ?? '') || /^all$/i.test(out.version || '')) out.version = '0';
  for (const k of ['lessThan', 'lessThanOrEqual']) if (/^unspecified$/i.test(out[k] || '')) out[k] = '*';
  // `version X, lessThan X`: a range that holds nothing; these publishers write it for "before X".
  if (out.lessThan != null && out.lessThan === out.version && out.status === 'affected') out.version = '0';
  // Teams: a lower bound without a date is the first release.
  if (app.versionScheme === 'build-date' && /^1\.0\.0$/.test(out.version || '')) out.version = '0';
  return out;
}

// ---- Platforms -------------------------------------------------------------------------------------------

const ANDROID = /^(?:android(?:\s+(?:os\s+)?\d.*)?|all|any)$/i;
/** Is the platform a record names ("Android", "Android 15", "Android 12 and above") the one of this device? false when it cannot be said. */
function onRelease(platform, release) {
  const m = /^android\s+(?:os\s+)?(\d+(?:\.\d+)*)\s*(.*)$/i.exec(platform.trim());
  if (!m) return !/\d/.test(platform);
  // "8" is every 8.x, "8.1" is not 8.0: compared on the numbers the record gives.
  const given = numbers(m[1]), own = /^\d/.test(release || '') ? numbers(release) : null;
  if (!own) return false;
  const side = given.map((n, i) => (own[i] || 0) - n).find(d => d) || 0;
  if (!m[2]) return side === 0;
  return /^(?:\+|(?:and|or) (?:above|later|newer|higher|up))$/i.test(m[2]) ? side >= 0 : /^(?:and|or) (?:below|earlier|older|lower)$/i.test(m[2]) ? side <= 0 : false;
}
/** Does the entry concern Android? true, false, or null when the pair needs a statement the entry lacks. */
function concernsAndroid(app, entry, androidRelease) {
  const platforms = (entry.platforms || []).filter(p => !/^(?:unknown|n\/a)$/i.test(p.trim())), targets = entry.targets || [];
  if (platforms.length) {
    const own = platforms.filter(p => ANDROID.test(p.trim()));
    return own.length > 0 && (own.some(p => onRelease(p, androidRelease)) || null);
  }
  const named = targets.filter(t => t !== '*' && t !== '-');
  if (named.length) return named.some(t => t.toLowerCase() === 'android');
  const pair = app.cveProduct.find(p => p.vendor.toLowerCase() === String(entry.vendor).toLowerCase() && p.product.toLowerCase() === String(entry.product).toLowerCase());
  return !pair ? null : (pair.platform || 'product') === 'product' ? true : null;
}

// ---- Chrome and WebView ----------------------------------------------------------------------------------

// Chrome's CNA names one product for every system and writes the system in the text: "in V8 in Google Chrome on
// Mac and Linux prior to 153.0.7778.56". Without a system the flaw is in all of them: an Android release "contains
// the same security fixes as its corresponding Desktop release, unless otherwise noted" (chromereleases.googleblog.com).
const SYSTEMS = ['android', 'chromeos', 'chrome os', 'chromiumos', 'desktop', 'ios', 'ipados', 'linux', 'mac', 'macos', 'mac os x', 'os x', 'windows', 'fuchsia', 'lacros'];
const DESKTOP_ONLY = /\b(?:malicious|crafted) (?:chrome )?extension\b|\b(?:convinced|convince) a user to install\b[^.]*\bextension\b/i;
const DESKTOP_COMPONENTS = /^(?:extensions?(?: api)?|webview tag|chromedriver|headless|views|aura|ozone|linux toolkit theming|updater|chromoting|isolated web apps|controlledframe|guest ?view)$/i;
// The parts of Chromium a WebView runs: the engine. The browser around it (tabs, downloads, autofill…) is Chrome's.
const ENGINE = new Set(['v8', 'turbofan', 'turbolev', 'maglev', 'turboshaft', 'webassembly', 'angle', 'skia', 'gpu', 'webgl', 'css', 'dom', 'svg', 'layout', 'paint',
  'compositing', 'blink', 'canvas', 'fonts', 'html', 'xml', 'libxml', 'libxslt', 'xslt', 'libvpx', 'libaom', 'libyuv', 'dav1d', 'ffmpeg', 'codecs', 'webcodecs', 'webaudio',
  'webrtc', 'media', 'workers', 'serviceworker', 'service worker', 'network', 'cors', 'loader', 'editing', 'forms', 'animation', 'bindings', 'mojo', 'indexeddb',
  'storage', 'cachestorage', 'freetype', 'harfbuzz', 'iframe sandbox', 'webview']);

function chromeStatement(description) {
  const milestone = /\bin Google Chrome before Blink (?:M\d+ and )?M(\d+)\b/.exec(description || '');
  if (milestone) return { systems: null, component: null, fixed: milestone[1] + '.0.0.0' };
  const m = /\bGoogle Chrome\b([^.;]{0,120}?)\s+(?:versions? )?(?:prior to|before)\s+(\d+(?:\.\d+){3})([^.]*)/i.exec(description || '');
  if (!m) return null;
  let systems = null;
  const listed = m[1].trim().replace(/^(?:on\s*)+/i, '').trim();
  const split = value => value.toLowerCase().split(/\s*,\s*(?:and\s+)?|\s+and\s+|\s*&\s*/).map(s => s.trim()).filter(Boolean);
  if (listed) systems = split(listed);
  else {
    const after = /^\s*(?:for|on)\s+([A-Za-z ,&]+?)(?=$|[;,]?\s+\d|\s+allow)/i.exec(m[3]);
    if (after) systems = split(after[1]);
  }
  const component = /\b(?:in|within) ([^.]{1,80}?) in Google Chrome\b/i.exec(description);
  return { systems, component: component ? component[1].trim().replace(/^.*\bin (?=\S+$)/i, '') : null, fixed: m[2] };
}
function readChromium(app, entry) {
  const stated = chromeStatement(entry.fullText || entry.description), systems = stated?.systems;
  if (systems && systems.some(s => !SYSTEMS.includes(s))) return { entry, doubt: 'the systems the record names cannot be read' };
  if (systems && !systems.includes('android')) return null;
  const explicit = !!systems;
  if (stated && (entry.versions || []).some(s => s.status === 'unaffected' && s.lessThan == null && s.lessThanOrEqual == null && DOTTED.test(s.version || '') && compare(s.version, stated.fixed) < 0))
    return { entry, doubt: 'the text and the version statements of the record differ' };
  // Old records carry the release in the text alone ("before 55.0.2883.75", version "55.0").
  if (stated && !(entry.versions || []).some(s => s.lessThan != null || s.lessThanOrEqual != null))
    entry = { ...entry, defaultStatus: 'unaffected', versions: [{ version: '0', lessThan: stated.fixed, status: 'affected', [records.WRITTEN]: entry.versions?.[0]?.[records.WRITTEN] }] };
  const bound = (entry.versions || []).map(s => s.lessThan).find(v => typeof v === 'string' && DOTTED.test(v));
  if (stated && bound && stated.fixed !== bound) return { entry, doubt: 'the text and the version range of the record name different versions' };
  if (!stated) return { entry, doubt: 'the text of the record does not say which systems it concerns' };
  if (!explicit && namesOtherSystemOnly(entry.fullText || entry.description || '')) return { entry, doubt: 'the text of the record names another system only' };
  const component = (stated.component || '').toLowerCase();
  if (!explicit && (DESKTOP_ONLY.test(entry.description || '') || DESKTOP_COMPONENTS.test(component)))
    return { entry, doubt: 'the flaw is in a part of Chrome that only desktop systems are known to have' };
  if (app.reading === 'webview' && !ENGINE.has(component))
    return { entry, doubt: 'the record does not say that the flaw is in the engine Chrome shares with WebView' };
  return { entry };
}
// Before milestone 153, the Android release that carried a fix often had a lower last number than the desktop
// release the record names (133.0.6943.137 for a fix "prior to 133.0.6943.141"): in the same build, a lower last
// number decides nothing. From 153 on, both are published under the same numbers.
function sameChromeBuild(version, fixed) {
  const a = numbers(version), b = numbers(fixed);
  return a[0] < 153 && a.length === 4 && b.length === 4 && a.slice(0, 3).join() === b.slice(0, 3).join() && a[3] < b[3];
}

// ---- Firefox ---------------------------------------------------------------------------------------------

const OTHER_SYSTEM = '(?:windows|macos|mac os x|os x|linux|ios|gtk|wayland|x11)';
const ONLY_OTHER = new RegExp(`\\b(?:affects?|impacts?) only\\b[^.]{0,60}\\b${OTHER_SYSTEM}\\b|\\bonly (?:affects?|affected|impacts?|occurs?|occurred|applies|exploitable)\\b[^.]{0,60}\\b${OTHER_SYSTEM}\\b|\\bother (?:operating systems|platforms|versions of firefox) (?:are|were) (?:unaffected|not affected)|\\bdid not affect\\b[^.]{0,60}\\bother (?:operating systems|platforms)\\b`, 'i');
// A flaw told for one desktop system, without "only". Case matters: a browser has windows.
const TOLD_ON_OTHER = /\b[Oo]n (?:Microsoft )?(?:Windows|macOS|Mac OS X|OS X|Linux)\b|\bLinux user\b/;
const ON_ANDROID = /\bandroid\b/i;
// Within one clause: "Firefox for Android is affected, but Windows is not affected" says the contrary.
const CLAUSE = '(?:(?!\\b(?:but|while|whereas|however|affected|affects|vulnerable|impacted)\\b)[^.;]){0,40}';
const NOT_ANDROID = new RegExp(`\\bandroid\\b${CLAUSE}\\b(?:is|are|was|were) (?:not affected|unaffected)\\b|\\b(?:does|did|do) not affect\\b${CLAUSE}\\bandroid\\b`, 'i');
const namesOtherSystemOnly = description => NOT_ANDROID.test(description) || (!ON_ANDROID.test(description) && ONLY_OTHER.test(description));
function readGecko(app, entry, version) {
  const description = entry.fullText || entry.description || '';
  if (/^firefox$/i.test(entry.product)) {
    if (NOT_ANDROID.test(description)) return null;
    if (!ON_ANDROID.test(description) && ONLY_OTHER.test(description)) return null;
    if (!ON_ANDROID.test(description) && /\bwidget: (?:win32|cocoa|gtk)\b/i.test(description)) return null;
  }
  // "Focus for Android < 112" beside "only affects Firefox for Linux" (CVE-2023-29541).
  else if (description.split(/(?<=[.*])\s/).some(s => ONLY_OTHER.test(s) && !ON_ANDROID.test(s))) return { entry, doubt: 'the text of the record names another system only' };
  // A bound of the extended support branch ("ESR68.5"), and one that is no Firefox release ("before 2013").
  const own = (entry.versions || []).filter(s => !/^ESR ?\d/i.test(s.lessThan || ''));
  if (own.length && own.length < entry.versions.length) entry = { ...entry, versions: own };
  if ((entry.versions || []).some(s => /^(?:19|20)\d\d$/.test(s.lessThan || ''))) return { entry, doubt: 'the version the record names is no release of Firefox' };
  // Since 2025 the fixed branches are listed as unaffected, without a default: {153.9 → 153.*} for an ESR
  // branch, {162 → *} for the release. Affected before the release.
  const list = entry.versions || [];
  const open = list.filter(s => s.status === 'unaffected' && s.lessThanOrEqual === '*' && DOTTED.test(s.version || ''));
  let read = entry;
  if (open.length && !entry.defaultStatus && list.every(s => s.status === 'unaffected')) {
    const first = open.map(s => s.version).sort(compare)[0];
    read = { ...entry, versions: [...list, { version: '0', lessThan: first, status: 'affected', [records.WRITTEN]: open.find(s => s.version === first) }]
      .filter(s => s.status === 'affected' || s.lessThanOrEqual === '*') };
  }
  // Fennec 68.1 to 68.11 followed the ESR 68 branch under release numbers.
  const [major, minor = 0] = numbers(version);
  if (major === 68 && minor > 0) return { entry: read, doubt: 'Firefox for Android 68 followed the extended support branch, whose fixes the record does not number' };
  if (/\bFirefox ESR\b/.test(description) && !/\bFirefox (?:<\s*)?\d/.test(description))
    return { entry: read, doubt: 'the text of the record names only the extended support release' };
  if (!ON_ANDROID.test(description) && TOLD_ON_OTHER.test(description)) return { entry: read, doubt: 'the text of the record names another system only' };
  const since = /\bStarting (?:with|in|from) (?:Firefox|Thunderbird) (\d+)/i.exec(description)?.[1];
  if (since && major < Number(since)) return { entry: read, doubt: 'the text of the record says that the flaw came with a later release' };
  return { entry: read };
}

// ---- Samsung applications --------------------------------------------------------------------------------

// Samsung states the fixed version as "unaffected", everything else affected by default: {unaffected 4.5.63.6}
// means from that version on. When an application has a version line per Android release or region, all are in
// one text: "3.5.14.47 in Android 12, 3.5.19.41 in Android 13, and 3.5.19.42 in Android 14".
const RELEASE = '(?:(?:Global |China |Chinese )?Android (?:[A-Z]\\()?\\d+(?:\\.\\w+)?\\)?(?: and (?:below|above))?(?:(?:,| and) (?:Android )?\\d+(?![.\\d]))*|Korea|Global|China)';
// One version, with the release it is for: a list has one way to match, so that a text that is no list is refused at once.
const LINE = `\\d+(?:\\.\\d+){1,4}(?:\\s+in\\s+${RELEASE})?`;
const LINES = new RegExp(`^${LINE}(?:(?:\\s*,\\s*(?:and\\s+)?|\\s+and\\s+)${LINE})*$`);
// The versions a text gives for one Android release, or null when a version of it is tied to none.
function versionsByRelease(value) {
  const found = new Map();
  const rest = value.replace(/(\d+(?:\.\d+){1,4}(?:\s*,\s*\d+(?:\.\d+){1,4})*)\s+in\s+(?:(?:Global |China |Chinese )?Android )(\d+(?:(?:,| and) (?:Android )?\d+(?![.\d]))*)(?![.\d(])/g, (_, versions, releases) => {
    for (const release of releases.match(/\d+/g)) found.set(release, [...(found.get(release) || []), ...versions.match(/\d+(?:\.\d+)+/g)]);
    return '';
  });
  return found.size && !/\d/.test(rest) ? found : null;
}
const ON_RELEASE = /^Android [A-Z]\(\d+(?:\.\w+)?\)(?: (?:and )?(?:below|above))?$/;
function readSamsung(app, entry, version, androidRelease) {
  const rest = [], texts = [];
  let fixed = [];
  for (const s of entry.versions || []) {
    const value = typeof s.version === 'string' ? s.version.trim() : '', upper = s.lessThan ?? s.lessThanOrEqual;
    const named = s.status === 'unaffected' && (upper == null || upper === '*') ? value
      : s.status === 'affected' && s.lessThan != null && (value === '0' || ON_RELEASE.test(value)) ? String(s.lessThan).trim() : '';
    if (named.length <= 1000 && LINES.test(named)) { fixed.push(...named.match(/\d+(?:\.\d+)+/g)); texts.push(named); } else rest.push(s);
  }
  if (!fixed.length) return { entry };
  if (rest.length) return { entry, doubt: 'the fixed versions of the record cannot all be read' };
  // Each Android release has its own version line, which the store keeps apart: a device gets the fix of its line.
  // The release is in the version, or in the text alone ("prior to version 15.0.07.5 in Android 14").
  const stated = /\bprior to (?:versions? )?(.+?) (?:allows?|could)\b/i.exec(entry.description || '')?.[1] || '';
  const lines = texts.length === 1 && (versionsByRelease(texts[0]) || (stated.startsWith(texts[0]) && versionsByRelease(stated)));
  if (lines && androidRelease) {
    if (!lines.has(androidRelease)) return compare(version, [...fixed].sort(compare).at(-1)) >= 0 ? { entry: { ...entry, defaultStatus: 'unaffected', versions: [] } }
      : { entry, doubt: 'the record gives fixed versions for other Android releases than the one of the device' };
    fixed = lines.get(androidRelease);
  }
  // A text that names another version than the one of the structure: nothing is decided between the two.
  if (!lines && fixed.length === 1) {
    const digits = v => v.replace(/\./g, ''), told = stated.match(/\d+(?:\.\d+){1,4}/g) || [];
    if (told.length && !told.some(v => digits(v) === digits(fixed[0]))) fixed.push(...told);
  }
  fixed.sort(compare);
  const first = fixed[0], last = fixed.at(-1), written = entry.versions[0][records.WRITTEN] || entry.versions[0];
  const read = { ...entry, defaultStatus: 'unaffected', versions: [{ version: '0', lessThan: last, status: 'affected', [records.WRITTEN]: written }] };
  return compare(version, first) >= 0 && compare(version, last) < 0
    ? { entry: read, doubt: 'the record names several fixed versions, and this one is between them' } : { entry: read };
}

// ---- WhatsApp --------------------------------------------------------------------------------------------

// Until 2020 the first statement, one "affected" version, is the release that holds the fix, and the range beside
// it has no end or repeats it: {2.18.295}, {2.18.180 → unspecified} for "starting in version 2.18.180 and was
// fixed in version 2.18.295" (CVE-2018-6339).
function readWhatsApp(app, entry) {
  const [fixed, ...rest] = entry.versions || [];
  const ranged = s => s.status === 'affected' && (s.lessThan ?? s.lessThanOrEqual) != null;
  // {2.1.0} beside {2.2.0 → 2.5.0}: one more affected version, not the release that ends the range.
  const { version: start, lessThan: end } = rest.find(ranged) || {};
  if (DOTTED.test(fixed?.version || '') && DOTTED.test(start || '') && compare(fixed.version, start) < 0) return { entry };
  // {2.3.0} beside {2.2.0 → 2.5.0}: a range with its own end keeps it.
  if (DOTTED.test(fixed?.version || '') && DOTTED.test(start || '') && DOTTED.test(end || '') && compare(end, start) > 0 && compare(end, fixed.version) !== 0) return { entry };
  if (!fixed || ranged(fixed) || fixed.status !== 'affected' || !DOTTED.test(fixed.version || '') || rest.filter(ranged).length !== 1) return { entry };
  return { entry: { ...entry, defaultStatus: 'unaffected', versions: rest.map(s => !ranged(s) ? s : { version: s.version, lessThan: fixed.version, status: 'affected', [records.WRITTEN]: s[records.WRITTEN] }) } };
}

// ---- Verdicts --------------------------------------------------------------------------------------------

/** An index entry as its publisher means it: null when it does not concern the Android application, otherwise the
 *  entry to evaluate and, when something is not settled, the `doubt` that forbids an "affected" verdict. */
function readEntry(app, raw, version, androidRelease) {
  const android = concernsAndroid(app, raw, androidRelease);
  if (android === false) return null;
  const entry = { ...raw, versions: (Array.isArray(raw.versions) ? raw.versions : []).map(s => plainStatement(app, s)) };
  if (android === null) return { entry, doubt: (raw.platforms || []).some(p => ANDROID.test(p.trim())) ? 'the record names other Android releases than the one of the device' : 'the record does not say whether it concerns Android' };
  // "Before X is affected" without a default status: X is the release that ends it, and the later ones are not
  // affected. Same when everything is "affected by default": a range from the first release would state nothing.
  if (entry.defaultStatus !== 'unaffected' && entry.versions.length && entry.versions.every(s => s?.status === 'affected' &&
    (s.lessThan ?? s.lessThanOrEqual) != null && (entry.defaultStatus !== 'affected' || s.version === '0'))) entry.defaultStatus = 'unaffected';
  const read = app.reading === 'chromium' || app.reading === 'webview' ? readChromium(app, entry)
    : app.reading === 'gecko' ? readGecko(app, entry, version)
    : app.reading === 'samsung' ? readSamsung(app, entry, version, androidRelease)
    : app.reading === 'whatsapp' ? readWhatsApp(app, entry) : { entry };
  if (read && app.regional.includes(raw.id)) return { ...read, doubt: 'the version the record names belongs to the edition of another region' };
  // "145.3800.99" for 145.0.3800.99: a bound without its four numbers is decided by the major version alone.
  if (read && !read.doubt && app.versionScheme === 'four-numbers')
    for (const s of read.entry.versions) for (const k of ['lessThan', 'lessThanOrEqual'])
      if (typeof s[k] === 'string' && DOTTED.test(s[k]) && s[k].split('.').length !== 4 && numbers(s[k])[0] === numbers(version)[0])
        return { ...read, doubt: 'the version the record names is not complete' };
  return read;
}

// The release that ends the affected range holding the version, as the record writes it.
function fixedVersion(entries, version) {
  const found = [];
  for (const entry of entries) for (const s of entry.versions) {
    if (Array.isArray(s.changes) && s.changes.length) {
      const next = s.changes.filter(c => c.status === 'unaffected' && DOTTED.test(c.at || '') && compare(c.at, version) > 0).map(c => c.at).sort(compare)[0];
      if (next) found.push([next, next]);
    } else if (s.status === 'affected' && DOTTED.test(s.lessThan || '') && compare(s.lessThan, version) > 0 && compare(s.version && DOTTED.test(s.version) ? s.version : '0', version) <= 0)
      found.push([s.lessThan, s[records.WRITTEN]?.lessThan]);
    else if (s.status === 'unaffected' && entry.defaultStatus === 'affected' && DOTTED.test(s.version || '') && compare(s.version, version) > 0)
      found.push([s.version, s.version]);
  }
  found.sort((a, b) => compare(a[0], b[0]));
  const last = found.at(-1);
  return last ? { compared: last[0], written: typeof last[1] === 'string' && /^(?:\d+\/)?\d+(?:\.\d+)+$/.test(last[1].trim()) ? last[1].trim() : last[0] } : null;
}

// Two fixed versions as records write them (fixVersion), a Teams number by its date.
const compareWritten = (a, b) => compare(buildDate(a) || a, buildDate(b) || b);

/**
 * Evaluates the CVE records of one application at one release (installedVersion). Returns one result per record
 * (`androidRelease`, "16", selects among the version lines some publishers keep) that concerns the Android application: {id, record, verdict true|false|null, evidence, reason, fixVersion}.
 */
function assessApplicationRecords(index, app, version, { androidRelease = null } = {}) {
  const byRecord = new Map();
  for (const key of records.productIdentityKeys(app)) for (const entry of index.byProductRecord?.[key] || []) {
    if (entry?.recordLane !== 1 || typeof entry.id !== 'string') continue;
    if (!byRecord.has(entry.id)) byRecord.set(entry.id, new Map());
    byRecord.get(entry.id).set(JSON.stringify([entry.container?.kind, entry.container?.name, entry.entry]), { ...entry, identities: [key] });
  }
  const results = [];
  for (const [id, slots] of byRecord) {
    // The publisher's own statement, when there is one, and not a third party's transcription beside it.
    const all = [...slots.values()], own = all.filter(e => e.container?.kind === 'cna');
    const read = (own.length ? own : all).map(e => readEntry(app, e, version, androidRelease)).filter(Boolean);
    if (!read.length) continue;
    const result = { id, record: read[0].entry, ...records.recordVerdict(version, read.map(r => r.entry)) };
    if (result.verdict === true) {
      const sure = read.filter(r => !r.doubt).map(r => r.entry);
      const settled = sure.length ? records.recordVerdict(version, sure) : null;
      const fix = fixedVersion(sure, version);
      if (settled?.verdict !== true) Object.assign(result, { verdict: null, reason: read.find(r => r.doubt).doubt });
      else if (['chromium', 'webview'].includes(app.reading) && fix && sameChromeBuild(version, fix.compared))
        Object.assign(result, { verdict: null, reason: 'the Android release of a Chrome build may hold the fix under a lower last number than the one the record names' });
      // Bixby 3.7 is the current line on Android 15, 4.1 on Android 16: a fix in 4.x says nothing of 3.x.
      else if (app.majorLines && fix && numbers(fix.compared)[0] !== numbers(version)[0])
        Object.assign(result, { verdict: null, reason: 'the fixed version depends on the Android release or the region of the device' });
      else result.fixVersion = fix?.written || null;
    }
    results.push(result);
  }
  return results.sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));
}

/**
 * The release to install: the highest fix of the records that name one, checked against every record of the
 * application. One may affect a later line (3.0 to 4.0): its fix is then taken. null when none is established.
 */
function releaseToInstall(index, app, results, options) {
  let target = results.map(r => r.fixVersion).filter(Boolean).sort(compareWritten).at(-1) || null;
  for (let n = 0; target && n < 20; n++) {
    const version = installedVersion(app, target), again = version ? assessApplicationRecords(index, app, version, options).filter(r => r.verdict === true) : null;
    if (!again) return null;
    if (!again.length) return target;
    const next = again.map(r => r.fixVersion).filter(Boolean).sort(compareWritten).at(-1);
    if (!next || compareWritten(next, target) <= 0) return null;
    target = next;
  }
  return null;
}

module.exports = { releaseToInstall, applications, loadTable, installedVersion, assessApplicationRecords, compareWritten, chromeStatement };
