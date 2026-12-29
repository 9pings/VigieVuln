'use strict';
// The report on the command line: the new renderer by default, the previous one under --report-html-legacy,
// templates (list, validate, init), a refused template stopping the run before the scan, and `report render`.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { spawnSync } = require('node:child_process');
const CLI = path.join(__dirname, '..', 'vigievuln.js');
const REJECTED = path.join(__dirname, 'fixtures/report-templates/rejected-example');

function setup(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-report-cli-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const run = args => spawnSync(process.execPath, [CLI, ...args], { cwd: dir, encoding: 'utf8', timeout: 60000, env: { PATH: process.env.PATH, HOME: dir, USERPROFILE: dir, FORCE_COLOR: '0' } });
	const payload = require('./fixtures/report-payload/full')('en');
	payload.licenseResults = null;
	const { buildFindings } = require('../lib/reports/json-export');
	const { allMatches } = require('../lib/reports/model/extras');
	const file = path.join(dir, 'findings.json');
	fs.writeFileSync(file, JSON.stringify(buildFindings({ ...payload, cveMatches: allMatches(payload) })));
	return { dir, run, file, payload };
}
const markup = html => html.replace(/<script[\s\S]*?<\/script>/g, '');

test('the HTML report is the new one by default; --report-html-legacy writes the previous one', t => {
	const { dir, payload } = setup(t);
	const { writeHtml } = require('../lib/reports/html/options');
	const now = path.join(dir, 'new.html'), old = path.join(dir, 'old.html');
	writeHtml(payload, now, {});
	writeHtml(payload, old, { reportHtmlLegacy: true });
	assert.match(fs.readFileSync(now, 'utf8'), /<script type="application\/json" id="vv-model">/);
	assert.match(fs.readFileSync(old, 'utf8'), /class="report-header"/);
});

test('one offline scan exposes the same development finding in direct and replayed HTML', t => {
	const { dir, run } = setup(t);
	const src = path.join(dir, 'src');
	fs.mkdirSync(src);
	const root = { name: 'fixture', version: '1.0.0', devDependencies: { 'example-dev': '1.0.0' } };
	fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify(root));
	fs.writeFileSync(path.join(src, 'package-lock.json'), JSON.stringify({ ...root, lockfileVersion: 3,
		packages: { '': root, 'node_modules/example-dev': { version: '1.0.0', dev: true } } }));
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: require('./helpers/home-dirs').cacheDirOf(dir) });
	const fetchedAt = Date.now(), id = 'GHSA-jf85-cpcp-j695', name = 'example-dev';
	try {
		store.commit({
			records: [{ source: 'osv', fetchedAt, document: { id, modified: '2025-01-01T00:00:00Z', summary: 'An example development-only finding',
				affected: [{ package: { ecosystem: 'npm', name }, versions: ['1.0.0'] }] } }],
			queries: [{ source: 'osv', ecosystem: 'npm', name, version: '1.0.0', ids: [id], fetchedAt, complete: true }],
		});
	} finally { store.close(); }
	const scan = run(['scan', src, '--offline', '--ecosystem', 'npm', '--cve-offline',
		'-d', 'nvd,euvd,epss,kev,certfr,gcve,eol,retire,binaries,certs,all-libs',
		'--report-html', '--report-json', '-o', 'out']);
	assert.equal(scan.status, 0, scan.stdout + scan.stderr);
	const jsonPath = path.join(dir, 'out/findings.json'), doc = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
	assert.deepEqual(doc.cve.map(f => [f.id, f.dep.isDev]), [[id, true]]);
	const replay = run(['report', 'render', jsonPath, '-o', 'replay.html']);
	assert.equal(replay.status, 0, replay.stdout + replay.stderr);
	const entries = file => {
		const { F, dict } = JSON.parse(/id="vv-model">([^<]+)<\/script>/.exec(fs.readFileSync(file, 'utf8'))[1]);
		return F.a.map((a, i) => [dict.adv[a], F.st[i], F.rel[i]]);
	};
	const actual = entries(path.join(dir, 'out/cve-report.html'));
	assert.deepEqual(actual, entries(path.join(dir, 'replay.html')));
	assert.deepEqual(actual, [[id, 1, 'direct']]);
});

test('a refused template stops scan and system scan before anything runs, exit 2', t => {
	const { dir, run } = setup(t);
	for (const args of [['scan', dir, '--offline', '--report-template', REJECTED], ['system', 'scan', dir, '--offline', '--report-template', REJECTED],
		['scan', dir, '--offline', '--report-url', 'file:///tmp/x.html'], ['scan', dir, '--offline', '--report-template', 'no-such-template']]) {
		const p = run(args);
		assert.equal(p.status, 2, args.join(' ') + '\n' + p.stdout + p.stderr);
		assert.match(p.stderr, /template|report-url/);
	}
	assert.ok(!fs.existsSync(path.join(dir, 'vigievuln-report')), 'no report directory');
});

test('report templates: list, validate (exit 0 or 1, the rejected example gives its 11 errors), init', t => {
	const { dir, run } = setup(t);
	const list = run(['report', 'templates', 'list']);
	assert.equal(list.status, 0, list.stderr);
	assert.match(list.stdout, /valid\s+default\s+bundled\s+[0-9a-f]{12}/);
	assert.match(list.stdout, /valid\s+atelier-exemple\s+bundled/);
	const bad = run(['report', 'templates', 'validate', REJECTED]);
	assert.equal(bad.status, 1);
	assert.equal((bad.stdout.match(/^error /gm) || []).length, 11);
	assert.match(bad.stdout, /invalid: 11 errors, the template is not applied/);
	const init = run(['report', 'templates', 'init', 'brand']);
	assert.equal(init.status, 0, init.stderr);
	const good = run(['report', 'templates', 'validate', path.join(dir, 'brand')]);
	assert.equal(good.status, 0, good.stdout);
	// A user template is found by name under templates/ of the configuration directory (lib/cache/directory.js:
	// ~/.config/vigie-vuln, %APPDATA%\VigieVuln on Windows).
	const templates = path.join(require('./helpers/home-dirs').configDirOf(dir), 'templates');
	fs.mkdirSync(templates, { recursive: true });
	fs.cpSync(path.join(dir, 'brand'), path.join(templates, 'brand'), { recursive: true });
	assert.match(run(['report', 'templates', 'list']).stdout, /valid\s+brand\s+user/);
});

test('report render: one or several findings documents, another language and brand, the changes since a baseline', t => {
	const { dir, run, file } = setup(t);
	const one = run(['report', 'render', file, '-o', 'one.html', '--lang', 'fr', '--report-template', 'atelier-exemple', '--report-var', 'client=ACME', '--baseline', file]);
	assert.equal(one.status, 0, one.stderr);
	const html = fs.readFileSync(path.join(dir, 'one.html'), 'utf8');
	assert.match(html, /<html lang="fr">/); assert.match(markup(html), /Atelier Exemple/); assert.match(markup(html), /href="#\/changes"/);
	const two = run(['report', 'render', file, file, '-o', 'portfolio.html', '--title', 'Portefeuille']);
	assert.equal(two.status, 0, two.stderr);
	assert.match(two.stdout, /2 documents/);
	assert.match(markup(fs.readFileSync(path.join(dir, 'portfolio.html'), 'utf8')), /Portefeuille/);
	assert.equal(run(['report', 'render', file, file, '--baseline', file]).status, 2);
	assert.equal(run(['report', 'render', path.join(dir, 'missing.json')]).status, 2);
});

test('report help: every level prints the full command name and exits 0, without a failure mark', t => {
	const { dir, run } = setup(t);
	const cases = [
		[['report', '--help'], /vigievuln report/],
		[['report', 'help'], /vigievuln report/],
		[['report', 'render', '--help'], /Usage: vigievuln report render \[options\] <findings\.\.\.>/],
		[['report', 'render', '-h'], /Usage: vigievuln report render/],
		[['report', 'templates', '--help'], /Usage: vigievuln report templates/],
		[['report', 'templates', 'validate', '--help'], /Usage: vigievuln report templates validate \[options\] <template>/],
		[['report', 'templates', 'init', '--help'], /Usage: vigievuln report templates init/],
		[['report', 'templates', 'list', '--help'], /Usage: vigievuln report templates list/],
	];
	for (const [args, usage] of cases) {
		const p = run(args);
		assert.equal(p.status, 0, args.join(' ') + '\n' + p.stdout + p.stderr);
		assert.match(p.stdout, usage, args.join(' '));
		assert.doesNotMatch(p.stdout + p.stderr, /outputHelp|❌|^Usage: (render|validate|init|list) /m, args.join(' '));
	}
	assert.ok(!fs.existsSync(path.join(dir, '--help')), 'init --help creates nothing');
	// A wrong use still fails, with exit 2.
	assert.equal(run(['report', 'render']).status, 2);
	assert.equal(run(['report', 'templates', 'nope']).status, 2);
	assert.equal(run(['report', 'nope']).status, 2);
});

test('report render draws the scan\'s overview charts; without them, a family\'s chart says it is an approximation', t => {
	const { dir, run, file } = setup(t);
	assert.equal(run(['report', 'render', file, '-o', 'r.html']).status, 0);
	const html = fs.readFileSync(path.join(dir, 'r.html'), 'utf8');
	const model = JSON.parse(/<script type="application\/json" id="vv-model">([\s\S]*?)<\/script>/.exec(html)[1]);
	assert.equal(model.charts.from, 'findings');
	const project = model.charts.en.find(r => r.prefix === '');
	assert.ok(project.charts.some(c => c.id === 'cwe') && project.charts.some(c => c.id === 'priority'));
	// A portfolio: the findings of its documents together, by the same rules, each descriptor named after its document.
	fs.mkdirSync(path.join(dir, 'b')); fs.copyFileSync(file, path.join(dir, 'b', 'other.json'));
	assert.equal(run(['report', 'render', file, path.join(dir, 'b', 'other.json'), '-o', 'p.html']).status, 0);
	const portfolio = JSON.parse(/<script type="application\/json" id="vv-model">([\s\S]*?)<\/script>/.exec(fs.readFileSync(path.join(dir, 'p.html'), 'utf8'))[1]);
	assert.equal(portfolio.charts.from, 'findings');
	const priority = c => c.slices.reduce((n, s) => n + s.value, 0);
	assert.equal(priority(portfolio.charts.en.find(r => r.prefix === '').charts.find(c => c.id === 'priority')), 2 * priority(project.charts.find(c => c.id === 'priority')));
	// The page's own drawing, when the model has no rows: its caption says so.
	const { renderHtml } = require('../lib/reports/html');
	const CH = require('../lib/reports/html/app/charts.js');
	const r = renderHtml([JSON.parse(fs.readFileSync(file, 'utf8'))], { lang: 'en' });
	const c = { ...r.context, m: { ...r.context.m, charts: null } };
	assert.match(CH.chart(c, 'lane:source', 'cwe').svg, /Approximation drawn in the page/);
	assert.doesNotMatch(CH.chart(r.context, 'lane:source', 'cwe').svg, /Approximation/);
	assert.doesNotMatch(CH.chart(c, 'lane:source', 'severity').svg, /Approximation/);
});
