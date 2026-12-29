'use strict';
// What a second review of the 1.6.1 report found: an advisory without a CVE filed as maintenance, a print and an export that
// did not say what they held, work items mixed between two scans, files detached from their project.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { renderHtml } = require('../lib/reports/html');
const { buildFindings } = require('../lib/reports/json-export');
const { makeDepRecord } = require('../lib/inventory/dep-record');
const { personalPaths } = require('../scripts/packaged-content');
const R = require('../lib/reports/html/app/render');
const X = require('../lib/reports/html/app/dispatch');

const projectInfo = { name: 'demo', src: '/src', generatedAt: '2026-12-29T08:00:00Z' };
const npm = (name, extra = {}) => Object.assign(makeDepRecord({ ecosystem: 'npm', name, version: '1.0.0', manifestPath: '/src/package.json', scope: 'prod' }), { versionRelations: { '1.0.0': 'direct' } }, extra);
const finding = (dep, id, severity, extra = {}) => ({ dep, source: 'osv', cve: { id, severity, aliases: [], ...extra } });
const report = (docs, lang = 'en') => { const r = renderHtml(docs, { lang }); r.context.details = r.details; return { ...r, page: url => String(R.page(r.context, R.parseRoute(url))) }; };
const text = html => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');

test('an advisory without a CVE is a vulnerability to fix: in the plan, the ticket and the JSON', () => {
	const saml = npm('php-saml'), both = npm('both'), old = npm('old');
	const doc = buildFindings({ projectInfo, cveMatches: [finding(saml, 'GHSA-5j8p-438x-rgg5', 'CRITICAL', { fixVersion: '4.2.1' }), finding(both, 'CVE-2099-1', 'LOW'), finding(both, 'CVE-2099-10001', 'LOW'), finding(both, 'GHSA-aaaa-bbbb-cccc', 'LOW')],
		outdatedResults: [{ dep: old, latest: '2.0.0' }] });
	const plan = doc.remediation.owners[0].changes;
	assert.equal(plan[0].component, 'npm:php-saml', 'the critical one first');
	assert.deepEqual([plan[0].cveCount, plan[0].vulnerabilityCount], [0, 1]);
	const { core, context, page } = report([doc]);
	const action = name => core.actions.find(a => !a.exception && a.comp === `npm:${name}`);
	assert.equal(action('php-saml').n, 1);
	assert.equal(action('both').n, 3);
	assert.equal(core.targets[0].maint, 1, 'only the outdated package is maintenance');
	assert.deepEqual(core.actions.filter(R.isMain).map(a => a.comp).sort(), ['npm:both', 'npm:php-saml']);
	assert.match(text(page('#/plan')), /php-saml.*addresses 1 vulnerability/);
	assert.match(X.render(context, core.actions.filter(R.isMain), 'ticket'), /php-saml/);
	assert.equal(action('both').n, new Set(action('both').f.map(i => core.F.a[i])).size, 'the number announced is the number listed');
	const items = JSON.parse(X.render(context, core.actions.filter(R.isMain), 'json')).items;
	assert.equal(items.find(x => x.change.component === 'npm:php-saml').vulnerabilities.list[0].id, 'GHSA-5j8p-438x-rgg5');
	// A plan written before 1.6.1 has no vulnerabilityCount.
	const older = JSON.parse(JSON.stringify(doc)); JSON.stringify(older.remediation, (k, v) => { if (v?.vulnerabilityCount != null) delete v.vulnerabilityCount; return v; });
	assert.equal(report([older]).core.actions.find(a => a.comp === 'npm:php-saml').n, 1);
});

test('two scans of one project in a portfolio: every work item has its own identifier and its own target', () => {
	const doc = buildFindings({ projectInfo, cveMatches: [finding(npm('a'), 'CVE-2099-10001', 'HIGH')] });
	const one = report([doc]).core, { core, context } = report([doc, JSON.parse(JSON.stringify(doc))]);
	assert.equal(new Set(core.actions.map(a => a.id)).size, core.actions.length);
	assert.equal(core.actions[0].id, one.actions[0].id, 'the identifiers of a single scan do not change');
	for (const a of core.actions) assert.equal(JSON.parse(X.render(context, [core.actions.find(x => x.id === a.id)], 'json')).items[0].target.id, core.targets[a.t].id);
});

test('the print lists every scope: development, malicious, JavaScript files, set aside with the reason, certificates', () => {
	const doc = buildFindings({ projectInfo,
		cveMatches: [finding(npm('prod'), 'CVE-2099-10001', 'HIGH'), { ...finding(npm('fsevents', { isDev: true }), 'MAL-2023-462', 'CRITICAL'), malicious: true },
			{ ...finding(npm('ignored'), 'CVE-2099-10003', 'LOW'), suppressed: true, suppressedReason: 'Accepted by the security team' }, { ...finding(npm('other'), 'CVE-2099-10004', 'LOW'), cpeFiltered: true }],
		retireMatches: ['a', 'b'].map(f => ({ source: 'retire', cve: { id: 'CVE-2099-10005', severity: 'MEDIUM' }, dep: { ecosystem: 'javascript', ecosystemType: 'retire', name: 'jquery', artifactId: 'jquery', version: '1.0', scope: 'vendored', vendoredFile: `/src/js/${f}.js`, manifestPaths: [`/src/js/${f}.js`] } })),
		vendoredJsInventory: [{ component: 'jquery', version: '1.0', file: 'js/a.js' }, { component: 'clean', version: '2.0', file: 'js/clean.js' }],
		certFindings: [{ path: 'tls/server.pem', kind: 'private-key', algorithm: 'RSA', bits: 1024 }] });
	const { core, context, page } = report([doc]);
	const print = page('#/print'), listed = text(print.slice(print.indexOf('<h1>Vulnerabilities</h1>')));
	for (const word of ['CVE-2099-10001', 'MAL-2023-462', 'fsevents', 'CVE-2099-10003', 'Accepted by the security team', 'CVE-2099-10004', 'Product or version not concerned', 'js/a.js', 'js/b.js', 'js/clean.js', 'tls/server.pem', 'Development and test', 'Not printed'])
		assert.ok(listed.includes(word), word);
	const rows = print.slice(print.indexOf('<h1>Vulnerabilities</h1>')).split('<div class="print-section">')[0].match(/<tbody>[\s\S]*?<\/tbody>/g).join('').match(/<tr>/g).length;
	assert.equal(rows, core.F.n, 'one row per occurrence');
	assert.doesNotMatch(print, /<details(?![^>]*\sopen)/, 'nothing stays folded on paper');
	context.details = null;
	assert.match(page('#/print'), /data-wait="details"/, 'printed only once the inventories are read');
});

test('a ticket names why each vulnerability stays open, and the branch that has its fix', () => {
	const dep = { ecosystem: 'system', manager: 'apk', artifactTargetId: 'img', name: 'zlib', artifactId: 'zlib', coordKey: 'artifact:oci:img:apk:zlib:1.0', version: '1.0', sourceName: 'zlib', manifestPaths: [], packageType: 'apk' };
	const doc = buildFindings({ projectInfo: { ...projectInfo, src: '(artifact inventory)', artifacts: [{ id: 'img', kind: 'oci-image', metadata: { reference: 'app:1' }, coverage: [], components: [] }] }, cveMatches: [
		finding(dep, 'CVE-2099-10001', 'HIGH', { laterBranchFix: { branch: 'v3.19', eol: '2025-11-01', fixes: [{ branch: 'v3.20', version: '1.1-r0' }, { branch: 'v3.21', version: '1.1-r0' }] } }), finding(dep, 'CVE-2099-10002', 'LOW')] });
	for (const [lang, none, later] of [['en', 'No fix to date', 'Fixed only in a later branch'], ['fr', 'Sans correctif à ce jour', 'Corrigé seulement dans une branche ultérieure']]) {
		const { core, context } = report([doc], lang), action = core.actions.find(a => !a.exception);
		for (const format of ['ticket', 'prompt']) {
			const out = X.render(context, [action], format), open = out.slice(out.indexOf(format === 'ticket' ? later : later));
			assert.match(open.split('\n').slice(0, 3).join(' '), /CVE-2099-10001 \([^)]*v3\.20 1\.1-r0\)/, `${lang} ${format}`);
			const nofix = out.split('\n').filter(l => l.includes('CVE-2099-10002')).at(-1);
			assert.ok(!nofix.includes('CVE-2099-10001'), `${lang} ${format}: the fixed one is not said to have no fix`);
			if (format === 'ticket') assert.ok(out.includes(none), none);
		}
	}
});

test('a JavaScript library found in a file of an image has its tab, no invented relationship, and its exception', () => {
	const file = 'app/dist/jquery-1.0.0.js';
	const dep = Object.assign(makeDepRecord({ ecosystem: 'npm', name: 'jquery', version: '1.0.0', manifestPath: file, provenance: 'vendored', scope: 'vendored' }),
		{ coordKey: `artifact:rootfs-inventory:sha256:${'0'.repeat(64)}:retire:${file}:jquery@1.0.0`, artifactTargetId: 'host', artifactPath: file, scope: 'transitive', imageRole: 'transitive', installEvidence: { source: 'retire', path: file } });
	const doc = buildFindings({ projectInfo: { ...projectInfo, src: '(artifact inventory)', artifacts: [{ id: 'host', kind: 'rootfs-inventory', metadata: { source: 'root' }, coverage: [], components: [] }] }, cveMatches: [finding(dep, 'CVE-2099-10001', 'HIGH')] });
	const { core, page } = report([doc]), [t] = core.targets, [a] = core.actions;
	assert.deepEqual([core.F.kind[0], core.F.rel[0], core.F.st[0], t.findings, t.fileFindings], ['javascript', 'unknown', 0, 1, { javascript: 1 }]);
	assert.deepEqual([a.exception, a.comp, a.f], ['direct-relation-unknown', 'jquery', [0]]);
	assert.match(page(`#/t/${t.id}`), new RegExp(`#/t/${t.id}/javascript`));
	assert.match(text(page(`#/t/${t.id}/javascript`)), /jquery.*CVE-2099-10001.*app\/dist\/jquery-1\.0\.0\.js/);
});

test('a project keeps its files when none of its dependencies has a vulnerability', () => {
	const dep = npm('clean', { manifestPaths: ['/src/tool/package-lock.json'] });
	const js = { ecosystem: 'javascript', ecosystemType: 'retire', name: 'jquery', artifactId: 'jquery', version: '1.0', scope: 'vendored', vendoredFile: '/src/tool/js/a.js', manifestPaths: ['/src/tool/js/a.js'] };
	const payload = { projectInfo, resolvedDeps: new Map([['npm:clean', dep]]), cveMatches: [], retireMatches: [{ source: 'retire', cve: { id: 'CVE-2099-10005', severity: 'MEDIUM' }, dep: js }], certFindings: [{ path: 'tool/ca.pem', kind: 'certificate' }, { path: 'elsewhere/ca.pem', kind: 'certificate' }] };
	const doc = buildFindings(payload);
	assert.deepEqual(doc.descriptors.map(d => d.path), ['tool/package-lock.json']);
	const { core } = report([doc]);
	assert.deepEqual(core.targets.map(t => [t.name, t.fileFindings?.javascript || 0, t.inventory?.certificates || 0]).sort(), [['Unassigned components', 0, 1], ['tool/package-lock.json', 1, 1]]);
});

test('a published file with a personal path is refused', () => {
	assert.deepEqual(personalPaths('run /home/alice/x and C:\\Users\\Bob\\y, /home/web_user stays'), ['/home/alice', 'C:\\Users\\Bob']);
});
