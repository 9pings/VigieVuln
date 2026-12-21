'use strict';
// Size and speed of the HTML report on synthetic documents (test/helpers/report-stress.js).
//   TMPDIR=/home/da9pings/vv-tmp node tools/report/budgets.js [--browser] [1000 10000 50000]
// Node: build time and sizes. --browser: headless Chrome, DOMContentLoaded, script start, findings view,
// full filter, DOM nodes, CSP violations and network requests.
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { renderHtml } = require('../../lib/reports/html');
const { syntheticDoc } = require('../../test/helpers/report-stress');
const args = process.argv.slice(2), browser = args.includes('--browser');
const counts = args.filter(a => /^\d+$/.test(a)).map(Number);
(async () => {
	const dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'vv-budgets-'));
	const rows = [];
	for (const n of counts.length ? counts : [1000, 10000, 50000]) {
		const doc = syntheticDoc(n), started = process.hrtime.bigint();
		const r = renderHtml([doc], { lang: 'fr' });
		const row = { occurrences: n, buildMs: Number((process.hrtime.bigint() - started) / 1000000n), htmlBytes: r.sizes.html, scriptBytes: r.sizes.script, cssBytes: r.sizes.css,
			modelBytes: r.sizes.model, detailsEmbedded: r.sizes.detailsEmbedded, targets: r.sizes.targets };
		const file = path.join(dir, `report-${n}.html`); fs.writeFileSync(file, r.html);
		if (browser) await require('./cdp').withChrome(async page => {
			await page.open('file://' + file);
			Object.assign(row, await page.eval(`(() => { const n = performance.getEntriesByType('navigation')[0]; return { dclMs: Math.round(n.domContentLoadedEventEnd), bootMs: window.__vvPerf && window.__vvPerf.boot }; })()`));
			await page.go('#/findings'); await page.sleep(300);
			row.findingsRenderMs = await page.eval('window.__vvPerf.lastRender'); row.filterMs = await page.eval('window.__vvPerf.filter');
			row.findingsNodes = await page.eval('document.getElementsByTagName("*").length');
			row.csp = (await page.eval('window.__vvViolations || []')).length; row.errors = page.consoleErrors.length;
			row.network = page.requests.filter(u => !/^(file|data|about|blob):/.test(u)).length;
		});
		rows.push(row); console.log(JSON.stringify(row));
	}
	fs.rmSync(dir, { recursive: true, force: true });
})().catch(e => { console.error(e); process.exit(1); });
