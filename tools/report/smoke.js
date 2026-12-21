'use strict';
// Browser smoke check of generated reports: every route once, console errors, CSP violations, network requests.
//   TMPDIR=/home/da9pings/vv-tmp node tools/report/smoke.js <report.html> [#/route …]
const { withChrome } = require('./cdp'); const path = require('node:path');
const [file, ...extra] = process.argv.slice(2);
const routes = extra.length ? extra : ['#/', '#/targets', '#/charts', '#/plan', '#/findings', '#/findings?group=component', '#/maintenance', '#/changes', '#/assessed', '#/annex', '#/annex/unmanaged', '#/annex/systems', '#/annex/context', '#/annex/eol', '#/appendix', '#/print'];
withChrome(async page => {
	await page.open('file://' + path.resolve(file));
	for (const r of routes) { await page.go(r); await page.sleep(150); const n = await page.eval('document.querySelectorAll("*").length'); console.log(r, 'nodes', n); }
	await page.go('#/findings'); await page.sleep(150);
	await page.eval('document.querySelector("#vv-rows tr.row") && document.querySelector("#vv-rows tr.row").click()'); await page.sleep(400);
	console.log('drawer', await page.eval('(document.querySelector("#vv-drawer")||{}).innerText ? document.querySelector("#vv-drawer").innerText.length : -1'));
	const csp = await page.eval('window.__vvViolations || []');
	const net = page.requests.filter(u => !u.startsWith('file:') && !u.startsWith('data:') && !u.startsWith('about:') && !u.startsWith('blob:'));
	console.log('errors', page.consoleErrors.length, page.consoleErrors.slice(0, 5), 'csp', csp.length, csp.slice(0, 3), 'network', net.length);
	process.exitCode = page.consoleErrors.length + csp.length + net.length ? 1 : 0;
}).catch(e => { console.error(e); process.exit(1); });
