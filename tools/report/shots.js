'use strict';
// Screenshots of a generated report: node tools/report/shots.js <report.html> <outdir> [route=name …] [--dark] [--width 1560 --height 900]
const { withChrome } = require('./cdp'); const path = require('node:path'); const fs = require('node:fs');
const args = process.argv.slice(2), file = args[0], out = args[1];
const dark = args.includes('--dark'), wi = args.indexOf('--width'), hi = args.indexOf('--height');
const width = wi > 0 ? Number(args[wi + 1]) : 1560, height = hi > 0 ? Number(args[hi + 1]) : 900;
const pairs = args.slice(2).filter(a => a.includes('=') && !a.startsWith('--'));
fs.mkdirSync(out, { recursive: true });
withChrome(async page => {
	await page.open('file://' + path.resolve(file));
	if (dark) await page.eval('document.documentElement.setAttribute("data-theme","dark")');
	for (const pair of pairs) {
		const [route, name] = pair.split('=');
		await page.go(route); await page.sleep(300);
		if (route.includes('drawer')) { await page.go('#/findings'); await page.sleep(200); await page.eval('document.querySelector("#vv-rows tr.row").click()'); await page.sleep(500); }
		if (dark) await page.eval('document.documentElement.setAttribute("data-theme","dark")');
		await page.sleep(100);
		await page.shot(path.join(out, name + '.png'));
	}
}, { width, height }).catch(e => { console.error(e); process.exit(1); });
