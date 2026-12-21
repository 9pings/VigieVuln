'use strict';
/**
 * lib/cli-report.js — `vigievuln report`: report templates, and a report rendered again from findings documents.
 *
 *   report templates list                     the templates that can be named, valid or not, with their fingerprint
 *   report templates validate <dir|name>      errors and warnings; exit 0 (valid) or 1
 *   report templates init <dir>               a copy of the default template to start from
 *   report render <findings.json…>            the HTML report of one or several findings documents, without scanning
 *                                             again: another language, another brand, or a portfolio of scans
 */
const fs = require('node:fs');
const path = require('node:path');
const { Command } = require('commander');

const HELP = `Usage: vigievuln report templates list
       vigievuln report templates validate <dir|name> [--report-var key=value…]
       vigievuln report templates init <dir>
       vigievuln report render <findings.json…> [-o cve-report.html] [--lang en|fr] [--title <text>]
                               [--report-template <dir|name>] [--report-var key=value…] [--report-url <url>]
                               [--baseline <findings.json>] [--fleet <fleet.html>]`;

function readFindings(file) {
	const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
	if (doc?.schema !== 'fad-findings/1') throw new Error(`${file}: not a findings document (fad-findings/1)`);
	return doc;
}

async function run(args, { stdout = process.stdout, stderr = process.stderr } = {}) {
	const out = text => stdout.write(text + '\n'), err = text => stderr.write(text + '\n');
	const [group, sub, ...rest] = args;
	if (!group || ['-h', '--help', 'help'].includes(group)) { out(HELP); return 0; }
	const templates = require('./reports/templates');
	const options = require('./reports/html/options');

	if (group === 'templates') {
		if (sub === 'list') {
			const list = templates.listTemplates();
			for (const t of list) out(`${t.valid ? 'valid  ' : 'INVALID'}  ${t.name.padEnd(24)} ${t.origin.padEnd(8)} ${t.fingerprint || '—'}  ${t.dir}`);
			return 0;
		}
		if (sub === 'validate') {
			const command = new Command('validate').argument('<template>').option('--report-var <key=value>', 'template variable (repeatable)', options.collect, []).exitOverride();
			command.parse(rest, { from: 'user' });
			let dir;
			try { dir = templates.resolveTemplate(command.args[0]); } catch (e) { err(e.message); return 1; }
			const result = templates.loadTemplate(dir, options.parseVars(command.opts().reportVar), 'fr');
			for (const e of result.errors) out('error    ' + e);
			for (const w of result.warnings) out('warning  ' + w);
			out(result.ok ? `valid: template "${result.brand.templateName}", fingerprint ${result.brand.templateHash}` : `invalid: ${result.errors.length} error(s), the template is not applied`);
			return result.ok ? 0 : 1;
		}
		if (sub === 'init') {
			if (!rest[0]) { err('report templates init <dir>'); return 2; }
			const dir = templates.initTemplate(rest[0]);
			out(`Template copied to ${dir}. Edit template.json, then: vigievuln report templates validate ${dir}`);
			return 0;
		}
		err(HELP); return 2;
	}

	if (group === 'render') {
		const command = new Command('render').argument('<findings...>').option('-o, --output <file>', 'HTML report to write', 'cve-report.html')
			.option('--lang <language>', 'default language of the report: en or fr', 'en').option('--title <text>', 'title of the report')
			.option('--baseline <file>', 'a previous findings.json: adds the changes since then (one document only)')
			.option('--fleet <file>', 'also write the fleet view of the systems among the documents');
		options.addReportOptions(command);
		command.exitOverride();
		command.parse([sub, ...rest].filter(x => x !== undefined), { from: 'user' });
		const opts = command.opts();
		if (!['en', 'fr'].includes(opts.lang)) { err('--lang must be en or fr'); return 2; }
		const settings = options.checkReportOptions(opts);
		const files = command.args;
		const docs = files.map(readFindings);
		const extras = docs.map(() => ({}));
		if (opts.baseline) {
			if (docs.length !== 1) { err('--baseline compares one document'); return 2; }
			extras[0].delta = require('./reports/model/extras').deltaSections(readFindings(opts.baseline), docs[0]);
		}
		const { renderHtml } = require('./reports/html');
		const labels = docs.map((d, i) => d.project?.name || path.basename(path.dirname(path.resolve(files[i]))) || 'scan ' + (i + 1));
		const result = renderHtml(docs, { lang: opts.lang, template: settings.template, vars: settings.vars, reportUrl: settings.reportUrl, title: opts.title || null,
			reportFile: path.basename(opts.output), extras, labels: docs.length > 1 ? labels : undefined, prefixes: docs.length > 1 ? labels.map(l => l + ' · ') : undefined });
		fs.mkdirSync(path.dirname(path.resolve(opts.output)), { recursive: true });
		fs.writeFileSync(opts.output, result.html);
		out(`HTML report: ${opts.output} (${docs.length} document(s), ${result.core.F.n} occurrence(s), ${result.core.targets.length} target(s))`);
		if (opts.fleet) {
			const systems = docs.map((d, i) => [d, labels[i]]).filter(([d]) => (d.artifacts || []).length);
			if (systems.length < 2) { err('--fleet: the fleet view needs at least two system documents'); return 2; }
			const fleetLib = require('./reports/fleet');
			const fleet = fleetLib.fleetFromDocs(systems.map(([d]) => d), { names: systems.map(([, l]) => l), title: opts.title || 'fleet' });
			fs.writeFileSync(opts.fleet, fleetLib.fleetPage(fleet, { lang: opts.lang, template: settings.template, vars: settings.vars }).html);
			out(`Fleet view: ${opts.fleet} (${systems.length} systems)`);
		}
		return 0;
	}
	err(HELP);
	return 2;
}

module.exports = { run, HELP };
