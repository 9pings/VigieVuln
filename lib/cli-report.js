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
                               [--baseline <findings.json>] [--fleet <fleet.html>]

templates list      list the templates that can be named, valid or not, with their fingerprint
templates validate  report the errors and warnings of a template; exit 0 if valid, 1 otherwise
templates init      copy the default template into a new directory, to start from
render              render the HTML report of one or several findings documents again, without
                    scanning: another language, another brand, or a portfolio of scans`;

function readFindings(file) {
	const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
	if (doc?.schema !== 'fad-findings/1') throw new Error(`${file}: not a findings document (fad-findings/1)`);
	return doc;
}

function buildProgram(io, setCode) {
	const { out, err } = io;
	const templates = () => require('./reports/templates');
	const options = require('./reports/html/options');
	// One command tree, so that every help names the whole command ("vigievuln report render …").
	const program = new Command('vigievuln report').usage('<templates|render> …').helpCommand(false);
	const tpl = program.command('templates').description('list, validate or create report templates');
	tpl.command('list').description('list the templates that can be named, valid or not, with their fingerprint')
		.action(() => {
			for (const t of templates().listTemplates()) out(`${t.valid ? 'valid  ' : 'INVALID'}  ${t.name.padEnd(24)} ${t.origin.padEnd(8)} ${t.fingerprint || '—'}  ${t.dir}`);
			setCode(0);
		});
	tpl.command('validate').description('report the errors and warnings of a template; exit 0 if valid, 1 otherwise').argument('<template>', 'a directory with template.json, or the name of a template')
		.option('--report-var <key=value>', 'template variable (repeatable)', options.collect, [])
		.action((name, opts) => {
			let dir;
			try { dir = templates().resolveTemplate(name); } catch (e) { err(e.message); setCode(1); return; }
			const result = templates().loadTemplate(dir, options.parseVars(opts.reportVar), 'fr');
			for (const e of result.errors) out('error    ' + e);
			for (const w of result.warnings) out('warning  ' + w);
			out(result.ok ? `valid: template "${result.brand.templateName}", fingerprint ${result.brand.templateHash}` : `invalid: ${result.errors.length} ${result.errors.length === 1 ? 'error' : 'errors'}, the template is not applied`);
			setCode(result.ok ? 0 : 1);
		});
	tpl.command('init').description('copy the default template into a new directory, to start from').argument('<dir>', 'a new or empty directory')
		.action(target => {
			const dir = templates().initTemplate(target);
			out(`Template copied to ${dir}. Edit template.json, then: vigievuln report templates validate ${dir}`);
			setCode(0);
		});
	const render = program.command('render').description('render the HTML report of one or several findings documents again, without scanning')
		.argument('<findings...>', 'findings.json documents (fad-findings/1)').option('-o, --output <file>', 'HTML report to write', 'cve-report.html')
		.option('--lang <language>', 'default language of the report: en or fr', 'en').option('--title <text>', 'title of the report (default: the names of the documents)')
		.option('--baseline <file>', 'a previous findings.json: adds the changes since then (one document only)')
		.option('--fleet <file>', 'also write the fleet view of the systems among the documents');
	options.addReportOptions(render, { legacyFlag: null }); // a findings document has only the new renderer
	render.action((files, opts) => setCode(renderCommand(files, opts, io)));
	for (const command of [program, tpl, ...tpl.commands, render]) {
		command.showHelpAfterError().exitOverride().configureOutput({ writeOut: s => io.stdout.write(s), writeErr: s => io.stderr.write(s) });
	}
	return program;
}

function renderCommand(files, opts, { out, err }) {
	const options = require('./reports/html/options');
	if (!['en', 'fr'].includes(opts.lang)) { err('--lang must be en or fr'); return 2; }
	const settings = options.checkReportOptions(opts);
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
	const count = (n, one, many = one + 's') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
	// What the report counts, as its synthesis does (one vulnerability per CVE and source package of a system), and
	// what it sets aside: never the raw number of rows.
	const { lanes, F } = result.core;
	const counted = ['source', 'system'].filter(l => lanes[l].targets).map(l => count(lanes[l].findings, 'vulnerability', 'vulnerabilities') + (lanes.source.targets && lanes.system.targets ? ` (${l === 'source' ? 'source code' : 'images and systems'})` : ''));
	const aside = F.st.reduce((n, s) => n + (s === 2 ? 1 : 0), 0);
	out(`HTML report: ${opts.output} (${[count(docs.length, 'document'), ...(counted.length ? counted : ['0 vulnerabilities']), ...(aside ? [`${count(aside, 'occurrence')} not counted`] : []), count(result.core.targets.length, 'target')].join(', ')})`);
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

async function run(args, { stdout = process.stdout, stderr = process.stderr } = {}) {
	const out = text => stdout.write(text + '\n'), err = text => stderr.write(text + '\n');
	if (!args.length || (args.length === 1 && ['-h', '--help', 'help'].includes(args[0]))) { out(HELP); return 0; }
	let code = 0;
	const program = buildProgram({ out, err, stdout, stderr }, value => { code = value; });
	try { await program.parseAsync(args, { from: 'user' }); }
	catch (error) {
		// --help exits 0; a group named without its command shows its help as a usage error.
		if (['commander.helpDisplayed', 'commander.help', 'commander.version'].includes(error.code)) return error.exitCode === 0 ? 0 : 2;
		if (error.code?.startsWith?.('commander.')) return 2;
		throw error;
	}
	return code;
}

module.exports = { run, HELP };
