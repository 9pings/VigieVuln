'use strict';
/**
 * lib/reports/html/options.js — the report options shared by `scan`, `system scan` and `report render`:
 * template, template variables, publication URL, and the previous renderer for one minor version.
 *
 * Command line first, then the configuration file (config.json of the configuration directory: reportTemplate,
 * reportVars, reportUrl). A template that does not validate stops the report before the scan
 * starts: a branded report never goes out with half of its brand.
 */
const path = require('node:path');

function configValue(key) {
	try { return require('../../config').get(key); } catch { return undefined; }
}

/** "client=ACME" pairs (repeatable option) → { client: 'ACME' }. */
function parseVars(list) {
	const out = {};
	for (const item of [].concat(list || [])) {
		const m = /^([a-zA-Z][a-zA-Z0-9]{0,30})=(.*)$/s.exec(String(item));
		if (!m) throw new Error(`--report-var: expected key=value, got "${item}"`);
		out[m[1]] = m[2];
	}
	return out;
}
/** Commander collector for a repeatable option. */
const collect = (value, previous) => [...(previous || []), value];

function reportHtmlOptions(opts = {}) {
	const configVars = configValue('reportVars');
	const vars = { ...(configVars && typeof configVars === 'object' && !Array.isArray(configVars) ? configVars : {}), ...parseVars(opts.reportVar) };
	return {
		legacy: !!opts.reportHtmlLegacy,
		template: opts.reportTemplate || configValue('reportTemplate') || null,
		vars,
		reportUrl: opts.reportUrl || configValue('reportUrl') || null,
		lang: opts.lang === 'fr' ? 'fr' : 'en',
	};
}

/** Validate the template, the variables and the URL before the scan. Throws an Error with code VV_TEMPLATE_INVALID. */
function checkReportOptions(opts = {}) {
	const settings = reportHtmlOptions(opts);
	const { normalizeReportUrl } = require('./index');
	try { normalizeReportUrl(settings.reportUrl); } catch (error) { error.code = 'VV_TEMPLATE_INVALID'; throw error; }
	if (settings.legacy) return settings;
	const { loadTemplate, resolveTemplate } = require('../templates');
	const result = loadTemplate(resolveTemplate(settings.template), settings.vars, settings.lang);
	if (!result.ok) {
		const error = new Error('report template refused, no report written:\n  ' + result.errors.join('\n  '));
		error.code = 'VV_TEMPLATE_INVALID'; error.errors = result.errors;
		throw error;
	}
	settings.warnings = result.warnings;
	return settings;
}

/** Write the HTML report of a scan payload with the new renderer, or the previous one under --report-html-legacy. */
function writeHtml(payload, file, opts = {}) {
	const settings = reportHtmlOptions(opts);
	const fs = require('node:fs');
	fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
	if (settings.legacy) { fs.writeFileSync(file, require('../cve-report').generateHtmlReport(payload)); return file; }
	return require('./index').writeHtmlReport(payload, file, { lang: payload.locale || settings.lang, template: settings.template, vars: settings.vars, reportUrl: settings.reportUrl });
}

/** Declare the options on a commander command. */
function addReportOptions(command, { legacyFlag = '--report-html-legacy' } = {}) {
	command
		.option('--report-template <dir|name>', 'brand template of the HTML report: a directory with template.json, or a name (~/.config/vigie-vuln/templates/<name> on Linux, or bundled: default, atelier-exemple)')
		.option('--report-var <key=value>', 'value of a variable the report template declares (repeatable)', collect)
		.option('--report-url <url>', 'where the HTML report will be published (http/https): copied tickets, prompts and JSON then carry links to it');
	if (legacyFlag) command.option(legacyFlag, 'write the HTML report with the previous renderer (kept for one minor version)');
	return command;
}

module.exports = { reportHtmlOptions, checkReportOptions, writeHtml, addReportOptions, parseVars, collect };
