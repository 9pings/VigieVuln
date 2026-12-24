'use strict';
/**
 * What a verification means for the run's exit code. The report is always written: age and silent
 * sources never cancel a scan. Exit 2 when nothing at all could be checked (an automaton must not read
 * a success on no information), and, under --fail-on-incomplete or the strict strategy, when the report
 * is partial for a capability asked for; under --fail-on kev, when the exploitation of a CVE found could
 * not be checked.
 */
const CAPABILITIES = ['inventory', 'advisories', 'recipes', 'sources'];
// The capabilities a gap of the verification concerns.
function capabilitiesOf(group) {
	if (group.unit === 'package' || group.unit === 'cve') return ['advisories', 'sources'];
	if (group.cause === 'unreadable') return ['inventory'];
	return ['advisories', 'sources', 'recipes'];
}
/** --fail-on-incomplete [list] → the capabilities, or throws on an unknown one; [] when not given. */
function requiredCapabilities(value) {
	// An empty value (an unset CI variable: --fail-on-incomplete "$CAPS") is refused, never read as "no requirement".
	if (typeof value === 'string' && !value.trim()) throw new Error(`--fail-on-incomplete is empty (an unset variable?): give ${CAPABILITIES.join(', ')} (comma-separated), nothing for all, or leave the option out`);
	if (!value) return [];
	const raw = value === true ? 'inventory,advisories,sources' : String(value);
	const list = [...new Set(raw.split(',').map(x => x.trim()).filter(Boolean))];
	if (!list.length || list.some(x => !CAPABILITIES.includes(x))) throw new Error(`invalid --fail-on-incomplete capabilities: ${raw}`);
	return list;
}
/**
 * → {partial, nothingChecked, exit2, reasons: [why exit 2]}
 *   required   --fail-on-incomplete capabilities ([] for none); the strict strategy requires all
 *   failOn     the --fail-on levels ('kev' among them)
 */
function outcome(verification, { required = [], failOn = '' } = {}) {
	const v = verification;
	if (!v) return { partial: false, nothingChecked: false, exit2: false, reasons: [] };
	const partial = v.state === 'partial', reasons = [];
	const asked = new Set(v.policy?.failOnPartial && !required.length ? CAPABILITIES : required);
	if (v.nothingChecked) reasons.push('nothing-checked');
	if (partial && asked.size && (v.unverified || []).some(g => capabilitiesOf(g).some(c => asked.has(c)))) reasons.push('partial');
	const levels = String(failOn || '').split(',').map(s => s.trim().toLowerCase());
	if (levels.includes('kev') && (v.unverified || []).some(g => g.aspect === 'exploitation')) reasons.push('kev-not-checked');
	return { partial, nothingChecked: !!v.nothingChecked, exit2: reasons.length > 0, reasons };
}
/** One line saying why the exit code is 2, in the run's language. */
function exitLine(result, lang = 'en') {
	const fr = lang === 'fr';
	const say = { 'nothing-checked': fr ? 'aucun paquet n\u2019a pu être vérifié' : 'no package could be checked',
		partial: fr ? 'vérification partielle (--fail-on-incomplete, ou stratégie strict)' : 'partly checked (--fail-on-incomplete, or the strict strategy)',
		'kev-not-checked': fr ? '--fail-on kev : l\u2019exploitation n\u2019a pas pu être vérifiée' : '--fail-on kev: the exploitation could not be checked' };
	return `${fr ? 'Code de sortie 2\u00a0' : 'Exit code 2'}: ${result.reasons.map(r => say[r] || r).join(fr ? ' ; ' : '; ')}.`;
}
module.exports = { outcome, exitLine, requiredCapabilities, capabilitiesOf, CAPABILITIES };
