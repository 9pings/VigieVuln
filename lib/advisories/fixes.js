'use strict';

const union = (a, b) => [...new Set([...(a || []), ...(b || [])])];

// Several sources describe one vulnerability. An advisory that names a fixed version is believed: another source that
// names none takes nothing away. When they name different versions (one per maintained branch, or a first fix that was
// incomplete), the lowest one that no source still calls affected and that every evaluated source confirms is taken;
// failing that, the highest, which satisfies each of them. All the versions named stay in _fixCandidates.
function mergeAdvisoryFixes(left, right, dep) {
  const candidates = union(union(left._fixCandidates, right._fixCandidates), [left.fixVersion, right.fixVersion].filter(value => typeof value === 'string' && value));
  const affects = [...new Set([...(left._affects || []), ...(right._affects || [])])], through = union(left.affectedThrough, right.affectedThrough);
  const { evidenceVerdict, comparatorFor } = require('../findings/published-releases');
  const compare = comparatorFor(dep?.ecosystem || 'maven');
  const ranked = candidates.map(version => ({ version, states: affects.map(e => evidenceVerdict(e, version)) }))
    .filter(c => !c.states.includes(true)).sort((a, b) => compare(a.version, b.version) || 0);
  // A source that names a fix without ranges to evaluate can only be satisfied by the highest version.
  const unproven = [left, right].some(side => side._fixUnproven || side.fixVersion && !side._affects?.length);
  const chosen = candidates.length > 1 && !unproven && ranked.find(c => c.states.length && c.states.every(s => s === false)) || ranked.at(-1);
  const fixVersion = chosen?.version || null;
  const result = { fixVersion, fixEvidence: undefined, branchFix: undefined, fixConflict: undefined, _fixCandidates: candidates, ...(unproven ? { _fixUnproven: true } : {}),
    fixEvaluation: fixVersion ? 'verified' : left.fixEvaluation || right.fixEvaluation, ...(affects.length ? { _affects: affects } : {}), ...(through.length ? { affectedThrough: through } : {}) };
  const evidence = [left, right].find(c => fixVersion && c.fixVersion === fixVersion && c.fixEvidence)?.fixEvidence;
  if (evidence) result.fixEvidence = evidence;
  if (candidates.length > 1) result.fixConflict = 'inconsistent-advisory-targets';
  const branchFix = require('../codecs/maven/version').stricterBranchFix(left.branchFix, right.branchFix);
  if (branchFix && (!branchFix.fixed || branchFix.fixed === fixVersion)) result.branchFix = branchFix;
  return result;
}

module.exports = { mergeAdvisoryFixes };
