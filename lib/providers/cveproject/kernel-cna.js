'use strict';

// What the Linux kernel CNA's own CVE record states about one upstream kernel release (kernel.org assigns the
// kernel's CVE and writes its record with its tool bippy, from the "dyad" of each vulnerable window: the
// release and commit that introduced the flaw, the release and commit that fixed it, one window per branch).
//
// The record has two affected entries for vendor "Linux", product "Linux":
// - the git product (defaultStatus "unaffected"): one `git` statement per window, from the introducing commit
//   to the fixing one (no upper bound when the window is not fixed), plus `semver` ranges for the windows that
//   started in a stable branch: "6.1.160 lessThan 6.1.193" (the flaw came into 6.1.y with 6.1.160 and left with
//   6.1.193), "5.15.145 lessThan 5.16" (came into 5.15.y with 5.15.145, never fixed there);
// - the version product: when a mainline release was affected (defaultStatus "affected"), the first affected
//   release ("6.2"), "0 lessThan 6.2" unaffected, and per branch the release that fixed it ("6.1.193
//   lessThanOrEqual 6.1.*" unaffected, "7.4-rc1 lessThanOrEqual *" for the mainline fix); otherwise
//   (defaultStatus "unaffected") the affected ranges of each branch.
// Git commits are not version-comparable. The release statements say the same thing in versions, as long as each
// git window has its counterpart among them. Some records lose one: a window introduced and fixed within the
// same release (a git range, no release statement), or a branch fixed then reintroduced without a fix
// (CVE-2025-40039: 6.1.y vulnerable again from 6.1.71, no release statement says so, "0 lessThan 6.3"
// unaffected reads as if 6.1.y never was). A record is read only when its git windows are all accounted for:
// as many fixing releases as closed windows, as many unfixed release ranges as open windows, as many
// introduction points as distinct introducing commits. Otherwise it decides nothing.
//
// Checked on 2026-12-15 against the kernel CNA's dyad files (vulns.git, cve/published/<year>/<id>.dyad) for
// 331 records and 9 releases from 4.19.300 to 6.18.40: the 1,422 cases read as not affected are outside every
// window of the dyad, the 1,280 read as affected are inside one; the 277 left undecided split 28 inside,
// 249 outside.

const KERNEL_CNA = '416baaa9-dc9f-4396-8d5f-8c081fb06d67';
// The first commit of the kernel's git history: the "introducing commit" of a flaw present from the start.
const FIRST_COMMIT = '1da177e4c3f41524e886b7f1b8a0c1fc7321cac2';

const lower = text => String(text ?? '').toLowerCase();
const isGit = statement => lower(statement?.versionType) === 'git';
const bounded = statement => statement.lessThan != null || statement.lessThanOrEqual != null;
// "5.15.145 lessThan 5.16": the rest of the 5.15 branch, the form of a window left unfixed in a stable branch.
function restOfBranch(statement) {
  const m = /^(\d+)\.(\d+)\.\d+$/.exec(String(statement.version));
  return !!m && statement.lessThanOrEqual == null && statement.lessThan === `${m[1]}.${Number(m[2]) + 1}`;
}

/** The release statements of the record cover every git window it lists. */
function windowsAccounted(statements, defaultStatus) {
  const git = statements.filter(isGit), release = statements.filter(s => !isGit(s));
  const closed = git.filter(bounded).length, open = git.length - closed;
  const status = s => lower(s.status);
  const openRanges = release.filter(s => status(s) === 'affected' && restOfBranch(s)).length;
  const introductions = new Set(git.map(s => s.version).filter(v => v !== FIRST_COMMIT)).size;
  const introduced = release.filter(s => status(s) === 'affected' && s.version !== '0' && (!bounded(s) || s.lessThan != null)).length;
  if (introductions > introduced) return false;
  if (defaultStatus === 'affected') {
    const fixes = release.filter(s => status(s) === 'unaffected' && s.version !== '0').length;
    const mainlineOpen = !release.some(s => status(s) === 'unaffected' && s.lessThanOrEqual === '*');
    return closed === fixes && open <= openRanges + (mainlineOpen ? 1 : 0);
  }
  if (defaultStatus === 'unaffected') {
    const windows = release.filter(s => status(s) === 'affected' && s.lessThan != null && !restOfBranch(s)).length;
    return closed === windows && open <= openRanges;
  }
  return false;
}

const compact = s => Object.fromEntries(['version', 'lessThan', 'lessThanOrEqual', 'status', 'versionType'].filter(k => s[k] != null).map(k => [k, s[k]]));

/**
 * The kernel CNA's verdict for an upstream kernel release ("6.1.153"): `false` only when the record decides
 * clearly that this release is outside every affected window (an "unaffected" statement or the version product's
 * default covers it, no "affected" statement does, and every git window is accounted for); `true` when a
 * statement or the default status states it affected; `null` otherwise, and for any record that is not the
 * kernel CNA's.
 */
function kernelRecordVerdict(document, upstreamVersion) {
  const cna = document?.containers?.cna;
  if (document?.cveMetadata?.state !== 'PUBLISHED' || cna?.providerMetadata?.orgId !== KERNEL_CNA ||
      document.cveMetadata.assignerOrgId !== KERNEL_CNA) return { verdict: null, reason: 'not a record of the Linux kernel CNA' };
  if (!/^\d+\.\d+(?:\.\d+)?$/.test(String(upstreamVersion))) return { verdict: null, reason: 'not a kernel release version' };
  const entries = (Array.isArray(cna.affected) ? cna.affected : []).filter(a => lower(a?.vendor) === 'linux' && lower(a?.product) === 'linux');
  if (!entries.length) return { verdict: null, reason: 'no affected entry for the Linux kernel' };
  const { statementMembership } = require('../../advisories/product-records');
  const release = String(upstreamVersion).split('.').map(Number);
  const statements = entries.flatMap(e => Array.isArray(e.versions) ? e.versions.filter(s => s && typeof s === 'object') : []);
  const affected = [], unaffected = [];
  for (const statement of statements) {
    if (isGit(statement)) continue;
    // The mainline release that carries the fix ("7.4-rc1 lessThanOrEqual *"): a release number like the others.
    const type = lower(statement.versionType);
    const readable = type === 'original_commit_for_fix' ? { ...statement, versionType: 'semver' } : statement;
    if (!['', 'semver', 'original_commit_for_fix'].includes(type)) return { verdict: null, reason: 'a version statement of the record cannot be evaluated' };
    const member = statementMembership(release, readable);
    if (member === null || typeof member === 'object') return { verdict: null, reason: 'a version statement of the record cannot be evaluated' };
    if (!member) continue;
    if (lower(statement.status) === 'affected') affected.push(statement);
    else if (lower(statement.status) === 'unaffected') unaffected.push(statement);
    else return { verdict: null, reason: 'a version statement of the record has an unknown status' };
  }
  const updated = cna.providerMetadata?.dateUpdated || document.cveMetadata.dateUpdated || null;
  if (affected.length) return { verdict: true, statements: affected.map(compact), recordUpdated: updated };
  const versionProducts = entries.filter(e => !(e.versions || []).some(isGit));
  const defaultStatus = versionProducts.length === 1 ? versionProducts[0].defaultStatus : null;
  if (!unaffected.length && defaultStatus !== 'unaffected')
    return defaultStatus === 'affected' ? { verdict: true, byDefaultStatus: true, statements: [], recordUpdated: updated }
      : { verdict: null, reason: 'no statement of the record covers this release and its default status is unknown' };
  if (!windowsAccounted(statements, defaultStatus))
    return { verdict: null, reason: 'the record lists vulnerable git windows that its release statements do not all state' };
  // A release at or after a fix, in a record with a window still open somewhere: the open window may be a
  // reintroduction in this very branch, which no release statement places.
  if (unaffected.some(s => s.version !== '0') && statements.some(s => isGit(s) && !bounded(s)))
    return { verdict: null, reason: 'the record lists an unfixed git window that its release statements may not place' };
  // The affected ranges of the installed release's branch, as the record states them: what the reader checks.
  const branch = release.slice(0, 2).join('.');
  const ranges = statements.filter(s => !isGit(s) && lower(s.status) === 'affected' && s.lessThan != null &&
    [s.version, s.lessThan].some(v => String(v).split('.').slice(0, 2).join('.') === branch));
  return { verdict: false, statements: unaffected.map(compact), branchRanges: ranges.map(compact),
    ...(unaffected.length ? {} : { byDefaultStatus: true }), recordUpdated: updated };
}

module.exports = { KERNEL_CNA, kernelRecordVerdict };
