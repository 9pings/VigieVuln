#!/usr/bin/env node
// Extract exactly the tagged release; fail closed rather than publishing old history.
const fs = require('node:fs');

function releaseNotes(changelog, version, repository = null) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('Invalid release version');
  const lines = changelog.replace(/\r\n/g, '\n').split('\n');
  const heading = new RegExp(`^##\\s+\\[${version.replace(/\./g, '\\.')}\\](?:\\s|$)`);
  const matches = lines.flatMap((line, i) => heading.test(line) ? [i] : []);
  if (matches.length !== 1) throw new Error('Expected exactly one changelog section for the release');
  const start = matches[0];
  let end = start + 1;
  while (end < lines.length && !/^#{1,2}\s/.test(lines[end])) end++;
  const section = lines.slice(start + 1, end);
  // A section that opens with "### Summary" is published as that summary and links to the rest: a release page
  // whose files come after 90 KB of changes is not read (maintainer, 2026-12-24).
  const summaryAt = section.findIndex(line => /^###\s+Summary\s*$/.test(line));
  if (summaryAt >= 0) {
    let stop = summaryAt + 1;
    while (stop < section.length && !/^###\s/.test(section[stop])) stop++;
    const summary = section.slice(summaryAt + 1, stop).join('\n').trim();
    if (!summary) throw new Error('Release changelog summary is empty');
    if (!repository) return `${summary}\n`;
    const base = `${repository}/blob/${version}`;
    return `${summary}\n\nAll changes: [CHANGELOG.md](${base}/CHANGELOG.md#${anchor(lines[start])}) · Upgrading: [MIGRATION.md](${base}/docs/MIGRATION.md) · Downloads and checksums: below.\n`;
  }
  const notes = section.join('\n').trim();
  if (!notes) throw new Error('Release changelog section is empty');
  return `${notes}\n`;
}

// GitHub's anchor of a Markdown heading: lower case, punctuation removed, each space a hyphen.
function anchor(heading) {
  return heading.replace(/^#+\s*/, '').trim().toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
}

// The repository's web address from package.json (git+https://github.com/owner/name.git → https://github.com/owner/name).
function repositoryUrl(pkg) {
  const url = typeof pkg?.repository === 'string' ? pkg.repository : pkg?.repository?.url;
  const m = /^(?:git\+)?(https:\/\/github\.com\/[\w.-]+\/[\w.-]+?)(?:\.git)?$/.exec(url || '');
  return m ? m[1] : null;
}

if (require.main === module) {
  try {
    const [, , version, source, output] = process.argv;
    if (!version || !source || !output) throw new Error('Usage: release-notes.js <version> <changelog> <output>');
    const pkg = JSON.parse(fs.readFileSync(require('node:path').join(__dirname, '..', 'package.json'), 'utf8'));
    fs.writeFileSync(output, releaseNotes(fs.readFileSync(source, 'utf8'), version, repositoryUrl(pkg)));
  } catch (err) { console.error(err.message); process.exitCode = 1; }
}
module.exports = { releaseNotes, anchor, repositoryUrl };
