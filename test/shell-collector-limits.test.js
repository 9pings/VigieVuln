'use strict';
// scripts/vigievuln-collect.sh, run on synthetic host roots only (VIGIEVULN_COLLECT_ROOT):
// - the project search stops at --max-depth: what lies below is said (stderr and a note in
//   vigievuln-collect.txt), never dropped without a trace;
// - a runtime version file of a parent directory that is a symbolic link is not followed
//   (run as root with -p, /home/u/.nvmrc -> /etc/shadow must not land in the archive).
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {spawnSync} = require('node:child_process');

const script = path.resolve(__dirname, '..', 'scripts', 'vigievuln-collect.sh');
function put(root, rel, body) { const f = path.join(root, rel); fs.mkdirSync(path.dirname(f), {recursive: true}); fs.writeFileSync(f, body); }
function host(t) {
	const d = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-collect-limits-'));
	t.after(() => fs.rmSync(d, {recursive: true, force: true}));
	const root = path.join(d, 'host');
	put(root, 'etc/os-release', 'ID=debian\nVERSION_ID="12"\n');
	put(root, 'var/lib/dpkg/status', 'Package: libc6\nStatus: install ok installed\nVersion: 2.36-9\nArchitecture: amd64\n\n');
	return {d, root};
}
const run = (root, args) => spawnSync('sh', [script, ...args], {encoding: 'utf8', env: {PATH: process.env.PATH, HOME: os.tmpdir(), TMPDIR: os.tmpdir(), LC_ALL: 'C', VIGIEVULN_COLLECT_ROOT: root}});

test('project files below --max-depth are said, in the manifest and on stderr', t => {
	const {d, root} = host(t);
	put(root, 'srv/app/package.json', '{"name":"top"}');
	put(root, 'srv/app/a/b/c/d/e/f/g/h/package.json', '{"name":"too-deep"}');
	const out = path.join(d, 'tree');
	const r = run(root, ['-d', out, '-p', '/srv/app']);
	assert.equal(r.status, 0, r.stderr);
	const manifest = fs.readFileSync(path.join(out, 'vigievuln-collect.txt'), 'utf8');
	assert.equal(fs.existsSync(path.join(out, 'srv/app/a/b/c/d/e/f/g/h/package.json')), false);
	assert.match(manifest, /^note: .*\/srv\/app.*--max-depth/m, manifest);
	assert.match(r.stderr, /--max-depth/);
	const shallow = path.join(d, 'shallow');
	put(root, 'srv/small/package.json', '{"name":"small"}');
	const quiet = run(root, ['-d', shallow, '-p', '/srv/small']);
	assert.doesNotMatch(fs.readFileSync(path.join(shallow, 'vigievuln-collect.txt'), 'utf8'), /--max-depth/, 'nothing below the depth: no note');
	assert.doesNotMatch(quiet.stderr, /--max-depth/);
});

test('R7: deep directories without manifests (a Java source tree) are not a limit; only manifests below the depth count', t => {
	const {d, root} = host(t);
	put(root, 'srv/api/pom.xml', '<project/>');
	put(root, 'srv/api/services/api/src/main/java/com/acme/shop/api/Main.java', 'class Main {}');
	put(root, 'srv/api/services/api/src/main/java/com/acme/shop/api/web/deeper/Other.java', 'class Other {}');
	const out = path.join(d, 'tree');
	const r = run(root, ['-d', out, '-p', '/srv/api']);
	assert.equal(r.status, 0, r.stderr);
	assert.doesNotMatch(fs.readFileSync(path.join(out, 'vigievuln-collect.txt'), 'utf8'), /--max-depth/, 'source directories are not manifests');
	assert.doesNotMatch(r.stderr, /--max-depth/);
	put(root, 'srv/api/services/api/src/main/java/com/acme/shop/api/web/pom.xml', '<project/>');
	put(root, 'srv/api/services/api/src/main/java/com/acme/shop/api/web/deeper/package.json', '{}');
	const again = path.join(d, 'again');
	const r2 = run(root, ['-d', again, '-p', '/srv/api']);
	assert.equal(r2.status, 0, r2.stderr);
	assert.match(fs.readFileSync(path.join(again, 'vigievuln-collect.txt'), 'utf8'), /^note: project search under \/srv\/api stopped at --max-depth \d+: 2 project files below it were not collected/m);
});

test('a runtime version file of a parent directory that is a symbolic link is not followed', t => {
	const {d, root} = host(t);
	put(root, 'etc/shadow', 'root:$6$secret:1:0:99999:7:::\n');
	put(root, 'home/u/app/package.json', '{"name":"app"}');
	fs.symlinkSync('/etc/shadow', path.join(root, 'home/u/.nvmrc'));
	fs.symlinkSync('../../etc/shadow', path.join(root, 'home/.ruby-version'));
	put(root, '.node-version', '20\n');
	const out = path.join(d, 'tree');
	const r = run(root, ['-d', out, '-p', '/home/u/app']);
	assert.equal(r.status, 0, r.stderr);
	assert.equal(fs.existsSync(path.join(out, 'home/u/.nvmrc')), false, 'a linked .nvmrc was copied');
	assert.equal(fs.existsSync(path.join(out, 'home/.ruby-version')), false, 'a linked .ruby-version was copied');
	assert.equal(fs.readFileSync(path.join(out, '.node-version'), 'utf8'), '20\n', 'a regular parent file is still copied');
	const all = spawnSync('grep', ['-r', 'secret', out], {encoding: 'utf8'});
	assert.equal(all.stdout, '', all.stdout);
});
