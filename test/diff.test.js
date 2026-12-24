const { test } = require("node:test");
const assert = require("node:assert");

const { diffFindings, summarizeDiff, findingKey, newProductionCveCount } = require("../lib/findings/diff");

function cve(id, coord, version, extra = {}) {
	return { id, severity: extra.severity || "HIGH", suppressed: !!extra.suppressed, cpeFiltered: !!extra.cpeFiltered, dep: { ecosystem: extra.ecosystem || "maven", coord, version } };
}
function doc(cveArr, extra = {}) {
	return { cve: cveArr, eol: extra.eol || [], obsolete: [], outdated: extra.outdated || [], licenses: [] };
}

test("findingKey is stable on id + ecosystem + coord + version", () => {
	const k1 = findingKey(cve("CVE-1", "g:a", "1.0.0"));
	const k2 = findingKey(cve("CVE-1", "g:a", "1.0.0", { severity: "LOW" }));
	assert.strictEqual(k1, k2, "severity does not affect identity");
	assert.notStrictEqual(k1, findingKey(cve("CVE-1", "g:a", "2.0.0")), "version changes identity");
});

test('diff CLI exposes previous and current unassessed findings', t => {
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-diff-console-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const gap={warnings:[{type:'source-unavailable',message:'fixture unavailable'}]};
 const before={...doc([cve('CVE-2024-11111','g:a','1')]),...gap},after={...doc([cve('CVE-2024-22222','g:b','1')]),...gap};
 const base=path.join(dir,'base.json'),current=path.join(dir,'current.json');fs.writeFileSync(base,JSON.stringify(before));fs.writeFileSync(current,JSON.stringify(after));
 const result=spawnSync(process.execPath,[path.resolve(__dirname,'../vigievuln.js'),'diff',base,current],{encoding:'utf8',env:{...process.env,NO_COLOR:'1'}});
 assert.strictEqual(result.status,0,result.stderr);assert.match(result.stdout,/\(baseline: 1, current audit: 1\)/);
});

test("diffFindings classifies added / removed / unchanged CVEs", () => {
	const base = doc([cve("CVE-1", "g:a", "1.0.0"), cve("CVE-2", "g:b", "2.0.0")]);
	const cur = doc([cve("CVE-1", "g:a", "1.0.0"), cve("CVE-3", "g:c", "3.0.0")]);
	const d = diffFindings(base, cur);
	assert.deepStrictEqual(d.cve.added.map(f => f.id), ["CVE-3"]);
	assert.deepStrictEqual(d.cve.removed.map(f => f.id), ["CVE-2"]);
	assert.deepStrictEqual(d.cve.unchanged.map(f => f.id), ["CVE-1"]);
});

test("a version bump shows the old finding removed and the new one added", () => {
	const base = doc([cve("CVE-9", "g:a", "1.0.0")]);
	const cur = doc([cve("CVE-9", "g:a", "1.0.1")]);
	const d = diffFindings(base, cur);
	assert.strictEqual(d.cve.added.length, 1);
	assert.strictEqual(d.cve.removed.length, 1);
});

test("diffFindings diffs EOL and outdated categories by dep identity", () => {
	const base = { cve: [], eol: [{ product: "java", dep: { ecosystem: "maven", coord: "g:a", version: "8" } }], obsolete: [], outdated: [], licenses: [] };
	const cur = { cve: [], eol: [], obsolete: [], outdated: [{ latest: "2.0", dep: { ecosystem: "npm", coord: "left-pad", version: "1.0" } }], licenses: [] };
	const d = diffFindings(base, cur);
	assert.strictEqual(d.eol.removed.length, 1);
	assert.strictEqual(d.outdated.added.length, 1);
});

test("summarizeDiff counts; new production CVEs exclude suppressed and cpe-filtered", () => {
	const base = doc([]);
	const cur = doc([
		cve("CVE-A", "g:a", "1.0.0", { severity: "CRITICAL" }),
		cve("CVE-B", "g:b", "1.0.0", { suppressed: true }),
		cve("CVE-C", "g:c", "1.0.0", { cpeFiltered: true }),
	]);
	const d = diffFindings(base, cur);
	assert.strictEqual(newProductionCveCount(d), 1, "only CVE-A is a new production finding");
	const s = summarizeDiff(d);
	assert.strictEqual(s.cve.added, 3);
	assert.strictEqual(s.cve.addedProduction, 1);
	assert.strictEqual(s.cve.addedBySeverity.CRITICAL, 1);
});

test("diffFindings tolerates a baseline document missing a category", () => {
	const base = { cve: [cve("CVE-1", "g:a", "1.0.0")] }; // no eol/outdated keys
	const cur = doc([cve("CVE-1", "g:a", "1.0.0")]);
	const d = diffFindings(base, cur);
	assert.strictEqual(d.cve.unchanged.length, 1);
	assert.strictEqual(d.eol.added.length, 0);
});

const { eolKey } = require("../lib/findings/diff");

test("eol identity includes status: unsupported → eol on the same dep is a CHANGE, legacy docs default to eol", () => {
	const dep = { ecosystem: "composer", coord: "symfony/framework-bundle", version: "5.4.45" };
	const base = doc([], { eol: [{ product: "Symfony", status: "unsupported", dep }] });
	const cur = doc([], { eol: [{ product: "Symfony", status: "eol", dep }] });
	const d = diffFindings(base, cur);
	assert.strictEqual(d.eol.added.length, 1);
	assert.strictEqual(d.eol.removed.length, 1);
	assert.strictEqual(d.eol.unchanged.length, 0);
	assert.strictEqual(eolKey({ dep }), eolKey({ status: "eol", dep }), "a pre-status baseline entry equals a status:eol entry");
});

test("physical Composer copies have distinct diff identities", () => {
	const first = { ...cve("CVE-1", "vendor/lib", "1.0", { ecosystem: "composer" }), findingId: "fad-cve-first" };
	const second = { ...first, findingId: "fad-cve-second" };
	const d = diffFindings(doc([first]), doc([first, second]));
	assert.deepStrictEqual(d.cve.added.map(f => f.findingId), ["fad-cve-second"]);
	assert.strictEqual(d.cve.unchanged.length, 1);
});

test("missing advisory coverage marks an absent application finding unassessed, not resolved", () => {
	const old = { ...cve("CVE-1", "vendor/lib", "1.0", { ecosystem: "composer" }),
		findingId: "fad-cve-first", applicationIds: ["wordpress:site"] };
	const cur = { ...doc([]), coverage: [{ applicationId: "wordpress:site", capability: "advisories",
		execution: "not-run", result: "indeterminate" }] };
	const d = diffFindings(doc([old]), cur);
	assert.strictEqual(d.cve.removed.length, 0);
	assert.deepStrictEqual(d.cve.unassessed, [old]);
	assert.strictEqual(summarizeDiff(d).cve.unassessed, 1);
});

test("ordinary findings remain unassessed when advisory or inventory coverage is incomplete", () => {
	const old = cve('CVE-1', 'lodash', '1.0', { ecosystem: 'npm' });
	for (const type of ['source-unavailable', 'source-stale', 'osv-coverage', 'parse-error', 'dependency-coverage', 'no-lockfile']) {
		const d = diffFindings(doc([old]), { ...doc([]), warnings: [{ type, message: 'gap' }] });
		assert.deepStrictEqual(d.cve.removed, []);
		assert.deepStrictEqual(d.cve.unassessed, [old]);
	}
	assert.equal(diffFindings(doc([old]), { ...doc([]), warnings: [{ type: 'suppressed' }] }).cve.removed.length, 1);
});

test("new production gate excludes dev/test/provided but includes embedded findings", () => {
	const findings = [
		{ ...cve('DEV', 'dev', '1'), dep: { isDev: true } },
		{ ...cve('TEST', 'test', '1'), dep: { scope: 'test' } },
		{ ...cve('PROVIDED', 'provided', '1'), dep: { scope: 'provided' } },
		{ ...cve('EMBEDDED', 'binary', '1'), dep: { isDev: true, provenance: 'embedded' } },
		cve('PROD', 'prod', '1'),
	];
	const s = summarizeDiff(diffFindings(doc([]), doc(findings)));
	assert.equal(s.cve.added, 5);
	assert.equal(s.cve.addedProduction, 2);
	assert.equal(s.cve.addedBySeverity.HIGH, 2);
});

test("baseline validation rejects unrelated JSON and malformed findings but permits legacy exports", () => {
	const { validateFindingsDocument } = require('../lib/findings/diff');
	for (const invalid of [null, [], {}, { schema: 'other', cve: [] }, { cve: {} }, { cve: [null] }, { cve: [{ id: 'CVE-1' }] }])
		assert.throws(() => validateFindingsDocument(invalid));
	assert.deepStrictEqual(validateFindingsDocument({ cve: [] }), { cve: [] });
	assert.equal(validateFindingsDocument({ schema: 'fad-findings/1', cve: [cve('CVE-1', 'g:a', '1')] }).cve.length, 1);
});

test('actual source gaps prevent false remediation while normal cached observations do not', () => {
 // The source limitation concerns what that source detected (test/diff-sources.test.js).
 const {buildFindings}=require('../lib/reports/json-export'),old={...cve('CVE-1','lodash','1.0',{ecosystem:'npm'}),source:'CVEProject'};
 const gaps=[
  {projectInfo:{provenance:{}},warnings:[{type:'source-stale',message:'osv: cached data may be outdated.'}]},
  {projectInfo:{provenance:{freshnessNotices:[{message:'osv: the source could not be refreshed; cached data was used.'}]}},warnings:[]},
  {projectInfo:{provenance:{sourceLimitations:[{source:'CVEProject',message:'partial projection'}]}},warnings:[]},
  {projectInfo:{provenance:{mavenDepthLimitReached:true}},warnings:[]},
 ];
 for(const evidence of gaps){const d=diffFindings(doc([old]),buildFindings({cveMatches:[],...evidence}));assert.deepStrictEqual(d.cve.removed,[]);assert.deepStrictEqual(d.cve.unassessed,[old]);}
 const legacyRaw={...doc([]),warnings:[{type:'source-stale',message:'osv: cached data from 2026-01-01T00:00:00Z was used.'}]};assert.equal(diffFindings(doc([old]),legacyRaw).cve.removed.length,1);
 for(const evidence of [
  {projectInfo:{provenance:{freshnessNotices:[{source:'osv',at:'2026-01-01T00:00:00Z',message:'osv: cached data from 2026-01-01T00:00:00Z was used.'}]}}},
  {projectInfo:{provenance:{notices:[{severity:'info',message:'Selected the EU profile.'}]}}},
  {warnings:[{type:'source-stale',severity:'info',message:'A cache was used.'}]},
 ]){const current=buildFindings({cveMatches:[],...evidence});assert.equal(diffFindings(doc([old]),current).cve.removed.length,1);}
});

test('baseline project mismatch is a warning hint, never a reason to refuse a diff', () => {
 const {baselineProjectWarning}=require('../lib/findings/diff');
 const base={...doc([cve('CVE-1','g:a','1')]),project:{name:'old-project'}};
 const current={...doc([cve('CVE-1','g:a','1')]),project:{name:'renamed-project'}};
 assert.equal(baselineProjectWarning(base,current).type,'baseline-project-mismatch');
 assert.match(baselineProjectWarning(base,current).message,/comparison continues/);
 assert.equal(diffFindings(base,current).cve.unchanged.length,1);
 for(const project of [undefined,{}, {name:''},{name:'old-project'},{name:' old-project '}])
  assert.equal(baselineProjectWarning(base,{project}),null);
 assert.doesNotMatch(baselineProjectWarning(base,{project:{name:'malicious\nname\x1b'}}).message,/[\r\n\x1b]/);
});

test('image occurrences use target, architecture and only explicit aliases', () => {
 const coverage=[{capability:'advisories',collector:'system-osv',execution:'completed'}];
 const a={id:'old',metadata:{},coverage}, b={id:'other',metadata:{},coverage};
 const hit=(id,target,purl='pkg:deb/debian/x@1?arch=amd64')=>({...cve(id,'x','1',{ecosystem:'system'}),dep:{ecosystem:'system',coord:'x',version:'1',artifactTargetId:target,purl,artifactPath:'/status'}});
 let base={...doc([hit('CVE-1','old')]),artifacts:[a,b]}, current={...doc([hit('CVE-1','other')]),artifacts:[a,b]};
 let d=diffFindings(base,current); assert.equal(d.cve.added.length,1);assert.equal(d.cve.unassessed.length,0);assert.equal(d.cve.removed.length,1);
 current={...doc([{...hit('GHSA-1','old'),aliases:['CVE-1']}]),artifacts:[a]};
 assert.equal(diffFindings({...base,artifacts:[a]},current).cve.unchanged.length,1);
 current.cve[0].aliases=[];current.cve[0].upstream=['CVE-1'];
 assert.equal(diffFindings({...base,artifacts:[a]},current).cve.unchanged.length,0);
 current.cve[0]=hit('CVE-1','old','pkg:deb/debian/x@1?arch=arm64');
 assert.equal(diffFindings({...base,artifacts:[a]},current).cve.unchanged.length,0);
});

test('an image-scoped outage does not change source-project or other image comparisons',()=>{
 const coverage=[{capability:'advisories',collector:'system-osv',execution:'completed'}],images=['a','b'].map(id=>({id,metadata:{},coverage}));
 const hit=id=>({...cve('CVE-2024-11111','pkg','1',{ecosystem:'system'}),source:'osv',dep:{ecosystem:'system',coord:'pkg',version:'1',artifactTargetId:id}});
 const project=cve('CVE-2024-22222','g:a','1'),before={...doc([project,hit('a'),hit('b')]),artifacts:images},after={...doc([]),artifacts:images,warnings:[{type:'source-unavailable',artifactTargetId:'a',message:'registry source failed'}]};
 const d=diffFindings(before,after);assert.deepStrictEqual(d.cve.removed.map(f=>f.dep.artifactTargetId||'project').sort(),['b','project']);assert.deepStrictEqual(d.cve.unassessed.map(f=>f.dep.artifactTargetId),['a']);
 const inverse=diffFindings({...doc([]),artifacts:images,warnings:after.warnings},{...doc([project,hit('a'),hit('b')]),artifacts:images});assert.deepStrictEqual(inverse.cve.added.map(f=>f.dep.artifactTargetId||'project').sort(),['b','project']);assert.deepStrictEqual(inverse.cve.unassessedAdded.map(f=>f.dep.artifactTargetId),['a']);
});

test('changed image digest requires a verified unique declaration to compare; source gaps stay uncertain', () => {
 const image=(id,execution='completed')=>({id,metadata:{platform:{os:'linux',architecture:'amd64'},definitions:[{path:'compose.yml',line:8,role:'deployment',binding:'manifest-digest'}]},coverage:[{capability:'advisories',collector:'system-osv',execution}]});
 const hit=(id)=>({...cve('DLA-1','x','1',{ecosystem:'system'}),source:'OSV',dep:{ecosystem:'system',coord:'x',version:'1',purl:'pkg:deb/debian/x@1?arch=amd64',artifactTargetId:id,artifactPath:'/status'}});
 const before={...doc([hit('a')]),artifacts:[image('a')]};
 let after={...doc([hit('b')]),artifacts:[image('b')]};
 assert.equal(diffFindings(before,after).cve.unchanged.length,1);
 after={...doc([]),artifacts:[image('b','not-run')]};
 assert.equal(diffFindings(before,after).cve.unassessed.length,1);
 const inverse=diffFindings({...doc([]),artifacts:[image('a','not-run')]},{...doc([hit('b')]),artifacts:[image('b')]});
 assert.equal(inverse.cve.added.length,0);assert.equal(inverse.cve.unassessedAdded.length,1);assert.equal(newProductionCveCount(inverse),0);
 after.artifacts[0].metadata.definitions=[];
 assert.equal(diffFindings(before,after).cve.unassessed.length,1);
});

test('changed hash from an explicit alias or a linked image digest retains finding identity', () => {
 const image=id=>({id,metadata:{platform:{os:'linux',architecture:'amd64'},definitions:[{path:'compose.yml',line:8,binding:'manifest-digest'}]},coverage:[{capability:'advisories',collector:'osv-application',execution:'completed'}]});
 const finding=(id,hash,target)=>({...cve(id,'lib','1',{ecosystem:'npm'}),findingId:hash,dep:{ecosystem:'npm',coord:'lib',version:'1',artifactTargetId:target,artifactPath:'/app/package-lock.json',purl:'pkg:npm/lib@1'}});
 const old=finding('CVE-2026-1234','fad-cve-old','a');
 const current={...finding('GHSA-1234','fad-cve-new','b'),aliases:['CVE-2026-1234']};
 assert.equal(diffFindings({...doc([old]),artifacts:[image('a')]},{...doc([current]),artifacts:[image('b')]}).cve.unchanged.length,1);
});

test('an unavailable baseline source cannot prove a later finding is new', () => {
 const old={...doc([]),warnings:[{type:'source-unavailable',message:'advisory source unavailable'}]};
 const current=doc([cve('CVE-2026-1234','g:a','1')]);
 const d=diffFindings(old,current);
 assert.equal(d.cve.added.length,0);assert.equal(d.cve.unassessedAdded.length,1);assert.equal(newProductionCveCount(d),0);
});

test('a non-blocking record enrichment warning does not make baseline findings unassessed', () => {
 const warning={type:'source-unavailable',severity:'warning',affectsCompleteness:false,message:'CVE record refresh failed'};
 const previous={...doc([cve('CVE-2026-1234','g:a','1')]),warnings:[]};
 const current={...doc([]),warnings:[warning]};
 const diff=diffFindings(previous,current);
 assert.equal(diff.cve.removed.length,1);
 assert.equal(diff.cve.unassessed.length,0);
});

test('a multi-CVE advisory is not an alias of each individual CVE', () => {
 const multi={...cve('DLA-1','x','1'),aliases:['CVE-2026-1000','CVE-2026-1001']};
 const single=cve('CVE-2026-1000','x','1');
 const d=diffFindings(doc([multi]),doc([single]));
 assert.equal(d.cve.unchanged.length,0);assert.equal(d.cve.added.length,1);assert.equal(d.cve.removed.length,1);
});

test('an incomplete application baseline cannot prove a later finding is new', () => {
 const old={...doc([]),coverage:[{applicationId:'site',capability:'advisories',execution:'partial'}]};
 const current=doc([{...cve('CVE-1','x','1'),applicationIds:['site']}]);
 assert.equal(diffFindings(old,current).cve.unassessedAdded.length,1);
});

test('unverified declaration or unknown platform does not bind changed images', () => {
 const image=(id,binding,platform)=>({id,metadata:{platform,definitions:[{path:'compose.yml',line:2,binding}]}});
 const f=id=>({...cve('CVE-1','x','1'),dep:{ecosystem:'npm',coord:'x',version:'1',artifactTargetId:id}});
 for(const [binding,platform] of [['guessed',{os:'linux',architecture:'amd64'}],['manifest-digest',null]]) {
  const d=diffFindings({...doc([f('a')]),artifacts:[image('a',binding,platform)]},{...doc([f('b')]),artifacts:[image('b',binding,platform)]});
  assert.equal(d.cve.unchanged.length,0);assert.equal(d.cve.unassessed.length,1);assert.equal(d.cve.unassessedAdded.length,1);
 }
});

test('image delta consults each contributing detection source instead of assuming system OSV',()=>{
 const hit=source=>({...cve('CVE-2024-1000','nginx','1',{ecosystem:'system'}),source,dep:{ecosystem:'system',coord:'nginx',version:'1',sourceName:'nginx',sourceVersion:'1',manager:'dpkg',artifactTargetId:'a'}});
 const cov=(collector,execution)=>({capability:'advisories',collector,source:collector,execution});
 const artifact=coverage=>({id:'a',metadata:{},coverage});
 const old=source=>({...doc([hit(source)]),artifacts:[artifact([cov(source,'completed'),cov('system-osv','completed')])]});
 for(const source of ['nginx-vendor-advisories','debian-security-tracker-history']){
  const current={...doc([]),artifacts:[artifact([cov('system-osv','completed')])]};
  const d=diffFindings(old(source),current);assert.equal(d.cve.removed.length,0);assert.equal(d.cve.unassessed.length,1,source);
  const inverse=diffFindings({...doc([]),artifacts:[artifact([cov('system-osv','completed')])]},old(source));
  assert.equal(inverse.cve.added.length,0);assert.equal(inverse.cve.unassessedAdded.length,1,source);
 }
 const current={...doc([]),artifacts:[artifact([cov('system-osv','completed'),cov('nginx-vendor-advisories','completed')])]};
 assert.equal(diffFindings(old('nginx-vendor-advisories'),current).cve.removed.length,1);
 const both=old('nginx-vendor-advisories+osv+nvd');
 assert.equal(diffFindings(both,{...doc([]),artifacts:[artifact([cov('system-osv','completed')])]}).cve.unassessed.length,1);
});

test('vendor observation uncertainty does not prove a finding removed despite completed consultation',()=>{
 const f={...cve('CVE-2024-1000','nginx','1',{ecosystem:'system'}),source:'nginx-vendor-advisories',dep:{ecosystem:'system',coord:'nginx',version:'1',sourceName:'nginx',manager:'dpkg',artifactTargetId:'a'}};
 const artifact={id:'a',metadata:{},coverage:[{capability:'advisories',collector:'nginx-vendor-advisories',execution:'completed'}],advisoryObservations:[{dep:{name:'nginx'},cveId:f.id,status:'unknown',reason:'vendor identity not established'}]};
 assert.equal(diffFindings({...doc([f]),artifacts:[artifact]},{...doc([]),artifacts:[artifact]}).cve.unassessed.length,1);
});

test('historical absence stays uncertain but an explicit source-version fix is recognized even when feed is unavailable',()=>{
 const f={...cve('CVE-2024-1000','curl','1',{ecosystem:'system'}),source:'debian-security-tracker-history',fixVersion:'2-1',historicalEvidence:{fixes:[{version:'2-1',source:'DLA/list'}]},dep:{ecosystem:'system',coord:'curl',version:'1-1',sourceName:'curl',sourceVersion:'1-1',packageType:'deb',manager:'dpkg',artifactTargetId:'a',purl:'pkg:deb/debian/curl@1-1?arch=amd64'}};
 const coverage=[{capability:'inventory',collector:'dpkg',execution:'completed'},{capability:'advisories',collector:'debian-security-tracker-history',execution:'completed',completeness:'historical-only',queriedPackages:['curl']}];
 const artifact={id:'a',metadata:{},coverage,components:[{name:'curl',packageType:'deb',architecture:'amd64',sourceName:'curl',sourceVersion:'1-1'}]};
 const before={...doc([f]),artifacts:[artifact]},unchangedPkg={...doc([]),artifacts:[artifact]};assert.equal(diffFindings(before,unchangedPkg).cve.unassessed.length,1);
 const fixed={...artifact,coverage:[coverage[0]],components:[{...artifact.components[0],sourceVersion:'2-1'}]};
 const after={...doc([]),artifacts:[fixed],warnings:[{type:'source-unavailable',source:'debian-security-tracker-history',artifactTargetId:'a',message:'offline'}]};
 assert.equal(diffFindings(before,after).cve.removed.length,1);
 fixed.components[0].packageOrigin={status:'third-party'};assert.equal(diffFindings(before,after).cve.unassessed.length,1);
 delete fixed.components[0].packageOrigin;
 fixed.components[0].sourceVersion=null;assert.equal(diffFindings(before,after).cve.unassessed.length,1);
});

test('a failed unrelated image source does not invalidate a consulted vendor detection source',()=>{
 const f={...cve('CVE-2024-1000','nginx','1',{ecosystem:'system'}),source:'nginx-vendor-advisories',dep:{ecosystem:'system',coord:'nginx',version:'1',artifactTargetId:'a'}};
 const artifact={id:'a',metadata:{},coverage:[{capability:'advisories',collector:'nginx-vendor-advisories',execution:'completed'}]};
 const current={...doc([]),artifacts:[artifact],warnings:[{type:'source-unavailable',source:'system-osv',artifactTargetId:'a',message:'unavailable'}]};
 assert.equal(diffFindings({...doc([f]),artifacts:[artifact]},current).cve.removed.length,1);
});

test("a host collected again pairs with itself although its content-derived id changed; two candidates pair nothing", () => {
	const coverage = [{ capability: "inventory", collector: "dpkg", execution: "completed" }, { capability: "advisories", collector: "system-osv", execution: "completed" }];
	const host = (id, source = "/") => ({ id, kind: "rootfs", metadata: { acquisition: { kind: "rootfs-directory", source }, hostname: "db-01" }, coverage });
	const hit = (target, version) => ({ ...cve("CVE-2026-1", "openssl", version, { ecosystem: "system" }), source: "osv", dep: { ecosystem: "system", coord: "openssl", version, manager: "dpkg", artifactTargetId: target } });
	const before = { ...doc([hit("rootfs-inventory:sha256:a", "1"), { ...hit("rootfs-inventory:sha256:a", "1"), id: "CVE-2026-2" }]), artifacts: [host("rootfs-inventory:sha256:a")] };
	const after = { ...doc([hit("rootfs-inventory:sha256:b", "1")]), artifacts: [host("rootfs-inventory:sha256:b")] };
	const d = diffFindings(before, after);
	assert.deepStrictEqual([d.cve.unchanged.length, d.cve.removed.map(f => f.id), d.cve.unassessed.length, d.cve.added.length], [1, ["CVE-2026-2"], 0, 0]);
	// Another root collected beside it: the role is no longer unique, nothing is claimed fixed.
	const two = { ...after, artifacts: [host("rootfs-inventory:sha256:b"), host("rootfs-inventory:sha256:c")] };
	const ambiguous = diffFindings({ ...before, artifacts: [host("rootfs-inventory:sha256:a"), host("rootfs-inventory:sha256:d")] }, two);
	assert.strictEqual(ambiguous.cve.removed.length, 0);
});

test("images of the same repository and tag in two registries pair by registry, whatever their order", () => {
	const coverage = [{ capability: "inventory", collector: "dpkg", execution: "completed" }, { capability: "advisories", collector: "system-osv", execution: "completed" }];
	const image = (id, reference) => ({ id, kind: "image", coverage, metadata: { tags: [reference], platform: { os: "linux", architecture: "amd64" }, acquisition: { kind: "registry", reference } } });
	const hit = (id, target) => ({ ...cve(id, "openssl", "1", { ecosystem: "system" }), source: "osv", dep: { ecosystem: "system", coord: "openssl", version: "1", manager: "dpkg", artifactTargetId: target } });
	const one = "one.example/team/app:1", two = "two.example/team/app:1";
	const before = { ...doc([hit("CVE-2026-1", "image:a"), hit("CVE-2026-2", "image:b")]), artifacts: [image("image:a", one), image("image:b", two)] };
	const after = { ...doc([hit("CVE-2026-2", "image:c")]), artifacts: [image("image:c", two), image("image:d", one)] };
	const d = diffFindings(before, after);
	assert.deepStrictEqual([d.cve.unchanged.map(f => f.id), d.cve.removed.map(f => f.id), d.cve.unassessed.length, d.cve.added.length], [["CVE-2026-2"], ["CVE-2026-1"], 0, 0]);
});

test('diff.js is text: its key separator is written as an escape, not a raw NUL byte', () => {
	const source = require('node:fs').readFileSync(require.resolve('../lib/findings/diff.js'));
	assert.equal(source.includes(0), false, 'git treats a file with a NUL byte as binary');
	assert.equal(require('../lib/findings/diff').findingKey({ id: 'CVE-1', dep: { ecosystem: 'npm', coord: 'a', version: '1' } }), 'CVE-1\u0000npm\u0000a\u00001');
});

test('a finding gone because nothing covering its package checked it is unassessed, never resolved (lib/scan/freshness.js)', () => {
	const rpmFinding = { id: 'CVE-2026-1', severity: 'HIGH', dep: { ecosystem: 'system', coord: 'openssl-libs', version: '3.0-1', artifactTargetId: 'img' } };
	const npmFinding = cve('CVE-2026-2', 'lodash', '4.0.0', { ecosystem: 'npm' });
	const artifacts = [{ id: 'img', kind: 'image', coverage: [] }];
	const before = { ...doc([rpmFinding, npmFinding]), artifacts };
	// The image's distribution packages were never checked; the project's lodash is among the never-checked ones.
	const after = { ...doc([]), artifacts, freshness: { notAssessed: [{ artifactTargetId: 'img', group: 'distribution', packages: 1, ecosystems: ['rpm almalinux 9'] }],
		uncheckedItems: [{ id: 'lodash@4.0.1', name: 'lodash', version: '4.0.1', ecosystem: 'npm' }] } };
	const d = diffFindings(before, after);
	assert.deepStrictEqual(d.cve.removed, []);
	assert.deepStrictEqual(d.cve.unassessed, [rpmFinding, npmFinding]);
	// Checked this time (nothing never-checked): the same disappearance is a resolution.
	const checked = diffFindings({ ...doc([npmFinding]) }, { ...doc([]), freshness: { notAssessed: [], uncheckedItems: [] } });
	assert.deepStrictEqual(checked.cve.removed, [npmFinding]);
	// A baseline that never checked a package cannot prove its finding new.
	const added = diffFindings({ ...doc([]), freshness: { notAssessed: [], uncheckedItems: [{ id: 'lodash@4.0.0', name: 'lodash', ecosystem: 'npm' }] } }, doc([npmFinding]));
	assert.deepStrictEqual(added.cve.added, []);
	assert.deepStrictEqual(added.cve.unassessedAdded, [npmFinding]);
});

// V4 (1.6.0 review): offline, a finding is resolved only by the lanes that detected it, having checked its
// package against data at least as recent as the baseline's.
test('V4: offline, a finding whose lane read no saved data, did not check the package, or checked older data is not resolved', () => {
	const rack = { ...cve('CVE-2026-9', 'rack', '2.2.3', { ecosystem: 'gem' }), source: 'rubysec' };
	const online = { ...doc([rack]), generatedAt: '2026-12-20T10:00:00Z', freshness: { mode: 'online',
		perSource: { osv: { checked: 1 }, rubysec: { checked: 1 } }, coordinates: [{ id: 'rack@2.2.3', ecosystem: 'gem', checks: { osv: '2026-12-20T09:00:00Z', rubysec: '2026-12-20T09:00:00Z' } }] } };
	const offline = (checks, extra = {}) => ({ ...doc([]), generatedAt: '2026-12-22T10:00:00Z', freshness: { mode: 'offline', perSource: Object.fromEntries(Object.keys(checks).map(s => [s, { checked: 1 }])),
		coordinates: [{ id: 'rack@2.2.3', ecosystem: 'gem', checks }], savedData: [], ...extra } });
	// RubySec had no saved data (a folded limit): the finding it detected is not resolved.
	let d = diffFindings(online, offline({ osv: '2026-12-21T00:00:00Z' }, { savedData: [{ source: 'rubysec', state: 'missing' }] }));
	assert.deepStrictEqual([d.cve.removed.length, d.cve.unassessed.length], [0, 1]);
	// RubySec ran, but not for this package.
	d = diffFindings(online, offline({ osv: '2026-12-21T00:00:00Z' }, { perSource: { osv: {}, rubysec: {} } }));
	assert.deepStrictEqual([d.cve.removed.length, d.cve.unassessed.length], [0, 1]);
	// Checked against saved data older than the baseline's (an older imported cache).
	d = diffFindings(online, offline({ osv: '2026-11-01T00:00:00Z', rubysec: '2026-11-01T00:00:00Z' }));
	assert.deepStrictEqual([d.cve.removed.length, d.cve.unassessed.length], [0, 1]);
	// Checked by its lane against newer data: resolved.
	d = diffFindings(online, offline({ osv: '2026-12-21T00:00:00Z', rubysec: '2026-12-21T00:00:00Z' }));
	assert.deepStrictEqual([d.cve.removed.length, d.cve.unassessed.length], [1, 0]);
	// The package left the inventory (upgraded): resolved, whatever the lanes.
	d = diffFindings(online, { ...offline({}), freshness: { mode: 'offline', perSource: {}, coordinates: [{ id: 'rack@2.2.4', ecosystem: 'gem', checks: { osv: '2026-11-01T00:00:00Z' } }], savedData: [] } });
	assert.deepStrictEqual([d.cve.removed.length, d.cve.unassessed.length], [1, 0]);
	// Online, the freshness of the checks decides nothing (a refresh failure is a failure of its own).
	d = diffFindings(online, { ...offline({ osv: '2026-11-01T00:00:00Z' }), freshness: { ...offline({ osv: '2026-11-01T00:00:00Z' }).freshness, mode: 'online' } });
	assert.deepStrictEqual([d.cve.removed.length, d.cve.unassessed.length], [1, 0]);
	// The other way: a baseline read offline without the lane cannot make a finding new.
	d = diffFindings(offline({ osv: '2026-12-21T00:00:00Z' }, { savedData: [{ source: 'rubysec', state: 'missing' }] }), online);
	assert.deepStrictEqual([d.cve.added.length, d.cve.unassessedAdded.length], [0, 1]);
});

// V5 (1.6.0 review): end of life, deprecation, newer versions and licenses have the same care.
test('V5: an end of life, deprecation, outdated or license entry gone without evidence is not comparable, never resolved', () => {
	const dep = (coord, version) => ({ ecosystem: 'npm', coord, version });
	const eolEntry = { product: 'express', cycle: '3', status: 'eol', dep: dep('express', '3.21.2') };
	const outdatedEntry = { latest: '4.17.21', dep: dep('lodash', '4.17.20') };
	const before = { ...doc([], { eol: [eolEntry], outdated: [outdatedEntry] }) };
	// The package is still there at the same version, and nothing reports it.
	const still = { ...doc([]), freshness: { mode: 'online', coordinates: [{ id: 'express@3.21.2', ecosystem: 'npm', checks: { osv: null } }, { id: 'lodash@4.17.20', ecosystem: 'npm', checks: { osv: null } }] } };
	let d = diffFindings(before, still);
	assert.deepStrictEqual([d.eol.removed.length, d.eol.unassessed.length, d.outdated.removed.length, d.outdated.unassessed.length], [0, 1, 0, 1]);
	const s = summarizeDiff(d);
	assert.deepStrictEqual([s.eol.removed, s.eol.unassessed, s.outdated.removed, s.outdated.unassessed], [0, 1, 0, 1]);
	// Upgraded: resolved.
	d = diffFindings(before, { ...doc([]), freshness: { mode: 'online', coordinates: [{ id: 'express@4.21.2', ecosystem: 'npm', checks: {} }, { id: 'lodash@4.17.21', ecosystem: 'npm', checks: {} }] } });
	assert.deepStrictEqual([d.eol.removed.length, d.eol.unassessed.length, d.outdated.removed.length], [1, 0, 1]);
	// The lifecycle lane had no data (offline, nothing saved): every end of life gone is not comparable.
	d = diffFindings(before, { ...doc([]), freshness: { mode: 'offline', coordinates: [], savedData: [{ source: 'eol', state: 'missing' }] } });
	assert.deepStrictEqual([d.eol.removed.length, d.eol.unassessed.length], [0, 1]);
	d = diffFindings(before, { ...doc([]), warnings: [{ type: 'source-unavailable', source: 'eol', kind: 'limit', message: 'End of life: no lifecycle data for Express' }] });
	assert.deepStrictEqual([d.eol.removed.length, d.eol.unassessed.length], [0, 1]);
	// Excluded with -d eol, which the baseline did not: not comparable either way.
	d = diffFindings({ ...before, provenance: { configuration: { eol: true } } }, { ...doc([]), provenance: { configuration: { eol: false } } });
	assert.deepStrictEqual([d.eol.removed.length, d.eol.unassessed.length], [0, 1]);
	// A status change (out of active support → end of life) is the new entry, not a loss of evidence.
	const unsupported = { ...eolEntry, status: 'unsupported' };
	d = diffFindings(doc([], { eol: [unsupported] }), { ...doc([], { eol: [eolEntry] }), freshness: { mode: 'online', coordinates: [{ id: 'express@3.21.2', ecosystem: 'npm', checks: {} }] } });
	assert.deepStrictEqual([d.eol.added.length, d.eol.removed.length, d.eol.unassessed.length], [1, 1, 0]);
	// A failure that leaves the current audit incomplete settles nothing.
	d = diffFindings(before, { ...doc([]), warnings: [{ type: 'source-unavailable', message: 'registry down' }] });
	assert.deepStrictEqual([d.eol.removed.length, d.outdated.removed.length], [0, 0]);
});

// Review r4, finding 8: a finding set aside in the baseline and counted now is new (a dismissed CVE that entered
// KEV), for diff, --fail-on-new and the delta; the occurrence matched by its key no longer hides it.
test("a finding that goes from set aside to counted is added", () => {
	const finding = extra => ({ id: "CVE-2026-0004", severity: "HIGH", cvss: 7.5, source: "osv", references: [], aliases: [], ...extra,
		dep: { ecosystem: "system", manager: "dpkg", coord: "libc6", version: "1", sourceName: "glibc" } });
	const before = { schema: "fad-findings/1", cve: [finding({ suppressed: true, suppressionStatus: "distribution-dismissed" })], warnings: [], summary: { complete: true, scanReliable: true } };
	const after = { schema: "fad-findings/1", cve: [finding({ kev: true })], warnings: [], summary: { complete: true, scanReliable: true } };
	const d = diffFindings(before, after);
	assert.equal(d.cve.added.length, 1);
	assert.equal(d.cve.unchanged.length, 0);
	assert.equal(d.cve.removed.length, 0);
	assert.equal(newProductionCveCount(d), 1);
	const delta = require("../lib/reports/delta").buildDelta(before, after, { level: "high" });
	assert.deepEqual(delta.events.map(e => e.type), ["new"]);
	// The other way, counted then set aside: not new, not resolved.
	const back = diffFindings(after, before);
	assert.equal(back.cve.added.length + back.cve.removed.length, 0);
});
