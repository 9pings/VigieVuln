'use strict';
const {test} = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs'), os = require('node:os'), path = require('node:path'), crypto = require('node:crypto');
const {resolveImageUpdate} = require('../lib/images/update'), {adviseBranches} = require('../lib/images/branches');
const hash = b => 'sha256:' + crypto.createHash('sha256').update(b).digest('hex');
const config = Buffer.from(JSON.stringify({os:'linux',architecture:'amd64'})), manifest = {schemaVersion:2,config:{digest:hash(config),size:config.length},layers:[]};
const now = Date.parse('2027-01-02T00:00:00Z');
const traefik = ended => [{cycle:'3.8',eol:false,latest:'3.8.3'},{cycle:'3.7',eol:false,latest:'3.7.23'},{cycle:'2.11',eol:ended ? '2026-09-07' : false,latest:'2.11.67'}];
const program = {ecosystem:'go',name:'github.com/traefik/traefik/v2',version:'v2.11.0',binaryEvidence:{original:{kind:'mod'}}};
const TAGS = ['v2.11.0','v2.11.67','v3.7.23','v3.8','v3.8.2','v3.8.3','v3.8.4-alpine','3.8.9','v3.9.0-rc1','v4.0.0'];

// The advisories of each version come from a stand-in of the OSV query: what it answers is the test's subject.
async function advise(t,{vulnerable = {},tag = 'v2.11.0',tags = TAGS,ended = true,deps = [program],cycles = {traefik:traefik(ended)},architecture = 'amd64',fail = false} = {}) {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(),'vv-branches-')), osv = require('../lib/providers/osv/query'), original = osv.queryOsvForDeps, asked = [];
  t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir,{recursive:true,force:true}); });
  osv.queryOsvForDeps = async map => { const dep = [...map.values()][0]; asked.push(dep.name + '@' + dep.version); if (fail) throw Error('unavailable');
    return (vulnerable[dep.version] || []).map(([id,severity]) => ({dep,cve:{id,severity}})); };
  const fetcher = async url => url.includes('/manifests/') ? Response.json(manifest) : url.includes('/blobs/') ? new Response(config) : Response.json({tags});
  const metadata = {platform:{os:'linux',architecture},acquisition:{kind:'registry',reference:'registry.example/traefik:' + tag}}, options = {cacheDir,fetcher,cycles,now};
  try { const update = await resolveImageUpdate(metadata,options); return {update,asked,out:await adviseBranches(update,deps,metadata,options)}; }
  finally { osv.queryOsvForDeps = original; }
}
test('an ended branch whose last version is vulnerable: the newest supported branch, in the same variant',async t => {
  const {out,asked} = await advise(t,{vulnerable:{'v2.11.67':[['CVE-2026-2','HIGH'],['CVE-2026-1','MEDIUM']]}});
  assert.deepEqual(asked,['github.com/traefik/traefik/v2@v2.11.67','github.com/traefik/traefik/v3@v3.8.3']);
  assert.equal(out.targetReference,'registry.example/traefik:v3.8.3'); assert.equal(out.reasonCode,'branch-ended'); assert.equal(out.status,'available');
  assert.deepEqual(out.branchEnded,{product:'Traefik',cycle:'2.11',eol:'2026-09-07',supported:'3.8',lastTag:'v2.11.67'});
  assert.deepEqual(out.branchLatest.vulnerabilities,{ids:['CVE-2026-1','CVE-2026-2'],worst:'HIGH',undetermined:0}); assert.equal(out.branchLatest.advised,false);
  assert.deepEqual(out.newestBranch.vulnerabilities,{ids:[],worst:null,undetermined:0});
});
test('a supported branch: its last version when clean, the newest branch beside it with its own vulnerabilities',async t => {
  const {out} = await advise(t,{ended:false,vulnerable:{'v3.8.3':[['CVE-2026-9','CRITICAL']]}});
  assert.equal(out.targetTag,'v2.11.67'); assert.equal(out.branchLatest.advised,true); assert.equal(out.newestBranch.tag,'v3.8.3');
  assert.deepEqual(out.newestBranch.vulnerabilities.ids,['CVE-2026-9']); assert.equal(out.branchEnded,undefined);
});
test('a supported branch whose last version is vulnerable gives way to the newest one, unless both share it',async t => {
  const own = await advise(t,{ended:false,vulnerable:{'v2.11.67':[['CVE-2026-1','HIGH']]}});
  assert.equal(own.out.targetTag,'v3.8.3'); assert.equal(own.out.reasonCode,'branch-vulnerable');
  const shared = [['CVE-2009-1','LOW']], both = await advise(t,{ended:false,vulnerable:{'v2.11.67':shared,'v3.8.3':shared}});
  assert.equal(both.out.targetTag,'v2.11.67'); assert.equal(both.out.branchLatest.advised,true); assert.deepEqual(both.out.branchLatest.vulnerabilities.ids,['CVE-2009-1']);
});
test('sources that do not answer: not checked, never clean',async t => {
  const {out} = await advise(t,{ended:false,fail:true});
  assert.equal(out.targetTag,'v2.11.67'); assert.equal(out.branchLatest.vulnerabilities,null); assert.equal(out.newestBranch.vulnerabilities,null);
  assert.equal((await advise(t,{ended:true,fail:true})).out.targetTag,'v3.8.3');
});
test('no tag of a supported branch in the variant: no target, never the ended branch',async t => {
  const {out} = await advise(t,{tag:'v2.11.0',tags:['v2.11.0','v2.11.67','v3.8.3-alpine']});
  assert.equal(out.status,'unknown'); assert.equal(out.targetReference,null); assert.equal(out.branchEnded.lastTag,'v2.11.67');
});
test('another program, an unknown one or a tag that is not its version leave the advice as it was',async t => {
  for (const deps of [[],[{...program,version:'v2.10.0'}],[{...program,binaryEvidence:{original:{kind:'dep'}}}]]) { const r = await advise(t,{deps}); assert.equal(r.out,r.update); }
  const none = await advise(t,{cycles:{}}); assert.equal(none.out,none.update);
});
