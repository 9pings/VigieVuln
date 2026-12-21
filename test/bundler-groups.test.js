'use strict';
// Development gems: reachable only from the Gemfile's development/test groups. Read as text,
// never executed; anything not understood keeps every gem a production gem.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {bundlerGroups,developmentGems}=require('../lib/codecs/ruby/gemfile');
const {parseGemfileLock,parseGemfileLockFile}=require('../lib/codecs/ruby/parse');

const GEMFILE=`source "https://rubygems.org"
gem "rails", "~> 7.1"
gem "pg"
gem "debug", group: :development   # inline option
gem "web-console", groups: [:development]
group :development, :test do
  gem "rspec-rails"
  gem "faker", require: false
end

group :production, :test do
  gem "lograge"
end
gem "rack-mini-profiler", group: :development
gem "rack-mini-profiler", group: :staging
`;
const LOCK=`GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.1.3)
      rack (~> 3.0)
    debug (1.9.1)
    faker (3.2.3)
      i18n (>= 1.8)
    i18n (1.14.1)
    lograge (0.14.0)
    pg (1.5.4)
    rack (3.0.9)
    rack-mini-profiler (3.3.0)
      rack (>= 1.2.0)
    rails (7.1.3)
      actionpack (= 7.1.3)
      i18n (>= 1.6)
    rspec-rails (6.1.0)
      actionpack (>= 6.1)
      rspec-support (~> 3.12)
    rspec-support (3.12.1)
    web-console (4.2.1)

PLATFORMS
  ruby

DEPENDENCIES
  debug
  faker
  lograge
  pg
  rack-mini-profiler
  rails (~> 7.1)
  rspec-rails
  web-console

BUNDLED WITH
   2.5.4
`;

test('groups are read from blocks and gem options; a gem in any other group stays production',()=>{
 const groups=bundlerGroups(GEMFILE);
 assert.deepEqual([...groups.get('rspec-rails')[0]],['development','test']);
 assert.deepEqual([...developmentGems(groups)].sort(),['debug','faker','rspec-rails','web-console']);
 assert.equal(bundlerGroups('group :development do\n gem "x"\n'),null,'an unclosed block is not understood');
 assert.equal(bundlerGroups('group *GROUPS do\n gem "x"\nend\n'),null,'a computed group is not understood');
 assert.equal(developmentGems(null).size,0);
});

test('a lock gem is a development gem only when no production root reaches it',()=>{
 const dev=d=>parseGemfileLock(LOCK,GEMFILE).deps.find(x=>x.name===d).isDev;
 for(const name of ['debug','faker','rspec-rails','rspec-support','web-console'])assert.equal(dev(name),true,name);
 // i18n and actionpack are reached by rails; lograge is also in production; rack-mini-profiler also in staging.
 for(const name of ['rails','actionpack','i18n','rack','pg','lograge','rack-mini-profiler'])assert.equal(dev(name),false,name);
 assert.equal(parseGemfileLock(LOCK).deps.some(d=>d.isDev),false,'without the Gemfile nothing is development');
});

test('the Gemfile beside a lock file is read',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-bundler-groups-'));
 try{
  fs.writeFileSync(path.join(dir,'Gemfile.lock'),LOCK);
  assert.equal(parseGemfileLockFile(path.join(dir,'Gemfile.lock')).deps.filter(d=>d.isDev).length,0);
  fs.writeFileSync(path.join(dir,'Gemfile'),GEMFILE);
  assert.equal(parseGemfileLockFile(path.join(dir,'Gemfile.lock')).deps.filter(d=>d.isDev).length,5);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
