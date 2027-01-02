'use strict';
// Published lists of known malicious applications. Each one is a public Git repository read whole, as one archive: a new
// campaign is found without a list of its files, and the address says nothing of the applications of the device.
const LISTS = Object.freeze({
 echap: { name: 'Echap stalkerware indicators', repository: 'AssoEchap/stalkerware-indicators', branch: 'master', licence: 'CC-BY-4.0', operatorRegion: 'eu' },
 amnesty: { name: 'Amnesty International investigations', repository: 'AmnestyTech/investigations', branch: 'master', licence: 'CC-BY-2.0' },
 mvt: { name: 'MVT indicators', repository: 'mvt-project/mvt-indicators', branch: 'main', licence: 'MIT' },
 eset: { name: 'ESET malware indicators', repository: 'eset/malware-ioc', branch: 'master', licence: 'BSD-2-Clause', operatorRegion: 'eu' },
});
const TTL = 24 * 3600 * 1000, MAX_BYTES = 32 * 1024 * 1024;
function build(type, params = {}) {
 if (type !== 'archive' || !params || Object.keys(params).length !== 1 || !Object.hasOwn(LISTS, String(params.list))) throw Error('invalid application indicator request');
 const list = LISTS[params.list];
 return { url: `https://codeload.github.com/${list.repository}/tar.gz/refs/heads/${list.branch}`, init: { headers: { Accept: 'application/gzip' }, redirect: 'error',
  // codeload.github.com also serves the CVE list: a failure here is not that source's.
  [require('../../scan/source-health').REQUEST_SOURCE]: { id: 'app-indicators', label: `Known malicious applications (${list.name})`, flag: '' } } };
}
module.exports = { id: 'app-indicators', source: 'app-indicators', label: 'Known malicious applications', ttlMs: TTL, LISTS, MAX_BYTES, revalidateTypes: ['archive'], build,
 snapshotProjection(type, params) {
  build(type, params);
  const project = bytes => require('./data').projectArchive(params.list, bytes);
  return { id: 'app-indicators-v1-' + params.list, sourceParams: params, maxSourceBytes: MAX_BYTES, ttlMs: TTL, contentType: 'application/json',
   async validate(bytes) { await project(bytes); }, async project(bytes) { return Buffer.from(JSON.stringify(await project(bytes))); } };
 },
};
