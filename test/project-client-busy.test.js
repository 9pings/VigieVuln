'use strict';
// The service answers 409 for two different things: a revision conflict (the project changed:
// read it again) and `busy` (a delivery of this project is in progress: wait and send again, with
// its Retry-After). They are told apart.
const test = require('node:test');
const assert = require('node:assert/strict');
const {projectRequest} = require('../lib/service/project-client');

const answer = (code, headers = {}) => async () => Response.json({error: code === 'busy' ? 'project delivery is in progress — retry' : 'revision conflict: the project is at revision 4', code}, {status: 409, headers});
const request = fetcher => projectRequest('/v1/projects', {session: 'abc', fetcher, origin: 'https://service.example'});

test('a busy 409 is not a revision conflict', async () => {
	await assert.rejects(request(answer('busy', {'retry-after': '1'})), e => e.code === 'BUSY' && e.retryAfterSeconds === 1 && /in progress/.test(e.message));
});

test('a revision conflict stays a revision conflict', async () => {
	await assert.rejects(request(answer('revision_conflict')), e => e.code === 'REVISION_CONFLICT');
});
