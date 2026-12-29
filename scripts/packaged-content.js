"use strict";
// What a published file must not hold: the home directory of whoever wrote it.
// Names of examples and tools, not of a person (web_user: Emscripten's own default).
const PLACEHOLDERS = new Set(["web_user", "user", "username", "you", "me", "runner", "node", "app"]);
const HOME = /(?:\/home\/|\/Users\/|[A-Za-z]:\\{1,2}Users\\{1,2})([A-Za-z0-9._-]+)/g;
const personalPaths = text => [...new Set([...text.matchAll(HOME)].filter(m => !PLACEHOLDERS.has(m[1].toLowerCase())).map(m => m[0]))];
module.exports = { personalPaths };
