'use strict';

const fs = require('node:fs');
const path = require('node:path');

function nodeDatabase() {
  // Node emits this one-time notice synchronously while loading node:sqlite.
  // Keep runtime, deprecation and application warnings intact; restore the
  // original function before any database is opened or user code is called.
  const emitWarning = process.emitWarning;
  try {
    process.emitWarning = function (warning, type, ...args) {
      if (type === 'ExperimentalWarning' && warning === 'SQLite is an experimental feature and might change at any time') return;
      return Reflect.apply(emitWarning, this, [warning, type, ...args]);
    };
    return require('node:sqlite').DatabaseSync;
  } finally { process.emitWarning = emitWarning; }
}

function openSqlite(file, {readonly = false, immutable = false} = {}) {
  if (!immutable && file !== ':memory:') fs.mkdirSync(path.dirname(file), {recursive:true, mode:0o700});
  const input = immutable ? require('node:url').pathToFileURL(file).href + '?immutable=1&mode=ro' : file;
  // Bun needs SQLite's READONLY | URI flags to interpret an immutable URI.
  const db = typeof Bun !== 'undefined'
    ? new (require('bun:sqlite').Database)(input, immutable ? 0x01 | 0x40 : {readonly, create:!readonly})
    : new (nodeDatabase())(input, {readOnly:readonly || immutable});
  // Several scans can share one cache: a writer waits for another's transaction instead of ending the scan with
  // "database is locked". Five seconds were not enough beside a scan importing thousands of advisories.
  const BUSY_TIMEOUT = 120000;
  db.exec(`PRAGMA foreign_keys=ON; PRAGMA busy_timeout=${BUSY_TIMEOUT};`);
  if (!readonly && !immutable) db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
  const statements=new Map();
  const prepared=new Set();
  const prepare = sql => {
    let statement=statements.get(sql);
    if (!statement) {
      statement=db.prepare(sql);
      if(typeof Bun !== 'undefined') prepared.add(statement);
      if (statements.size>=128) statements.delete(statements.keys().next().value);
      statements.set(sql,statement);
    }
    return statement;
  };
  return {
    // Bun's default close defers releasing the file while prepared statements
    // exist. Finalize them immediately so Windows can rename/delete the cache.
    file, prepare, exec:sql=>db.exec(sql), close:()=>{
      statements.clear();
      if(typeof Bun !== 'undefined') for(const statement of prepared) statement.finalize();
      prepared.clear();
      if(typeof Bun !== 'undefined') db.close(true); else db.close();
    },
    /** `nowait`: null at once when another writer is at work, the action not called; else its result. */
    transaction(action, {nowait = false} = {}) {
      if (nowait) {
        db.exec('PRAGMA busy_timeout=0');
        try { db.exec('BEGIN IMMEDIATE'); }
        catch (error) { if (/locked|busy|within a transaction/i.test(error.message)) return null; throw error; }
        finally { db.exec(`PRAGMA busy_timeout=${BUSY_TIMEOUT}`); }
      } else db.exec('BEGIN IMMEDIATE');
      try {
        const result=action();
        if (result && typeof result.then === 'function') throw new Error('SQLite transaction callback must be synchronous');
        db.exec('COMMIT'); return result;
      }
      catch(error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
    },
  };
}

module.exports = {openSqlite};
