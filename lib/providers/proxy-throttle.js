'use strict';

// The hosted service permits 7200 requests/minute per key. Leave headroom for
// concurrent scans and preflight, and coordinate all providers in this process.
//
// Two kinds of cooldown. A 429 from the proxy itself (no x-fad-proxy tag) is the quota of the
// key: every request waits. A 429 or an admission denial (503 denied) that the proxy passes on
// for one source is that source's: only requests with the same `scope` wait, the other sources
// go on. A wait counts against the request's own budget: a request whose source is in a
// cooldown longer than what is left of its budget is not sent; it fails at once with code
// SOURCE_DEFERRED. A stale answer (saved data the proxy could not refresh) is an answer: it is
// returned at once, never retried. `stopSignal` ends the waits of a source that will not be
// asked again (lib/providers/source-circuit.js); `onAttempt` sees every attempt's outcome.
// Times are monotonic (a suspend does not count); an HTTP-date Retry-After is read against the
// wall clock.
//
// The hosted proxy names its refusals with a JSON `code` (docs/SPEC-vigievuln-server.md §7.1 of
// the server), read here once per answer: `upstream_quota` (this key's hourly allowance of
// upstream requests) is waited for by the request that got it only — answers the proxy holds
// still come, so no other request is held back; `source_rate_limited`, `source_unavailable`,
// `mirror_not_ready` and a tagged `capacity_reached` hold back the requests of their source until
// their Retry-After, even when this request does not wait; `overloaded` and an untagged
// `capacity_reached` hold back every request; `not_in_mirror` and `result_limit` are not retried.
const monotonic = () => performance.now();
const SOURCE_CODES = new Set(['source_rate_limited', 'source_unavailable', 'mirror_not_ready', 'budget_exhausted']);
const RETRY_AFTER_CODES = new Set(['source_unavailable', 'capacity_reached', 'mirror_not_ready', 'overloaded']);
const FINAL_CODES = new Set(['not_in_mirror', 'result_limit', 'bulk_unavailable']);
async function serviceCode(response) {
  const fc = require('./failure-cause');
  if (!response || !fc.hasServiceBody(response)) return null;
  return (await fc.proxyErrorBody(response))?.code || null;
}
function createProxyThrottle({ intervalMs = 10, maxPerMinute = 6000, maxWaitMs = 45000, maxRateRetries = 15, sleep = (ms, signal) => require('node:timers/promises').setTimeout(ms, undefined, {signal}), now = monotonic, wallNow = null, warn = msg => require('../ui').networkNotice(msg), subscribeSkip = ttySkipSubscription } = {}) {
  const wall = wallNow || (now === monotonic ? Date.now : now);
  let next = 0, blockedUntil = 0, warnedPacing = false, requests = 0, window = -1, count = 0, skipped = false, stopListening = null;
  const scopes = new Map();
  const skipWaiters=new Set();
  function skipRetries() { skipped=true;next=now();for(const resolve of skipWaiters)resolve(); }
  const scopeUntil = scope => scope == null ? 0 : (scopes.get(scope) || 0);
  function reserve(earliest) {
    let slot = Math.max(now(), next, earliest);
    let current = Math.floor(slot / 60000);
    if (current !== window) { window = current; count = 0; }
    if (count >= maxPerMinute) {
      slot = (window + 1) * 60000; window++; count = 0;
      warn(`Proxy: request budget reached; waiting ${Math.ceil(Math.max(0, slot - now()) / 1000)}s for the next window.`);
    }
    count++;
    next = slot + intervalMs;
    return slot;
  }
  function abortError() { const error = new Error('Proxy request aborted while waiting for rate limit.'); error.name = 'AbortError'; return error; }
  // The run's own stops (a source not asked again, a spent budget) say why; any other abort is the caller's.
  const reasonOf = signal => signal?.reason instanceof Error && typeof signal.reason.code === 'string' && /^[A-Z_]+$/.test(signal.reason.code) ? signal.reason : abortError();
  async function wait(ms, signals, canSkip = false) {
    for (const signal of signals) if (signal?.aborted) throw reasonOf(signal);
    const controller=new AbortController();const removers=[];let resolveSkip;
    if(canSkip && skipped)return false;
    if(canSkip && !stopListening)stopListening=subscribeSkip(skipRetries) || (()=>{});
    const choices=[Promise.resolve().then(()=>sleep(ms,controller.signal)).then(()=>true)];
    for(const signal of signals)if(signal)choices.push(new Promise((_,reject)=>{const onAbort=()=>reject(reasonOf(signal));signal.addEventListener('abort',onAbort,{once:true});removers.push(()=>signal.removeEventListener('abort',onAbort));}));
    if(canSkip)choices.push(new Promise(resolve=>{resolveSkip=()=>resolve(false);skipWaiters.add(resolveSkip);}));
    try { return await Promise.race(choices); }
    finally {controller.abort();for(const remove of removers)remove();if(resolveSkip){skipWaiters.delete(resolveSkip);if(!skipWaiters.size && stopListening){stopListening();stopListening=null;}}}
  }
  function deferred(scope, status, label) {
    const seconds = Math.ceil(Math.max(0, scopeUntil(scope) - now()) / 1000);
    return Object.assign(new Error(`${label ? label + ': ' : ''}the source asked to wait ${seconds}s more (Retry-After) than this request may wait; not sent`), {code: 'SOURCE_DEFERRED', status: status || 429, retryAfterSeconds: seconds});
  }
  // → true when a slot is granted, false when retries were skipped; throws SOURCE_DEFERRED when
  // the cooldown of the request's source exceeds what is left of its budget. A source's
  // cooldown is waited for before a slot is reserved, so it never moves the pacing of others.
  async function acquire(signals, scope, budget) {
    for (;;) {
      const cool = skipped ? 0 : scopeUntil(scope) - now();
      if (cool <= 0) break;
      if (cool > budget.left()) throw deferred(scope, budget.status, budget.label);
      const started = now();
      const granted = await wait(cool, signals, true);
      budget.spend(now() - started);
      if (granted === false) return false;
    }
    let slot = reserve(0);
    if (++requests === 10 && !warnedPacing) { warnedPacing = true; warn('Proxy: pacing requests to respect the server rate limit.'); }
    for (;;) {
      if (!skipped && slot < blockedUntil) slot = reserve(blockedUntil);
      const delay = slot - now();
      if (delay <= 0) break;
      if(await wait(delay, signals, !skipped && blockedUntil > now())===false)return false;
    }
    return true;
  }
  function delayFrom(response) {
    const raw = response.headers?.get?.('retry-after');
    const seconds = raw && /^\d+$/.test(raw) ? Number(raw) : null;
    const date = raw && seconds === null ? Date.parse(raw) : NaN;
    return Math.max(3000, seconds !== null ? seconds * 1000 : Number.isFinite(date) ? date - wall() : 3000);
  }
  async function request(fetcher, signal, {retryDenied = true, retryTransient = true, waitBudgetMs = maxWaitMs, rateRetries = maxRateRetries, label = null, scope = null, stopSignal = null, onAttempt = null} = {}) {
    if (!Number.isSafeInteger(waitBudgetMs) || waitBudgetMs < 0 || !Number.isSafeInteger(rateRetries) || rateRetries < 0) throw new Error('Invalid proxy retry budget');
    let limitRetries = 0, transientRetries = 0, deniedRetries = 0, waitedMs = 0, resumed = false;
    const context = label ? ` [${label}]` : '';
    const signals = [signal, stopSignal].filter(Boolean);
    const budget = {left: () => waitBudgetMs - waitedMs, spend: ms => { waitedMs += Math.max(0, ms); }, status: null, label};
    // Retry allowance belongs to this lookup. Cooldowns remain coordinated across
    // concurrent lookups, but one resource cannot disable retries for the scan.
    function scheduleCooldown(delay, sourceScoped) {
      const until = now() + delay;
      // A source's cooldown is remembered even when this request cannot wait for it: the next
      // requests of that source are not sent before it ends (they wait or fail at once).
      if (sourceScoped) scopes.set(scope, Math.max(scopeUntil(scope), until));
      if (delay > waitBudgetMs - waitedMs) {
        warn(`Proxy retry wait budget exhausted${context}: another ${Math.ceil(delay / 1000)}s would exceed this request's budget. Continuing with cached data when available; other requests retain their retries.`);
        return false;
      }
      if (sourceScoped) return true; // waited for (and counted) in acquire
      waitedMs += delay;
      blockedUntil = Math.max(blockedUntil, until);
      next = Math.max(next, blockedUntil);
      return true;
    }
    let lastLimited = null;
    for (;;) {
      for (const s of signals) if (s.aborted) { if (lastLimited?.status === 200) return lastLimited; throw reasonOf(s); }
      if (!(await acquire(signals, scope, budget))) {
        next = now();
        if (lastLimited && (!skipped || lastLimited.status===200)) return lastLimited;
        if(skipped){const error=new Error('Proxy rate-limit retry skipped by user.');error.code='PROXY_RETRY_SKIPPED';if(lastLimited)error.status=lastLimited.status;throw error;}
        continue;
      }
      let response, transportError;
      try { response=await fetcher(); }
      catch(error) {
        if(signal?.aborted)throw abortError();
        // A connection that died while the machine slept: send it again once, at once.
        if(error?.code==='SYSTEM_RESUMED' && !resumed){resumed=true;continue;}
        if(error?.name==='AbortError' || error?.code==='SCAN_TIME_BUDGET' || error?.code==='SOURCE_TIME_BUDGET')throw error;
        await onAttempt?.({error});
        if(lastLimited?.status===200)return lastLimited;
        if (!retryTransient || skipped || error?.code === 'PROXY_RETRY_SKIPPED') throw error;
        transportError = error;
      }
      const code = await serviceCode(response);
      if (response) await onAttempt?.({response});
      const tag = response?.headers?.get?.('x-fad-proxy');
      const ownQuota = code === 'upstream_quota';
      const limited = response?.status === 429 || (retryDenied && response?.status === 503 && tag === 'denied');
      // The key's hourly allowance holds back no other request: answers the proxy holds still come.
      const sourceScoped = scope != null && !ownQuota && (!!tag || SOURCE_CODES.has(code));
      if (!limited || FINAL_CODES.has(code)) {
        if (skipped || !retryTransient || FINAL_CODES.has(code) || (!transportError && ![500,502,503,504].includes(response.status)) || transientRetries >= 2 || limitRetries + transientRetries >= rateRetries || (response?.status === 503 && !retryDenied && tag === 'denied')) {
          if (response?.status === 503 && tag === 'denied' && !ownQuota) scheduleSilently(response, sourceScoped);
          // A Retry-After the service sets on a failure of its own or of a source is honoured by the
          // next requests even when this one does not wait for it.
          else if (RETRY_AFTER_CODES.has(code) && response.headers?.get?.('retry-after')) scheduleSilently(response, sourceScoped, !sourceScoped);
          if (transportError) throw transportError;
          if(response.status!==200 && lastLimited?.status===200)return lastLimited;
          if (lastLimited?.body && !lastLimited.body.locked) void lastLimited.body.cancel().catch(()=>{});
          return response;
        }
        const delay = response ? delayFrom(response) : 3000;
        if (!scheduleCooldown(delay, sourceScoped)) {
          if (transportError) throw transportError;
          return lastLimited?.status===200 ? lastLimited : response;
        }
        transientRetries++;
        const failure = transportError ? 'transport failure' : `HTTP ${response.status}`;
        warn(`Proxy unavailable${context} (${failure}): waiting ${Math.ceil(delay / 1000)}s before retrying (retry ${transientRetries}/${Math.min(2, rateRetries)} transient retries).`);
        if (response?.body && !response.body.locked) void response.body.cancel().catch(() => {});
        continue;
      }
      budget.status = response.status;
      if (skipped) {
        // A provider admission denial may leave other cached resources usable.
        // A global 429 still receives a minimum probe interval, without retries.
        if (response.status === 429) next = Math.max(next, now() + 1000);
        return response.status !== 200 && lastLimited?.status === 200 ? lastLimited : response;
      }
      const delay = delayFrom(response);
      // An admission denial means the proxy's budget towards the source is spent: two retries
      // at most, as for an outage; a 429 asks to slow down and is retried within the budget.
      const denial = response.status === 503;
      if (limitRetries + transientRetries >= rateRetries || (denial && deniedRetries >= 2)) { if (!ownQuota) scheduleSilently(response, sourceScoped); return response.status !== 200 && lastLimited?.status === 200 ? lastLimited : response; }
      if (ownQuota) {
        // This key's hourly allowance: this request waits when its budget allows, alone. Said once
        // per scan by the caller (lib/providers/index.js), not once per request.
        if (delay > waitBudgetMs - waitedMs) return response.status !== 200 && lastLimited?.status === 200 ? lastLimited : response;
        limitRetries++; deniedRetries++; waitedMs += delay;
        warn(`Proxy: this key's hourly allowance of upstream requests is spent${context}: waiting ${Math.ceil(delay / 1000)}s before retrying.`);
        if (await wait(delay, signals, true) === false) return response;
        if (response.body && !response.body.locked) void response.body.cancel().catch(() => {});
        continue;
      }
      limitRetries++;
      if (denial) deniedRetries++;
      if (!scheduleCooldown(delay, sourceScoped)) return response.status !== 200 && lastLimited?.status === 200 ? lastLimited : response;
      const reason = response.status === 503 ? 'Proxy upstream request temporarily deferred' : 'Proxy rate limit';
      warn(`${reason}${context} (HTTP ${response.status}): waiting ${Math.ceil(delay / 1000)}s before retrying (retry ${limitRetries + transientRetries}/${rateRetries} for this request).${process.stdin?.isTTY?' Press S or Esc to skip retries.':''}`);
      if (lastLimited?.body && !lastLimited.body.locked) void lastLimited.body.cancel().catch(()=>{});
      lastLimited = response;
      if (response.body && !response.body.locked) void response.body.cancel().catch(() => {});
    }
    // A refusal returned without retry still tells the next requests of its source when to come back.
    function scheduleSilently(response, sourceScoped, global = false) {
      const until = now() + delayFrom(response);
      if (sourceScoped) scopes.set(scope, Math.max(scopeUntil(scope), until));
      else if (global) blockedUntil = Math.max(blockedUntil, until);
    }
  }
  return { request, cooldown: scope => Math.max(0, scopeUntil(scope) - now()) };
}
function ttySkipSubscription(skip, input=process.stdin, signalInterrupt=()=>process.kill(process.pid,'SIGINT')) {
  if(!input?.isTTY || typeof input.setRawMode!=='function')return null;
  const wasRaw=!!input.isRaw,wasPaused=input.isPaused();
  const parser=new (require('node:stream').PassThrough)();require('node:readline').emitKeypressEvents(parser);
  let multi=false,disposed=false;
  const dispose=()=>{if(disposed)return;disposed=true;input.removeListener('data',onData);parser.removeAllListeners('keypress');parser.destroy();if(!wasRaw && input.isRaw)input.setRawMode(false);if(wasPaused)input.pause();};
  parser.on('keypress',(str,key)=>{if(key?.ctrl && key.name==='c' && !wasRaw){dispose();signalInterrupt();return;}if(key?.name==='escape'||(!multi&&(str==='s'||str==='S')))skip();});
  const onData=chunk=>{const text=String(chunk);multi=text.length>1 && !text.startsWith('\u001b');parser.write(chunk);multi=false;};
  try{if(!wasRaw)input.setRawMode(true);input.on('data',onData);if(wasPaused)input.resume();}
  catch{dispose();return null;}
  return dispose;
}
module.exports = { createProxyThrottle, ttySkipSubscription };
