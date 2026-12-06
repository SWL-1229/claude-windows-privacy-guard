// Installed only through Claude's official local main-process debugger.
// Uses Electron's native policy and read-only evaluation APIs; never replaces
// page WebRTC/Intl/Date/navigator APIs or reads cookies, DOM, or credentials.
(function installNativeRtc(config) {
  'use strict';
  const E = process.mainModule.require('electron');
  const fs = process.getBuiltinModule('fs');
  const key = Symbol.for('claude.network.guard.native.rtc.v1');
  const policy = 'disable_non_proxied_udp';
  if (!config || config.pid !== process.pid || !/^[0-9a-f]{16}$/.test(config.creation) ||
      !/^[0-9a-f]{32}$/.test(config.nonce) || !/^[0-9a-f]{64}$/.test(config.sourceSha256) ||
      config.output!==__CLAUDE_GUARD_RTC_OUTPUT__) {
    throw Error('rtc_configuration_invalid');
  }
  const prior = globalThis[key];
  if (prior && prior.nonce !== config.nonce) throw Error('rtc_existing_generation');
  if (prior) return prior.summary();

  const pageExpr = '({nonce:' + JSON.stringify(config.nonce) +
    ',origin:location.origin,topFrame:self===top,' +
    'timeZone:Intl.DateTimeFormat().resolvedOptions().timeZone,' +
    'language:navigator.language,' +
    'januaryOffset:new Date("2026-01-15T12:00:00Z").getTimezoneOffset(),' +
    'julyOffset:new Date("2026-07-15T12:00:00Z").getTimezoneOffset(),' +
    'epoch:Date.now()})';

  let writes = 0, failures = 0, writeFailures = 0, pagePolls = 0, pageErrors = 0;
  let inFlight = false;
  let retryTimer = null;
  const lastMeta = new Map();

  const apply = w => { if (!w.isDestroyed()) w.setWebRTCIPHandlingPolicy(policy); };
  // Event is synchronous; new Electron web contents receive the policy before
  // this listener returns. External applications and non-Electron workers are
  // not claimed as covered.
  const listener = (_event, w) => { try { apply(w); } catch { failures++; } };
  E.app.on('web-contents-created', listener);
  try { for (const w of E.webContents.getAllWebContents()) apply(w); }
  catch (e) { E.app.removeListener('web-contents-created', listener); throw e; }

  const isClaudeTarget = w => {
    try {
      const u = w.getURL() || '';
      return u === 'https://claude.ai' || u.startsWith('https://claude.ai/');
    } catch { return false; }
  };

  const summary = () => {
    const contents = E.webContents.getAllWebContents().filter(w => !w.isDestroyed());
    const rows = contents.map(w => ({ id: w.id, policy: w.getWebRTCIPHandlingPolicy() }));
    const claudeIds = contents.filter(isClaudeTarget).map(w => w.id);
    const liveClaudeSet = new Set(claudeIds);
    for (const id of Array.from(lastMeta.keys())) {
      if (!liveClaudeSet.has(id)) lastMeta.delete(id);
    }
    const pageMetadata = [];
    for (const id of claudeIds) {
      const item = lastMeta.get(id);
      if (item) pageMetadata.push(item);
    }
    const attached = E.app.listeners('web-contents-created').includes(listener);
    return {
      schema: 1,
      kind: 'native-electron-rtc-policy-v1',
      pid: process.pid,
      creation: config.creation,
      nonce: config.nonce,
      sourceSha256: config.sourceSha256,
      listenerAttached: attached,
      ok: failures === 0 && attached && rows.length > 0 && rows.every(r => r.policy === policy),
      policy,
      webContents: rows,
      claudeWebContents: claudeIds,
      pageMetadata,
      pagePolls,
      pageErrors,
      failures,
      writes,
      writeFailures,
      epoch: Date.now()
    };
  };

  const writeSnapshot = retry => {
    const attempt = typeof retry === 'number' ? retry : 0;
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    let temp;
    try {
      const value = summary();
      temp = config.output + '.' + config.nonce + '.tmp';
      fs.writeFileSync(temp, JSON.stringify(value), { encoding: 'utf8', flag: 'w' });
      fs.renameSync(temp, config.output);
      writes++;
    } catch (e) {
      if (temp) { try { fs.unlinkSync(temp); } catch {} }
      const code = e && e.code;
      if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && attempt < 2) {
        retryTimer = setTimeout(() => { retryTimer = null; writeSnapshot(attempt + 1); }, 25);
        retryTimer.unref();
        return;
      }
      writeFailures++;
    }
  };

  const evalBounded = w => new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(Error('page_eval_timeout'));
    }, 1000);
    timer.unref();
    w.executeJavaScript(pageExpr, false).then(
      val => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(val);
      },
      err => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    );
  });

  const pollPages = async () => {
    if (inFlight) return;
    inFlight = true;
    try {
      const targets = E.webContents.getAllWebContents().filter(w => !w.isDestroyed() && isClaudeTarget(w));
      const targetIds = new Set(targets.map(w => w.id));
      for (const id of Array.from(lastMeta.keys())) {
        if (!targetIds.has(id)) lastMeta.delete(id);
      }
      for (const w of targets) {
        if (w.isDestroyed() || !isClaudeTarget(w)) {
          lastMeta.delete(w.id);
          continue;
        }
        try {
          const val = await evalBounded(w);
          if (!w.isDestroyed() && isClaudeTarget(w) && val && typeof val === 'object' &&
              val.nonce === config.nonce && typeof val.epoch === 'number') {
            lastMeta.set(w.id, {
              id: w.id,
              metadata: {
                nonce: val.nonce,
                origin: val.origin,
                topFrame: val.topFrame,
                timeZone: val.timeZone,
                language: val.language,
                januaryOffset: val.januaryOffset,
                julyOffset: val.julyOffset,
                epoch: val.epoch
              }
            });
            pagePolls++;
          } else {
            pageErrors++;
          }
        } catch {
          pageErrors++;
        }
      }
      writeSnapshot(0);
    } finally {
      inFlight = false;
    }
  };

  const tick = () => {
    if (inFlight) {
      writeSnapshot(0);
      return;
    }
    void pollPages();
  };

  const interval = setInterval(tick, 250);
  interval.unref();
  const value = { nonce: config.nonce, summary, listener, interval };
  Object.defineProperty(globalThis, key, { value, configurable: false, writable: false });
  writeSnapshot(0);
  void pollPages();
  return summary();
})
