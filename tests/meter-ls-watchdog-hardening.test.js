'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const meterMain = require('../lib/meter-main');
const meterEnhance = require('../lib/meter-enhance');
const collector = require('../lib/meter-collector');
const storage = require('../lib/meter-storage');
const modularInstaller = require('../lib/modular-installer');
const macUtils = require('../lib/macos-binary-utils');
const uiFeedback = require('../src/renderer/ui-feedback');
const sidebarRecent = require('../src/renderer/sidebar-recent');
const composerDrafts = require('../src/renderer/composer-drafts');

const ROOT = path.resolve(__dirname, '..');

function mkTmpDir(t, prefix = 'ag-ls-hardening-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  });
  return dir;
}

test('Pending Send Vault: enforces persistence and includeAttachments privacy switches, stays hidden from normal draft list/count, and expires after 20m TTL', (t) => {
  const tmp = mkTmpDir(t, 'ag-vault-');
  const agDir = path.join(tmp, '.antigravity');
  fs.mkdirSync(agDir, { recursive: true });
  const opts = { agDir };
  const payloadBytes = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02, 0x03
  ]);

  const normalAttach = collector.handleComposerDraftFile(
    {
      action: 'attach',
      scopeKey: 'session:11111111-1111-4111-8111-111111111111',
      name: 'secret.png',
      data: payloadBytes
    },
    opts
  );
  assert.equal(normalAttach.ok, false);

  const vaultScope = 'vault:11111111-1111-4111-8111-111111111111';
  const blockedAttachDefault = collector.handleComposerDraftFile(
    {
      action: 'attach',
      scopeKey: vaultScope,
      name: 'screenshot.png',
      data: payloadBytes
    },
    opts
  );
  assert.equal(blockedAttachDefault.ok, false);
  assert.equal(blockedAttachDefault.error, 'disabled');

  const blockedSaveDefault = collector.handleComposerDraftsAction(
    {
      action: 'save',
      scopeKey: vaultScope,
      text: 'Must not persist while draft persistence is off'
    },
    opts
  );
  assert.equal(blockedSaveDefault.ok, false);
  assert.equal(blockedSaveDefault.error, 'disabled');

  collector.savePluginSettings(
    {
      composerDraftPersistenceEnabled: true,
      uiPreferences: {
        composerDraftPolicy: {
          includeAttachments: false
        }
      }
    },
    opts
  );
  const blockedAttachPrivacyOff = collector.handleComposerDraftFile(
    {
      action: 'attach',
      scopeKey: vaultScope,
      name: 'screenshot.png',
      data: payloadBytes
    },
    opts
  );
  assert.equal(blockedAttachPrivacyOff.ok, false);
  assert.equal(blockedAttachPrivacyOff.error, 'disabled');

  collector.savePluginSettings(
    {
      composerDraftPersistenceEnabled: true,
      uiPreferences: {
        composerDraftPolicy: {
          includeAttachments: true
        }
      }
    },
    opts
  );
  const vaultAttach = collector.handleComposerDraftFile(
    {
      action: 'attach',
      scopeKey: vaultScope,
      name: 'screenshot.png',
      data: payloadBytes
    },
    opts
  );
  assert.equal(
    vaultAttach.ok,
    true,
    `expected vault attach ok, got: ${JSON.stringify(vaultAttach)}`
  );
  assert.ok(Array.isArray(vaultAttach.files) && vaultAttach.files.length === 1);

  const saved = collector.handleComposerDraftsAction(
    {
      action: 'save',
      scopeKey: vaultScope,
      text: 'Please fix the crash right away',
      files: vaultAttach.files
    },
    opts
  );
  assert.equal(saved.ok, true);
  assert.equal(saved.count, 0, 'vault:* entries must not inflate normal draft count');

  const listed = collector.handleComposerDraftsAction({ action: 'get' }, opts);
  assert.equal(listed.ok, true);
  assert.equal(listed.count, 0);
  assert.equal(Object.hasOwn(listed.drafts || {}, vaultScope), false);

  const loaded = collector.handleComposerDraftsAction(
    { action: 'get', scopeKey: vaultScope },
    opts
  );
  assert.equal(loaded.ok, true);
  assert.equal(loaded.draft?.text, 'Please fix the crash right away');
  assert.equal(loaded.draft?.files?.length, 1);

  const expiredMap = collector.sanitizeComposerDraftsMap(
    { [vaultScope]: { text: 'old pending send', updatedAt: Date.now() - 25 * 60 * 1000 } },
    Date.now(),
    { includeAttachments: true }
  );
  assert.equal(Object.hasOwn(expiredMap, vaultScope), false);
});

test('Pending Send Reconciliation: verifyPendingSendOnOrigin distinguishes persisted, not_found, and unknown turns without double-send risk', async () => {
  const cid = '22222222-2222-4222-8222-222222222222';
  const promptText = 'Refactor the lock file heartbeat sidecar cleanly';

  const persisted = await meterMain.verifyPendingSendOnOrigin(
    'http://127.0.0.1:43210',
    { cascadeId: cid, promptText, sentAtMs: Date.now() - 5000 },
    {
      _callRpc: async (method) => {
        if (method === 'GetCascadeTrajectory') return { numTotalSteps: 2 };
        if (method === 'GetCascadeTrajectorySteps') {
          return {
            steps: [
              { type: 'CORTEX_STEP_TYPE_USER_INPUT', userInput: { userResponse: promptText } }
            ]
          };
        }
        return {};
      }
    }
  );
  assert.equal(persisted.ok, true);
  assert.equal(persisted.status, 'persisted');

  const persistedFallback = await meterMain.verifyPendingSendOnOrigin(
    'http://127.0.0.1:43210',
    { cascadeId: cid, text: promptText, sentAt: Date.now() - 5000 },
    {
      _callRpc: async (method) => {
        if (method === 'GetCascadeTrajectorySteps') {
          return {
            steps: [
              { type: 'CORTEX_STEP_TYPE_USER_INPUT', userInput: { userResponse: promptText } }
            ]
          };
        }
        return {};
      }
    }
  );
  assert.equal(persistedFallback.ok, true);
  assert.equal(persistedFallback.status, 'persisted');

  const notFound = await meterMain.verifyPendingSendOnOrigin(
    'http://127.0.0.1:43210',
    { cascadeId: cid, promptText, sentAtMs: Date.now() - 5000 },
    {
      _callRpc: async (method) => {
        if (method === 'GetCascadeTrajectory') return { numTotalSteps: 1 };
        if (method === 'GetCascadeTrajectorySteps') {
          return {
            steps: [
              {
                type: 'CORTEX_STEP_TYPE_USER_INPUT',
                userInput: { userResponse: 'Earlier unrelated question' }
              }
            ]
          };
        }
        return {};
      }
    }
  );
  assert.equal(notFound.ok, true);
  assert.equal(notFound.status, 'not_found');

  const unknown = await meterMain.verifyPendingSendOnOrigin(
    'http://127.0.0.1:43210',
    { cascadeId: cid, promptText, sentAtMs: Date.now() - 5000 },
    {
      _callRpc: async () => {
        throw new Error('ECONNREFUSED');
      }
    }
  );
  assert.equal(unknown.status, 'unknown');
});

test('Console Watchdog Trust Boundary: rejects non-warn/error, subframes, sourceId spoofing, non-loopback origins, and alternating-kind cooldown bypass', () => {
  meterMain.resetLsWatchdogStateForTest();
  const sentAlerts = [];
  const mainFrame = { url: 'http://127.0.0.1:45678/workbench' };
  const subFrame = { url: 'https://evil.example/iframe' };
  const fakeWc = {
    id: 42,
    mainFrame,
    isDestroyed: () => false,
    getURL: () => 'http://127.0.0.1:45678/workbench',
    send: (ch, payload) => sentAlerts.push({ ch, payload })
  };

  assert.equal(
    meterMain.handleRendererConsoleForLsWatchdog(
      fakeWc,
      'conversation_start_confirmation_timed_out',
      { level: 1, frame: mainFrame, now: 100000, captureSnapshot: false }
    ),
    null
  );
  assert.equal(
    meterMain.handleRendererConsoleForLsWatchdog(
      fakeWc,
      'conversation_start_confirmation_timed_out',
      { level: 3, frame: subFrame, now: 100000, captureSnapshot: false }
    ),
    null
  );

  assert.equal(
    meterMain.isTrustedMainFrameConsoleEvent(fakeWc, null, 'https://evil.example/iframe.js'),
    false
  );
  assert.equal(
    meterMain.isTrustedMainFrameConsoleEvent(fakeWc, null, 'data:text/javascript,console.error(1)'),
    false
  );
  assert.equal(
    meterMain.isTrustedMainFrameConsoleEvent(fakeWc, null, 'blob:https://evil.example/123'),
    false
  );
  assert.equal(
    meterMain.isTrustedMainFrameConsoleEvent(fakeWc, null, 'http://127.0.0.1:59999/other-port.js'),
    false
  );
  assert.equal(
    meterMain.isTrustedMainFrameConsoleEvent(fakeWc, null, 'http://127.0.0.1:45678/main.js'),
    true
  );
  assert.equal(
    meterMain.isTrustedMainFrameConsoleEvent(
      fakeWc,
      null,
      'vscode-file://vscode-app/out/vs/workbench.js'
    ),
    true
  );

  const evilWc = {
    id: 43,
    mainFrame: { url: 'https://evil.example/' },
    isDestroyed: () => false,
    getURL: () => 'https://evil.example/',
    send: (ch, payload) => sentAlerts.push({ ch, payload })
  };
  assert.equal(
    meterMain.handleRendererConsoleForLsWatchdog(
      evilWc,
      'conversation_start_confirmation_timed_out',
      { level: 3, enforceTrustedOrigin: true, now: 100000, captureSnapshot: false }
    ),
    null
  );
  assert.equal(sentAlerts.length, 0);

  const valid1 = meterMain.handleRendererConsoleForLsWatchdog(
    fakeWc,
    'conversation_start_confirmation_timed_out',
    { level: 2, frame: mainFrame, now: 100000, captureSnapshot: false }
  );
  assert.ok(valid1 && valid1.cleared === false && valid1.kind === 'start_confirmation_timed_out');
  assert.equal(sentAlerts.length, 1);

  const alternating = meterMain.handleRendererConsoleForLsWatchdog(
    fakeWc,
    'Executor has not processed the previous input yet',
    { level: 3, frame: mainFrame, now: 101000, captureSnapshot: false }
  );
  assert.equal(alternating?.throttled, true);
  assert.equal(sentAlerts.length, 1);
  meterMain.resetLsWatchdogStateForTest();
});

test('4-Tier Fail-Closed LS Restart: app-quitting guard, NO_SCOPED_LS_TARGET refusal, Tier 2/3 lsReady=false preservation, PID+TTL planned restart, and descendant tree isolation', async () => {
  meterMain.resetLsWatchdogStateForTest();

  const quitRes = await meterMain.restartCurrentHostLanguageServer({
    getAppQuitting: () => true
  });
  assert.equal(quitRes.ok, false);
  assert.equal(quitRes.code, 'HOST_APP_QUITTING');

  let globalKillCalled = false;
  const failClosedRes = await meterMain.restartCurrentHostLanguageServer({
    senderOrigin: 'http://127.0.0.1:49999',
    parentPid: 999999,
    restartCooldownMs: 0,
    _detectHostLs: () => null,
    _discoverLiveDaemonHubs: () => [],
    enhanceModule: {
      restartLanguageServersAsync: async (opts) => {
        if (!opts.onlyCurrentHostChildren && (!opts.targetPids || opts.targetPids.length === 0)) {
          globalKillCalled = true;
        }
        return { ok: true, killed: [], deferred: false };
      }
    }
  });
  assert.equal(globalKillCalled, false);
  assert.equal(failClosedRes.ok, false);
  assert.equal(failClosedRes.code, 'NO_SCOPED_LS_TARGET');

  meterMain.resetLsWatchdogStateForTest();
  const fakeWc = {
    id: 77,
    mainFrame: { url: 'http://127.0.0.1:45678/' },
    isDestroyed: () => false,
    getURL: () => 'http://127.0.0.1:45678/',
    send: () => {}
  };
  meterMain.handleRendererConsoleForLsWatchdog(
    fakeWc,
    'conversation_start_confirmation_timed_out',
    { level: 3, frame: fakeWc.mainFrame, now: 200000, captureSnapshot: false }
  );
  assert.ok(meterMain.getActiveLsHealthAlertState());

  let observedRestartOpts = null;
  const notReadyRes = await meterMain.restartCurrentHostLanguageServer({
    senderOrigin: 'http://127.0.0.1:45678',
    includeCli: true,
    restartCooldownMs: 0,
    _detectHostLs: () => null,
    _discoverLiveDaemonHubs: () => [{ origin: 'http://127.0.0.1:45678', pid: 55432 }],
    enhanceModule: {
      restartLanguageServersAsync: async (opts) => {
        observedRestartOpts = opts;
        return { ok: true, killed: ['language_server_windows_x64.exe#55432'] };
      }
    },
    awaitReadyFn: async () => ({ ready: false, waitedMs: 1200, reason: 'rpc_timeout' })
  });
  assert.equal(observedRestartOpts.includeCli, false);
  assert.deepEqual(observedRestartOpts.targetPids, [55432]);
  assert.equal(notReadyRes.ok, false);
  assert.equal(notReadyRes.lsReady, false);
  assert.ok(meterMain.getActiveLsHealthAlertState());

  const tier3NotReady = await meterMain.restartCurrentHostLanguageServer({
    senderOrigin: 'http://127.0.0.1:45678',
    restartCooldownMs: 0,
    awaitLsReady: true,
    lsReadyTimeoutMs: 250,
    lsReadyPollMs: 50,
    _detectHostLs: () => null,
    _discoverLiveDaemonHubs: () => [],
    _verifyLsRpcReady: async () => false,
    enhanceModule: {
      restartLanguageServersAsync: async () => ({
        ok: true,
        killed: ['language_server#4321'],
        killedPids: [4321]
      })
    }
  });
  assert.equal(tier3NotReady.ok, false);
  assert.equal(tier3NotReady.lsReady, false);
  assert.ok(meterMain.getActiveLsHealthAlertState());
  meterMain.resetLsWatchdogStateForTest();

  const sampleLs = `
async function startLanguageServer(port, csrf, options = {}) {
  const args = [];
  let spawnCmd = 'ls';
}
function checkExit(handle, code, signal) {
  const LS_RESTART_EXIT_CODE = 42;
  const isSelfRestart = code === LS_RESTART_EXIT_CODE && !signal;
  return isSelfRestart;
}`;
  const inj = modularInstaller.injectCustomModelsLsHook(sampleLs);
  assert.equal(inj.injected, true);
  const sandbox = { global: {}, Date };
  vm.runInNewContext(inj.source, sandbox);
  sandbox.global.__AG_METER_PLANNED_LS_RESTART__ = { pid: 5555, expiresAt: Date.now() + 10000 };
  assert.equal(sandbox.checkExit({ pid: 9999 }, 1, null), false);
  assert.equal(sandbox.global.__AG_METER_PLANNED_LS_RESTART__?.pid, 5555);
  assert.equal(sandbox.checkExit({ pid: 5555 }, 1, null), true);
  assert.equal(sandbox.global.__AG_METER_PLANNED_LS_RESTART__, false);
  sandbox.global.__AG_METER_PLANNED_LS_RESTART__ = { pid: 5555, expiresAt: Date.now() - 1000 };
  assert.equal(sandbox.checkExit({ pid: 5555 }, 1, null), false);
  assert.equal(sandbox.global.__AG_METER_PLANNED_LS_RESTART__, false);

  const cleaned = modularInstaller.cleanLanguageServerSource(inj.source);
  assert.equal(cleaned.includes('AG_CV_PLANNED_RESTART'), false);
  assert.match(cleaned, /const isSelfRestart = code === LS_RESTART_EXIT_CODE && !signal;/);

  const procList = [
    { pid: 100, ppid: 1, cmd: 'Antigravity' },
    { pid: 200, ppid: 100, cmd: 'Antigravity Helper' },
    { pid: 300, ppid: 200, cmd: 'language_server_linux_x64' },
    { pid: 400, ppid: 1, cmd: 'Antigravity (other instance)' },
    { pid: 500, ppid: 400, cmd: 'language_server_linux_x64' }
  ];
  const descendants = meterEnhance._collectDescendantPidsForTest(procList, 100);
  assert.equal(descendants.has(200), true);
  assert.equal(descendants.has(300), true);
  assert.equal(descendants.has(400), false);
  assert.equal(descendants.has(500), false);

  const parsedMac = macUtils.parsePsOutput(
    '  300   200 Sun Dec 27 10:00:00 2026 /Applications/Antigravity.app/Contents/MacOS/language_server_macos_arm64\n'
  );
  assert.equal(parsedMac.length, 1);
  assert.equal(parsedMac[0].pid, 300);
  assert.equal(parsedMac[0].ppid, 200);
});

test('Stubborn Child Escalation: real child process ignoring SIGTERM is cleanly terminated via graceful-to-force escalation', async (t) => {
  const { spawn } = require('node:child_process');
  const tmp = mkTmpDir(t, 'ag-stubborn-child-');
  const stub = spawn(
    process.execPath,
    ['-e', 'process.on("SIGTERM", () => {}); setInterval(() => {}, 1000);'],
    { stdio: 'ignore', windowsHide: true }
  );
  const stubPid = stub.pid;
  assert.ok(Number.isInteger(stubPid) && stubPid > 0);
  t.after(() => {
    try {
      process.kill(stubPid, 'SIGKILL');
    } catch {}
  });
  await new Promise((r) => setTimeout(r, 150));
  const exitP = new Promise((resolve) => stub.once('exit', () => resolve(true)));
  const killRes = await meterEnhance.restartLanguageServersAsync({
    platform: process.platform,
    includeCli: false,
    targetPids: [stubPid],
    gracefulWaitMs: 200,
    ...(process.platform === 'win32'
      ? {
          _queryWindowsProcessesSync: () => [
            {
              pid: stubPid,
              parentPid: process.pid,
              name: 'language_server_windows_x64.exe',
              exePath: path.join(tmp, 'language_server_windows_x64.exe')
            }
          ],
          hostDir: tmp
        }
      : {
          _listMacProcessesAsync: async () => [
            {
              pid: stubPid,
              ppid: process.pid,
              path: '/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm64'
            }
          ],
          _listLinuxProcessesAsync: async () => [
            {
              pid: stubPid,
              ppid: process.pid,
              path: '/opt/antigravity/resources/app/extensions/antigravity/bin/language_server_linux_x64'
            }
          ],
          knownPaths: [
            '/opt/antigravity/resources/app/extensions/antigravity/bin/language_server_linux_x64'
          ]
        })
  });
  assert.equal(killRes.ok, true);
  assert.equal(killRes.killed.length, 1);
  const exited = await Promise.race([exitP, new Promise((r) => setTimeout(() => r(false), 5000))]);
  assert.equal(exited, true);
});

test('Silent Hang Probe: buildLastStepSignature sensitivity & checkLanguageServerHealthAndSilentHang disambiguates all 5 health states', async () => {
  const sig1 = collector.buildLastStepSignature({
    type: 'CORTEX_STEP_TYPE_RUN_COMMAND',
    status: 'CORTEX_STEP_STATUS_RUNNING',
    runCommand: { output: 'line1' },
    updatedAt: '2026-01-01T00:00:01Z'
  });
  const sig2 = collector.buildLastStepSignature({
    type: 'CORTEX_STEP_TYPE_RUN_COMMAND',
    status: 'CORTEX_STEP_STATUS_RUNNING',
    runCommand: { output: 'line1\nline2-more-output' },
    updatedAt: '2026-01-01T00:00:05Z'
  });
  assert.ok(sig1 && sig2);
  assert.notEqual(sig1, sig2);

  const cid = '55555555-5555-4555-8555-555555555555';
  const origin = 'http://127.0.0.1:44444';

  meterMain.resetLsWatchdogStateForTest();
  let probeCalls = 0;
  const unresp = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: cid, stalledMs: 95000, expectedRunning: true },
    {
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async () => {
        probeCalls += 1;
        throw new Error('ETIMEDOUT');
      }
    }
  );
  assert.equal(probeCalls, 2);
  assert.equal(unresp.state, 'ls_rpc_unresponsive');
  assert.equal(unresp.unresponsive, true);

  let transientCount = 0;
  const transientOk = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: cid, stalledMs: 95000, expectedRunning: false },
    {
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async () => {
        transientCount += 1;
        if (transientCount === 1) throw new Error('EAGAIN');
        return { workingDirectories: [] };
      }
    }
  );
  assert.equal(transientOk.state, 'healthy');

  const completed = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: cid, stalledMs: 95000, lastStepCount: 5, expectedRunning: true },
    {
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async (method) =>
        method === 'GetCascadeTrajectory'
          ? { status: 'CASCADE_RUN_STATUS_COMPLETED', numTotalSteps: 5 }
          : {}
    }
  );
  assert.equal(completed.state, 'healthy');

  const progressing = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: cid, stalledMs: 95000, lastStepCount: 5, expectedRunning: true },
    {
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async (method) =>
        method === 'GetCascadeTrajectory'
          ? { status: 'CASCADE_RUN_STATUS_RUNNING', numTotalSteps: 6 }
          : {}
    }
  );
  assert.equal(progressing.state, 'progressing');

  const childRunning = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: cid, stalledMs: 95000, lastStepCount: 5, expectedRunning: true },
    {
      probeDelayMs: 0,
      emitAlert: false,
      _captureSnapshot: async () => ({ childCount: 2, processes: [] }),
      _callRpc: async (method) =>
        method === 'GetCascadeTrajectory'
          ? { status: 'CASCADE_RUN_STATUS_RUNNING', numTotalSteps: 5 }
          : {}
    }
  );
  assert.equal(childRunning.state, 'active_child_process');
  assert.equal(childRunning.unresponsive, false);

  const stalled = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: cid, stalledMs: 95000, lastStepCount: 5, expectedRunning: true },
    {
      probeDelayMs: 0,
      emitAlert: false,
      _captureSnapshot: async () => ({ childCount: 0, processes: [] }),
      _callRpc: async (method) =>
        method === 'GetCascadeTrajectory'
          ? { status: 'CASCADE_RUN_STATUS_RUNNING', numTotalSteps: 5 }
          : {}
    }
  );
  assert.equal(stalled.state, 'silent_turn_stalled');
  assert.equal(stalled.stalled, true);
});

test('UI Health Banner & Main Wiring: keeps banner visible on lsReady=false, supports silent_turn_stalled, and preserves safe console unwrap & flush barrier', async () => {
  const nodesById = new Map();
  const makeEl = (tag) => {
    const attrs = new Map();
    const listeners = new Map();
    const classes = new Set();
    const el = {
      tagName: String(tag || 'div').toUpperCase(),
      nodeType: 1,
      children: [],
      hidden: false,
      disabled: false,
      textContent: '',
      className: '',
      isConnected: true,
      style: {},
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        contains: (c) => classes.has(c)
      },
      setAttribute: (k, v) => {
        attrs.set(k, String(v));
        if (k === 'id') nodesById.set(String(v), el);
      },
      getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
      hasAttribute: (k) => attrs.has(k),
      removeAttribute: (k) => attrs.delete(k),
      appendChild: (child) => {
        if (child.id) nodesById.set(child.id, child);
        el.children.push(child);
        return child;
      },
      contains: (target) => target === el || el.children.some((c) => c.contains?.(target)),
      querySelector: (sel) => {
        const match = (node) => {
          if (sel.startsWith('.')) {
            return String(node.className || '')
              .split(/\s+/)
              .includes(sel.slice(1));
          }
          const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(sel);
          if (m) return node.getAttribute?.(m[1]) === m[2];
          return false;
        };
        const stack = [...el.children];
        while (stack.length) {
          const cur = stack.shift();
          if (match(cur)) return cur;
          if (cur.children) stack.push(...cur.children);
        }
        return null;
      },
      addEventListener: (ev, fn) => {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      click: async () => {
        for (const fn of listeners.get('click') || []) {
          await fn({ stopPropagation() {} });
        }
      }
    };
    Object.defineProperty(el, 'id', {
      get: () => attrs.get('id') || '',
      set: (v) => {
        attrs.set(String('id'), String(v));
        nodesById.set(String(v), el);
      }
    });
    return el;
  };
  const doc = {
    nodeType: 9,
    head: makeEl('head'),
    body: makeEl('body'),
    documentElement: makeEl('html'),
    activeElement: null,
    createElement: (tag) => makeEl(tag),
    getElementById: (id) => nodesById.get(id) || null,
    addEventListener: () => {}
  };
  doc.defaultView = {
    document: doc,
    addEventListener: () => {},
    requestAnimationFrame: (cb) => cb()
  };

  let restartResult = { ok: true, lsReady: false };
  const alertEl = uiFeedback.showLsHealthAlertBanner(
    { kind: 'silent_turn_stalled' },
    {
      document: doc,
      copy: {
        titleSilentStalled: 'Current chat appears stalled',
        descSilentStalled: 'No progress and no active child command.',
        restartFail: 'Restart failed'
      },
      onRestart: async () => restartResult
    }
  );
  assert.ok(alertEl);
  assert.equal(alertEl.hidden, false);
  assert.equal(alertEl.getAttribute('data-kind'), 'silent_turn_stalled');

  const restartBtn = alertEl.querySelector('[data-testid="ag-ls-health-restart-btn"]');
  await restartBtn.click();
  assert.equal(alertEl.hidden, false, 'banner must remain visible when lsReady is false');

  restartResult = { ok: true, lsReady: true };
  await restartBtn.click();
  assert.equal(alertEl.hidden, true, 'banner must dismiss once ok && lsReady !== false');

  const mainSrc = fs.readFileSync(path.join(ROOT, 'src/renderer/main.js'), 'utf8');
  assert.match(mainSrc, /ag:ls-hot-restart-before/);
  assert.match(mainSrc, /ag:composer-drafts-flush/);
  assert.match(mainSrc, /ag:ls-hot-restart-complete/);
  assert.match(mainSrc, /console\.warn === wrappedWarn/);
  assert.match(mainSrc, /console\.error === wrappedError/);
  assert.match(mainSrc, /pluginToggleGate\.register\('ls-health-watchdog'/);
  assert.match(mainSrc, /pullActiveLsHealthAlert/);
  assert.match(mainSrc, /checkLsHealth/);
});

test('Pending Send Vault Real Disk E2E: includeAttachments=true stages, restores, and cleans up vault:<scope> attachments with zero orphan .bin files', async (t) => {
  const tmp = mkTmpDir(t, 'ag-vault-realdisk-');
  const agDir = path.join(tmp, '.antigravity');
  fs.mkdirSync(agDir, { recursive: true });
  const storeOpts = { agDir };
  collector.savePluginSettings(
    {
      composerDraftPersistenceEnabled: true,
      uiPreferences: {
        composerDraftPolicy: {
          includeAttachments: true,
          autoSaveSeconds: 15,
          maxAgeDays: 7,
          maxEntries: 40,
          maxMiB: 64
        }
      }
    },
    storeOpts
  );

  const cid = '88888888-8888-4888-8888-888888888888';
  const pngBytes = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xde, 0xad, 0xbe, 0xef
  ]);
  const makeFakeFile = (name, bytes, type = 'image/png') => ({
    name,
    type,
    size: bytes.byteLength,
    arrayBuffer: async () =>
      bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
    slice: (s, e) => ({ arrayBuffer: async () => bytes.slice(s, e).buffer })
  });

  const memStore = new Map();
  const storageShim = {
    getItem: (k) => (memStore.has(k) ? memStore.get(k) : null),
    setItem: (k, v) => memStore.set(k, String(v)),
    removeItem: (k) => memStore.delete(k)
  };
  const winListeners = new Map();
  const docListeners = new Map();
  const addL = (map, ev, fn) => {
    if (!map.has(ev)) map.set(ev, []);
    map.get(ev).push(fn);
  };
  const remL = (map, ev, fn) => {
    const arr = map.get(ev);
    if (!arr) return;
    const i = arr.indexOf(fn);
    if (i >= 0) arr.splice(i, 1);
  };
  const emitL = (map, ev) => {
    for (const fn of (map.get(ev.type) || []).slice()) fn(ev);
  };

  const makeDomEl = (tag) => {
    const attrs = new Map();
    const listeners = new Map();
    const classes = new Set();
    const el = {
      tagName: String(tag || 'div').toUpperCase(),
      nodeType: 1,
      children: [],
      style: {},
      hidden: false,
      disabled: false,
      checked: false,
      open: false,
      textContent: '',
      className: '',
      isConnected: true,
      parentElement: null,
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        contains: (c) => classes.has(c)
      },
      setAttribute: (k, v) => attrs.set(k, String(v)),
      getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
      hasAttribute: (k) => attrs.has(k),
      removeAttribute: (k) => attrs.delete(k),
      appendChild: (c) => {
        if (c && typeof c === 'object') {
          c.parentElement = el;
          el.children.push(c);
        }
        return c;
      },
      append: (...items) => {
        for (const it of items) {
          if (it && typeof it === 'object') {
            it.parentElement = el;
            el.children.push(it);
          }
        }
      },
      remove: () => {
        if (el.parentElement) {
          const i = el.parentElement.children.indexOf(el);
          if (i >= 0) el.parentElement.children.splice(i, 1);
          el.parentElement = null;
        }
        el.isConnected = false;
      },
      contains: (n) => n === el || el.children.some((c) => c.contains?.(n)),
      addEventListener: (ev, fn) => addL(listeners, ev, fn),
      removeEventListener: (ev, fn) => remL(listeners, ev, fn),
      dispatchEvent: (ev) => {
        emitL(listeners, ev);
        return true;
      },
      focus: () => {},
      showModal: () => {
        el.open = true;
        attrs.set('open', '');
      },
      close: () => {
        el.open = false;
        attrs.delete('open');
        emitL(listeners, { type: 'close' });
      },
      querySelector: (sel) => {
        const match = (n) => {
          const s = String(sel || '');
          if (s === 'dialog[open]') return n.tagName === 'DIALOG' && n.open;
          const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(s);
          if (m) return n.getAttribute?.(m[1]) === m[2];
          return false;
        };
        const q = [...el.children];
        while (q.length) {
          const cur = q.shift();
          if (match(cur)) return cur;
          if (cur.children) q.push(...cur.children);
        }
        return null;
      },
      querySelectorAll: () => [],
      getBoundingClientRect: () => ({
        width: 400,
        height: 60,
        top: 400,
        bottom: 460,
        left: 20,
        right: 420
      })
    };
    return el;
  };

  let chipElements = [];
  const fileInput = makeDomEl('input');
  fileInput.type = 'file';
  fileInput.multiple = true;
  fileInput.files = [makeFakeFile('crash-shot.png', pngBytes)];
  fileInput.matches = (sel) => /input\[type="file"\]/i.test(String(sel || ''));
  let reattachedFiles = null;
  fileInput.addEventListener('change', () => {
    reattachedFiles = Array.from(fileInput.files || []);
    if (reattachedFiles.length > 0) {
      const chip = makeDomEl('div');
      chip.setAttribute('data-attachment-name', reattachedFiles[0].name);
      chip.textContent = reattachedFiles[0].name;
      chipElements = [chip];
    }
  });

  const editorEl = makeDomEl('div');
  editorEl.isContentEditable = true;
  editorEl.offsetWidth = 400;
  editorEl.offsetHeight = 60;
  editorEl.textContent = 'Critical bug report with screenshot';
  editorEl.setAttribute('contenteditable', 'true');
  editorEl.setAttribute('role', 'textbox');
  editorEl.setAttribute('data-lexical-editor', 'true');
  editorEl.matches = (sel) => /contenteditable|textbox|lexical/i.test(String(sel || ''));

  const composerBox = makeDomEl('div');
  composerBox.className = 'surface-composer';
  composerBox.setAttribute('data-testid', 'agent-input-box');
  composerBox.matches = (sel) => /surface-composer|agent-input-box/.test(String(sel || ''));
  composerBox.closest = (sel) =>
    /surface-composer|agent-input-box/.test(String(sel || '')) ? composerBox : null;
  composerBox.appendChild(fileInput);
  composerBox.appendChild(editorEl);
  editorEl.closest = (sel) =>
    /surface-composer|agent-input-box/.test(String(sel || '')) ? composerBox : null;
  composerBox.querySelector = (sel) => {
    const s = String(sel || '');
    if (/input\[type="file"\]/i.test(s)) return fileInput;
    if (/contenteditable|textbox|lexical/i.test(s)) return editorEl;
    return null;
  };
  composerBox.querySelectorAll = (sel) => {
    const s = String(sel || '');
    if (/input\[type="file"\]/i.test(s)) return [fileInput];
    if (/contenteditable|textbox|lexical/i.test(s)) return [editorEl];
    if (/attachment|chip/i.test(s)) return chipElements;
    return [];
  };

  const doc = {
    nodeType: 9,
    activeElement: editorEl,
    body: makeDomEl('body'),
    head: makeDomEl('head'),
    documentElement: makeDomEl('html'),
    getElementById: () => null,
    querySelectorAll: (sel) => {
      const s = String(sel || '');
      if (/contenteditable|textbox|lexical/i.test(s)) return [editorEl];
      if (/surface-composer|agent-input-box/.test(s)) return [composerBox];
      return [];
    },
    querySelector: (sel) => {
      const s = String(sel || '');
      if (/contenteditable|textbox|lexical/i.test(s)) return editorEl;
      if (/surface-composer|agent-input-box/.test(s)) return composerBox;
      return null;
    },
    addEventListener: (ev, fn) => addL(docListeners, ev, fn),
    removeEventListener: (ev, fn) => remL(docListeners, ev, fn),
    createElement: (tag) => makeDomEl(tag)
  };
  class FakeBlob {
    constructor(parts) {
      this._parts = parts;
    }
  }
  class FakeFile {
    constructor(parts, name, opts = {}) {
      this.name = name;
      this.type = opts.type || '';
      const chunks = [];
      for (const p of parts) {
        if (p instanceof FakeBlob) {
          for (const inner of p._parts) {
            chunks.push(inner instanceof Uint8Array ? inner : new Uint8Array(inner));
          }
        } else if (p instanceof Uint8Array) {
          chunks.push(p);
        }
      }
      const total = chunks.reduce((n, c) => n + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      this._bytes = merged;
      this.size = total;
    }
    async arrayBuffer() {
      return this._bytes.buffer;
    }
  }
  class FakeDataTransfer {
    constructor() {
      const list = [];
      this.items = { add: (f) => list.push(f) };
      this.files = list;
    }
  }
  const win = {
    document: doc,
    location: { pathname: `/c/${cid}`, href: `http://127.0.0.1/c/${cid}` },
    localStorage: storageShim,
    addEventListener: (ev, fn) => addL(winListeners, ev, fn),
    removeEventListener: (ev, fn) => remL(winListeners, ev, fn),
    dispatchEvent: (ev) => {
      emitL(winListeners, ev);
      return true;
    },
    getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
    requestAnimationFrame: (cb) => cb(),
    cancelAnimationFrame: () => {},
    Event: class FakeEvent {
      constructor(type, opts = {}) {
        this.type = type;
        this.bubbles = Boolean(opts.bubbles);
      }
    },
    Blob: FakeBlob,
    File: FakeFile,
    DataTransfer: FakeDataTransfer,
    contextMeterAPI: {}
  };
  doc.defaultView = win;

  let verifyStatus = 'not_found';
  win.contextMeterAPI.verifyPendingSend = async () => ({ ok: true, status: verifyStatus });

  const ctrl = composerDrafts.createComposerDraftsController({
    document: doc,
    window: win,
    storage: storageShim,
    enabled: true,
    policy: { includeAttachments: true },
    getRouteId: () => cid,
    getDraftRemote: async (scopeKey) =>
      collector.handleComposerDraftsAction({ action: 'get', scopeKey }, storeOpts),
    saveDraftRemote: async (scopeKey, text, updatedAt, truncated, keepAttachments) =>
      collector.handleComposerDraftsAction(
        { action: 'save', scopeKey, text, updatedAt, truncated, keepAttachments },
        storeOpts
      ),
    deleteDraftRemote: async (scopeKey) =>
      collector.handleComposerDraftsAction({ action: 'delete', scopeKey }, storeOpts),
    fileAction: async (req) => collector.handleComposerDraftFile(req, storeOpts),
    fileAcceptWaitMs: 30
  });
  ctrl.start();

  assert.equal((docListeners.get('drop') || []).length, 1);

  emitL(docListeners, {
    type: 'keydown',
    key: 'Enter',
    isTrusted: true,
    target: editorEl,
    defaultPrevented: false
  });
  editorEl.textContent = '';
  fileInput.files = [];
  chipElements = [];
  await new Promise((r) => setTimeout(r, 25));

  win.dispatchEvent({ type: 'ag:ls-hot-restart-before', detail: { triggeredAt: Date.now() } });
  const waiters = [];
  win.dispatchEvent({ type: 'ag:composer-drafts-flush', detail: { waiters } });
  await Promise.allSettled(waiters);

  const countBinFiles = () => {
    const walk = (d) => {
      if (!fs.existsSync(d)) return 0;
      let n = 0;
      for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, ent.name);
        if (ent.isDirectory()) n += walk(p);
        else if (ent.name.endsWith('.bin')) n += 1;
      }
      return n;
    };
    return walk(agDir);
  };

  const vaultDiskBefore = collector.handleComposerDraftsAction(
    { action: 'get', scopeKey: `vault:${cid}` },
    storeOpts
  );
  assert.equal(vaultDiskBefore.ok, true);
  assert.equal(vaultDiskBefore.draft?.text, 'Critical bug report with screenshot');
  assert.equal(vaultDiskBefore.draft?.files?.length, 1);
  assert.equal(countBinFiles(), 1);

  verifyStatus = 'not_found';
  await ctrl.reconcilePendingSendVault({ onlyNeedsReconcile: false });
  const bannerHost = ctrl.getBannerHost();
  assert.ok(bannerHost);
  const restoreBtn = bannerHost.querySelector('[data-testid="ag-composer-draft-restore"]');
  restoreBtn.dispatchEvent({ type: 'click', isTrusted: true, stopPropagation() {} });
  const confirmBtn = bannerHost.querySelector('[data-testid="ag-cd-files-confirm"]');
  assert.ok(confirmBtn);
  confirmBtn.dispatchEvent({ type: 'click', isTrusted: true, stopPropagation() {} });
  await new Promise((r) => setTimeout(r, 80));

  assert.equal(editorEl.textContent, 'Critical bug report with screenshot');
  assert.ok(Array.isArray(reattachedFiles) && reattachedFiles.length === 1);
  assert.deepEqual(Array.from(reattachedFiles[0]._bytes), Array.from(pngBytes));
  assert.equal(countBinFiles(), 0);

  fileInput.files = [makeFakeFile('persisted-shot.png', pngBytes)];
  chipElements = [];
  editorEl.textContent = 'Already persisted turn with file';
  emitL(docListeners, {
    type: 'keydown',
    key: 'Enter',
    isTrusted: true,
    target: editorEl,
    defaultPrevented: false
  });
  editorEl.textContent = '';
  fileInput.files = [];
  const waiters2 = [];
  win.dispatchEvent({ type: 'ag:composer-drafts-flush', detail: { waiters: waiters2 } });
  await Promise.allSettled(waiters2);
  assert.equal(countBinFiles(), 1);

  verifyStatus = 'persisted';
  await ctrl.reconcilePendingSendVault({ onlyNeedsReconcile: false });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(countBinFiles(), 0);
  ctrl.dispose();
});

test('Sidebar RPC Isolation: positional updateConversationAnnotations does NOT poison ES6/body-destructured/bound deleteCascadeTrajectory and avoids in-place Redux mutation', async () => {
  const cid = '99999999-9999-4999-8999-999999999999';

  const calls1 = [];
  const mixedSvc1 = {
    async updateConversationAnnotations(id, patch, merge) {
      calls1.push({ m: 'update', id, patch, merge });
      return { ok: true };
    },
    async deleteCascadeTrajectory({ cascadeId }) {
      assert.equal(typeof cascadeId, 'string');
      calls1.push({ m: 'delete', cascadeId });
      return { ok: true };
    }
  };
  await sidebarRecent.invokeAgentUpdateConversationAnnotations(mixedSvc1, cid, { pinned: true });
  await sidebarRecent.invokeAgentDeleteCascadeTrajectory(mixedSvc1, cid);
  assert.equal(calls1.length, 2);
  assert.equal(calls1[1].cascadeId, cid);

  const calls2 = [];
  const mixedSvc2 = {
    async updateConversationAnnotations(id, patch) {
      calls2.push({ m: 'update', id, patch });
      return { ok: true };
    },
    async deleteCascadeTrajectory(req) {
      const { cascadeId } = req;
      assert.equal(cascadeId, cid);
      calls2.push({ m: 'delete', cascadeId });
      return { ok: true };
    }
  };
  await sidebarRecent.invokeAgentUpdateConversationAnnotations(mixedSvc2, cid, { archived: true });
  await sidebarRecent.invokeAgentDeleteCascadeTrajectory(mixedSvc2, cid);
  assert.equal(calls2[1].cascadeId, cid);

  let deleteAttempts3 = 0;
  let updateAttempts3 = 0;
  const rawDelete = function (req) {
    deleteAttempts3 += 1;
    if (!req || typeof req !== 'object') {
      throw new TypeError('invalid request object: expected object, got string');
    }
    return Promise.resolve({ ok: true });
  }.bind(null);
  const mixedSvc3 = {
    async updateConversationAnnotations(id, patch) {
      updateAttempts3 += 1;
      assert.equal(typeof id, 'string');
      return { ok: true, patch };
    },
    deleteCascadeTrajectory: rawDelete
  };
  await sidebarRecent.invokeAgentUpdateConversationAnnotations(mixedSvc3, cid, { title: 'x' });
  await sidebarRecent.invokeAgentDeleteCascadeTrajectory(mixedSvc3, cid);
  const attemptsAfterFirstDelete = deleteAttempts3;
  await sidebarRecent.invokeAgentDeleteCascadeTrajectory(mixedSvc3, cid);
  assert.equal(deleteAttempts3, attemptsAfterFirstDelete + 1);
  await sidebarRecent.invokeAgentUpdateConversationAnnotations(mixedSvc3, cid, { title: 'y' });
  assert.equal(updateAttempts3, 2);

  const frozenRec = Object.freeze({
    summary: 'Old',
    annotations: Object.freeze({ pinned: false })
  });
  const dispatched = [];
  const fakeStore = {
    getState: () => ({ trajectorySummaries: { summaries: { [cid]: frozenRec } } }),
    dispatch: (act) => dispatched.push(act)
  };
  sidebarRecent.applyOptimisticReduxAnnotation(fakeStore, cid, { unread: true });
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].payload.annotations.markedAsUnread, true);
  assert.equal(frozenRec.annotations.pinned, false);
});

test('Ledger Coalescing & FIFO: computeRecordCallsCoalesceKey hashes full sessions/attribution, fails closed on unknown keys, and preserves strict FIFO barrier', async (t) => {
  const baseOpts = {
    agDir: '/tmp/ledger-a',
    accountSessions: [
      { email: 'alice@example.com', startAtMs: 1000, endAtMs: 2000, lastVerifiedAtMs: 1900 },
      { email: 'bob@example.com', startAtMs: 2001, endAtMs: 3000, lastVerifiedAtMs: 2900 }
    ],
    accountAttributionEvidence: { source: 'live', confidence: 'high' },
    disableOtlpExport: false,
    stateDir: '/tmp/state-a'
  };
  const k1 = collector.computeRecordCallsCoalesceKey(baseOpts);
  assert.ok(typeof k1 === 'string' && k1.length > 10);

  assert.notEqual(
    k1,
    collector.computeRecordCallsCoalesceKey({
      ...baseOpts,
      accountSessions: [
        { email: 'charlie@example.com', startAtMs: 1000, endAtMs: 2000, lastVerifiedAtMs: 1900 },
        baseOpts.accountSessions[1]
      ]
    })
  );
  assert.notEqual(
    k1,
    collector.computeRecordCallsCoalesceKey({ ...baseOpts, disableOtlpExport: true })
  );
  assert.notEqual(
    k1,
    collector.computeRecordCallsCoalesceKey({ ...baseOpts, stateDir: '/tmp/state-b' })
  );
  assert.equal(
    collector.computeRecordCallsCoalesceKey({ ...baseOpts, customFutureFlag: true }),
    null
  );

  const tmp = mkTmpDir(t, 'ag-fifo-');
  const agDir = path.join(tmp, '.antigravity');
  fs.mkdirSync(agDir, { recursive: true });
  const callId = 'fifo-call-1';
  const common = { agDir, disableSqlite: true, disableOtlpExport: true };
  const p1 = collector.recordModelCallsAsync(
    [
      {
        callId,
        model: 'gemini-2.5-pro',
        inputTokens: 100,
        outputTokens: 10,
        timestamp: 1700000001000
      }
    ],
    common
  );
  const p2 = collector.recordModelCallsAsync(
    [
      {
        callId,
        model: 'gemini-2.5-pro',
        inputTokens: 200,
        outputTokens: 20,
        timestamp: 1700000002000
      }
    ],
    { ...common, customFifoBarrier: true }
  );
  const p3 = collector.recordModelCallsAsync(
    [
      {
        callId,
        model: 'gemini-2.5-pro',
        inputTokens: 300,
        outputTokens: 30,
        timestamp: 1700000003000
      }
    ],
    common
  );
  await Promise.all([p1, p2, p3]);
  const saved = JSON.parse(fs.readFileSync(path.join(agDir, 'pricing_ledger_v1.json'), 'utf8'));
  assert.equal(saved.calls[callId].inputTokens, 300);
});

test('Ledger Lock & Partition Sync: immutable .lock + nonce .hb, EACCES fail-fast, stale createdAtMs reclaim, empty scope SQL pushdown, emptied partition clear, and trailing busy retry', async (t) => {
  const tmp = mkTmpDir(t, 'ag-lock-part-');
  const target = path.join(tmp, 'ledger.json');
  const lockFile = `${target}.lock`;

  const lock = await storage.acquireFileLockAsync(target, { timeoutMs: 2000, staleMs: 5000 });
  const initialLockBytes = fs.readFileSync(lockFile, 'utf8');
  await lock.refreshAsync();
  assert.equal(fs.readFileSync(lockFile, 'utf8'), initialLockBytes);
  assert.equal(fs.readdirSync(tmp).filter((f) => f.endsWith('.hb')).length, 1);

  await lock.releaseAsync();
  assert.equal(fs.readdirSync(tmp).filter((f) => f.endsWith('.hb')).length, 0);
  assert.equal(fs.existsSync(lockFile), false);

  fs.writeFileSync(
    lockFile,
    JSON.stringify({
      pid: process.pid,
      createdAtMs: Date.now() - 60000,
      nonce: 'stale_nonce_1234'
    }),
    'utf8'
  );
  const acquiredAfterStale = await storage.acquireFileLockAsync(target, {
    timeoutMs: 1500,
    staleMs: 5000
  });
  assert.ok(acquiredAfterStale && acquiredAfterStale.nonce);
  await acquiredAfterStale.releaseAsync();

  const t0 = Date.now();
  const mockOpen = t.mock.method(fsp, 'open', async () => {
    const err = new Error('permission denied');
    err.code = 'EACCES';
    throw err;
  });
  try {
    await assert.rejects(
      storage.acquireFileLockAsync(path.join(tmp, 'denied.json'), { timeoutMs: 3000 }),
      /EACCES|permission denied/i
    );
  } finally {
    mockOpen.mock.restore();
  }
  assert.ok(Date.now() - t0 < 1000);

  const sqliteLedger = path.join(tmp, 'pricing_ledger_v1.json');
  assert.equal(
    storage.upsertSqliteLedgerCallsSync(sqliteLedger, {
      upserts: [
        {
          key: 'unattr-1',
          value: {
            callId: 'unattr-1',
            model: 'gemini-2.5-pro',
            timestamp: 1700000000000,
            inputTokens: 100,
            outputTokens: 50,
            accountScopeKey: ''
          }
        }
      ]
    }).ok,
    true
  );
  const matchedKeys = [];
  assert.equal(
    storage.forEachSqliteLedgerHotCallsSync(
      sqliteLedger,
      { exactAccountScopeKeys: [''] },
      (_parsed, key) => matchedKeys.push(key)
    ).ok,
    true
  );
  assert.deepEqual(matchedKeys, ['unattr-1']);

  const scopeA = 'acct_0123456789abcdef';
  collector.syncAccountLedgerPartitions(sqliteLedger, {
    c1: {
      callId: 'c1',
      accountScopeKey: scopeA,
      inputTokens: 10,
      outputTokens: 5,
      timestamp: 1700000000000
    }
  });
  const partDir = path.join(tmp, 'account_ledgers');
  const scopeFile = path.join(partDir, `${scopeA}.json`);
  assert.equal(Object.keys(JSON.parse(fs.readFileSync(scopeFile, 'utf8')).calls || {}).length, 1);

  collector.syncAccountLedgerPartitions(sqliteLedger, {}, undefined, {
    onlyScopes: new Set([scopeA])
  });
  if (fs.existsSync(scopeFile)) {
    assert.equal(Object.keys(JSON.parse(fs.readFileSync(scopeFile, 'utf8')).calls || {}).length, 0);
  }

  const partLock = await storage.acquireFileLockAsync(path.join(partDir, '.partition-sync'), {
    timeoutMs: 2000,
    staleMs: 30000
  });
  try {
    const busyRes = collector.syncSqliteAccountLedgerPartitionsThrottled(
      sqliteLedger,
      new Set(['unattributed']),
      { throttleMs: 0, force: false, _fromTrailingFlush: true }
    );
    assert.equal(busyRes.synced, false);
    assert.equal(busyRes.busy, true);
  } finally {
    await partLock.releaseAsync();
  }
});

test('Diagnostic Redaction & IPC Guard: sanitizeProcessCommandLineForDiagnostic redacts prefixed/quoted flags and diag-probe enforces local main-frame sender', () => {
  const cmdLine =
    'language_server --extension_server_csrf_token=SuperSecretCsrf99 --csrf_token="QuotedCsrfVal" --custom_api_key=\'QuotedKey77\' --port=13415';
  const safeCmd = meterMain.sanitizeProcessCommandLineForDiagnostic(cmdLine);
  assert.equal(safeCmd.includes('SuperSecretCsrf99'), false);
  assert.equal(safeCmd.includes('QuotedCsrfVal'), false);
  assert.equal(safeCmd.includes('QuotedKey77'), false);
  assert.equal(safeCmd.includes('--port=13415'), true);

  const mainSrc = fs.readFileSync(path.join(ROOT, 'lib/meter-main.js'), 'utf8');
  assert.match(
    mainSrc,
    /ipcMain\.handle\('context-meter:diag-probe'[\s\S]{0,160}isLocalMainFrameSender\(event\)/
  );
});

test('Issues #689, #690, #693, #696 & #161 panelFontScale regressions', async (t) => {
  const http = require('node:http');
  const zlib = require('node:zlib');
  const tmp = mkTmpDir(t, 'ag-w101-reg-');
  const origin = 'http://127.0.0.1:44445';
  const oldCid = '11111111-1111-4111-8111-111111111111';
  const newCid = '22222222-2222-4222-8222-222222222222';

  const wdSrc = fs.readFileSync(path.join(ROOT, 'src/renderer/ls-watchdog.js'), 'utf8');
  const wdSandbox = {};
  vm.runInNewContext(`${wdSrc}\nglobalThis.__wd = { createLsWatchdogController };`, wdSandbox);
  let nowVal = 1000000;
  let probes = 0;
  const ctrl = wdSandbox.__wd.createLsWatchdogController({
    now: () => nowVal,
    monoNow: () => nowVal,
    checkLsHealth: async (p) => { if (p?.probeMode === 'start_cascade_sla') probes += 1; return { ok: true, state: 'start_confirmation_timed_out', scope: 'single_session' }; }
  });
  ctrl.noteStartCascadeBegin({ previousRouteId: oldCid, inFlight: false, nowMs: nowVal });
  nowVal += 30000;
  ctrl.tick({ activeRouteId: oldCid, scanHydrated: true });
  await ctrl.flushActiveProbeForTest();
  assert.equal(probes, 1);
  ctrl.noteAlertDismissed({ kind: 'start_confirmation_timed_out', previousRouteId: oldCid });
  nowVal += 30000;
  ctrl.tick({ activeRouteId: oldCid, scanHydrated: true });
  await ctrl.flushActiveProbeForTest();
  assert.equal(probes, 1);

  ctrl.noteStartCascadeBegin({ previousRouteId: oldCid, inFlight: true, nowMs: nowVal });
  nowVal += 185000;
  ctrl.tick({ activeRouteId: oldCid, scanHydrated: true });
  await ctrl.flushActiveProbeForTest();
  assert.equal(probes, 1);

  ctrl.noteStartCascadeBegin({ previousRouteId: oldCid, inFlight: true, nowMs: nowVal });
  ctrl.noteSendBegin({ cascadeId: newCid, nowMs: nowVal + 500 });
  nowVal += 30000;
  ctrl.tick({ activeRouteId: oldCid, scanHydrated: true });
  await ctrl.flushActiveProbeForTest();
  assert.equal(probes, 1);

  meterMain.resetLsWatchdogStateForTest();
  const unavail = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { probeMode: 'start_cascade_sla', stalledMs: 30000, sentAtMs: 10000, knownCascadeIds: [newCid] },
    {
      now: 40000,
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async (m) => {
        if (m === 'GetAllCascadeTrajectories') throw new Error('HTTP 400 invalid argument');
        return { workingDirectories: [] };
      }
    }
  );
  assert.equal(unavail.state, 'probe_unavailable');

  const raceMatched = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { probeMode: 'start_cascade_sla', stalledMs: 30000, sentAtMs: 10000, workspacePath: 'D:\\OldProj', knownCascadeIds: [newCid] },
    {
      now: 40000,
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async (m) => m === 'GetAllCascadeTrajectories'
        ? { trajectorySummaries: { [newCid]: { stepCount: 4, createdAt: new Date(10200).toISOString(), workspacePath: 'D:\\NewProj' } } }
        : { workingDirectories: [] }
    }
  );
  assert.equal(raceMatched.state, 'progressing');
  assert.equal(raceMatched.matchedCascadeId, newCid);

  const xhighWait = await meterMain.checkLanguageServerHealthAndSilentHang(
    origin,
    { cascadeId: newCid, stalledMs: 167000, lastStepCount: 6, expectedRunning: true, activeModel: 'Gemini Neon (XHigh)' },
    {
      now: 200000,
      probeDelayMs: 0,
      emitAlert: false,
      _callRpc: async (m) => m === 'GetCascadeTrajectory'
        ? { status: 'CASCADE_RUN_STATUS_RUNNING', numTotalSteps: 6 }
        : { steps: [{ type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE', status: 'CORTEX_STEP_STATUS_DONE', plannerResponse: { response: 'ok' } }] }
    }
  );
  assert.equal(xhighWait.state, 'healthy');
  assert.equal(xhighWait.requiredThresholdMs, 210000);

  const gzipServer = http.createServer((req, res) => {
    assert.match(String(req.headers['accept-encoding'] || ''), /gzip/);
    res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
    res.end(zlib.gzipSync(Buffer.from(JSON.stringify({ 'gemini/gemini-2.5-pro': { litellm_provider: 'gemini', input_cost_per_token: 0.00000125, output_cost_per_token: 0.00001 } }))));
  });
  await new Promise((r) => gzipServer.listen(0, '127.0.0.1', r));
  t.after(() => gzipServer.close());
  const feedUrl = `http://127.0.0.1:${gzipServer.address().port}/prices.json`;
  const syncRes = await collector.syncPricingCatalogAsync({
    stateDir: tmp,
    force: true,
    skipReprice: true,
    modelsDevUrl: feedUrl,
    liteLlmUrl: feedUrl
  });
  assert.equal(syncRes.ok, true);
  assert.ok(syncRes.modelCount >= 1);

  const sidecarJs = fs.readFileSync(path.join(ROOT, 'sidecars/panel/sidecar-ui.js'), 'utf8');
  const sidecarCss = fs.readFileSync(path.join(ROOT, 'sidecars/panel/sidecar-ui.css'), 'utf8');
  assert.match(sidecarCss, /\.ag-sc-toast\s*\{[\s\S]*?position:\s*fixed;/);
  const fnMatch = sidecarJs.match(/function formatSidecarCompactCountdown[\s\S]*?function resolveSidecarResetDisplay[\s\S]*?\n  \}/);
  assert.ok(fnMatch);
  const scBox = { Date, Math, Number, String };
  vm.runInNewContext(`${fnMatch[0]}\nglobalThis.__resetDisp = resolveSidecarResetDisplay;`, scBox);
  const baseNow = Date.parse('2027-01-02T12:00:00Z');
  const liveDisp = scBox.__resetDisp({
    countdownText: '4天9小时',
    resetTimeIso: new Date(baseNow + (2 * 86400 + 8 * 3600 + 120) * 1000).toISOString()
  }, baseNow);
  assert.notEqual(liveDisp, '4天9小时');
  assert.match(liveDisp, /2/);

  const settingsUiSrc = fs.readFileSync(path.join(ROOT, 'src/renderer/context-settings-ui.js'), 'utf8');
  assert.match(settingsUiSrc, /grid-template-columns:\s*clamp\(146px,\s*16\.5vw,\s*166px\)\s+minmax\(0,\s*1fr\)/);
  assert.match(settingsUiSrc, /data-ag-ns-seg="panelFontScale"/);
  const saveFontRes = collector.savePluginSettings({ panelFontScale: 'large' }, tmp);
  assert.equal(saveFontRes.ok, true);
  assert.equal(collector.getPluginSettings(tmp).panelFontScale, 'large');
});
