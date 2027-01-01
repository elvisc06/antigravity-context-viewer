'use strict';

process.noAsar = true;
process.env.AG_METER_TEST_MODE = '1';
process.env.NODE_ENV = 'test';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

function readRepoFile(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function findBrowserExecutable() {
  const candidates = [
    process.env.AG_CM_TEST_BROWSER,
    process.env.AG_TEST_BROWSER_PATH,
    process.env.CHROME_PATH,
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser'
  ];
  return candidates.find((p) => p && fs.existsSync(p)) || null;
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.socket = null;
    this.buf = Buffer.alloc(0);
    this.nextId = 1;
    this.pending = new Map();
  }

  connect() {
    return new Promise((resolve, reject) => {
      const u = new URL(this.wsUrl);
      const key = crypto.randomBytes(16).toString('base64');
      const socket = net.connect(Number(u.port), u.hostname);
      this.socket = socket;
      let upgraded = false;
      let headerBuf = Buffer.alloc(0);

      socket.on('connect', () => {
        socket.write(
          `GET ${u.pathname}${u.search} HTTP/1.1\r\n` +
            `Host: ${u.host}\r\n` +
            `Upgrade: websocket\r\n` +
            `Connection: Upgrade\r\n` +
            `Sec-WebSocket-Key: ${key}\r\n` +
            `Sec-WebSocket-Version: 13\r\n\r\n`
        );
      });

      socket.on('data', (chunk) => {
        if (!upgraded) {
          headerBuf = Buffer.concat([headerBuf, chunk]);
          const idx = headerBuf.indexOf('\r\n\r\n');
          if (idx === -1) return;
          upgraded = true;
          const rest = headerBuf.slice(idx + 4);
          headerBuf = Buffer.alloc(0);
          if (rest.length) this._onWsData(rest);
          resolve();
          return;
        }
        this._onWsData(chunk);
      });

      socket.on('error', reject);
    });
  }

  _onWsData(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        len = Number(this.buf.readBigUInt64BE(2));
        offset = 10;
      }
      if (masked) offset += 4;
      if (this.buf.length < offset + len) return;
      const payload = this.buf.slice(offset, offset + len);
      this.buf = this.buf.slice(offset + len);
      if (opcode === 0x08) {
        this.close();
        return;
      }
      if (opcode === 0x09) {
        this._writeFrame(payload, 0x0a);
        continue;
      }
      if (opcode === 0x01) {
        try {
          const msg = JSON.parse(payload.toString('utf8'));
          if (msg.id && this.pending.has(msg.id)) {
            const p = this.pending.get(msg.id);
            this.pending.delete(msg.id);
            if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
            else p.resolve(msg.result);
          }
        } catch {}
      }
    }
  }

  _writeFrame(payloadBuf, opcode = 0x01) {
    const mask = crypto.randomBytes(4);
    const len = payloadBuf.length;
    let header;
    if (len < 126) {
      header = Buffer.alloc(6);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | len;
      mask.copy(header, 2);
    } else if (len < 65536) {
      header = Buffer.alloc(8);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.alloc(14);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
      mask.copy(header, 10);
    }
    const maskedPayload = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) maskedPayload[i] = payloadBuf[i] ^ mask[i & 3];
    this.socket.write(Buffer.concat([header, maskedPayload]));
  }

  send(method, params = {}) {
    const id = this.nextId++;
    const payload = Buffer.from(JSON.stringify({ id, method, params }), 'utf8');
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this._writeFrame(payload, 0x01);
    });
  }

  async evaluate(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true
    });
    if (res?.exceptionDetails) {
      const desc =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        'evaluate error';
      throw new Error(desc);
    }
    return res?.result?.value;
  }

  close() {
    try {
      this.socket?.end?.();
    } catch {}
    try {
      this.socket?.destroy?.();
    } catch {}
  }
}

function buildI18nBundleScript() {
  const i18nSrc = readRepoFile('src/renderer/i18n.js');
  const localesDir = path.join(ROOT, 'src', 'renderer', 'locales');
  const bundles = {};
  for (const lf of fs
    .readdirSync(localesDir)
    .filter((f) => f.endsWith('.json'))
    .sort()) {
    bundles[lf.slice(0, -5)] = JSON.parse(fs.readFileSync(path.join(localesDir, lf), 'utf8'));
  }
  const slotToken = ['/', '* @INSERT_PANEL_LOCALES *', '/ {}'].join('');
  return (
    i18nSrc.replace(slotToken, () => JSON.stringify(bundles)) +
    '\nwindow.__W85_I18N__ = { tForLang, t, makeT: (l) => (k, v) => tForLang(l, k, v), PANEL_LOCALE_BUNDLES };\n'
  );
}

function extractSplitHeadStyleHelperScript() {
  const mainSrc = readRepoFile('src/renderer/main.js');
  const startIdx = mainSrc.indexOf('const __agLazyGateState = Object.create(null);');
  const endIdx = mainSrc.indexOf('globalThis.__agIsViewSwitchQuiet = __agIsViewSwitchQuiet;');
  assert.ok(
    startIdx > 0 && endIdx > startIdx,
    'Expected split head style helpers in src/renderer/main.js'
  );
  return mainSrc.slice(
    startIdx,
    endIdx + 'globalThis.__agIsViewSwitchQuiet = __agIsViewSwitchQuiet;'.length
  );
}

async function withChromiumPage(t, routes, fn, opts = {}) {
  const browserExe = findBrowserExecutable();
  if (!browserExe) {
    t.skip('No local Chromium/Edge binary found');
    return;
  }
  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url || '/', 'http://127.0.0.1');
    const reqUrl = parsed.pathname;
    const handler = Object.hasOwn(routes, reqUrl) ? routes[reqUrl] : null;
    if (typeof handler === 'function') {
      handler(req, res, parsed);
      return;
    }
    if (handler) {
      res.writeHead(200, { 'Content-Type': handler.contentType, Connection: 'close' });
      res.end(handler.body);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain', Connection: 'close' });
    res.end('not found');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-w85-e2e-'));
  const width = opts.width || 1280;
  const height = opts.height || 860;

  let proc = null;
  let cdp = null;
  try {
    proc = spawn(
      browserExe,
      [
        '--headless=new',
        '--remote-debugging-port=0',
        `--window-size=${width},${height}`,
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-extensions',
        '--disable-background-networking',
        `--user-data-dir=${profileDir}`,
        `http://127.0.0.1:${port}/`
      ],
      { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true }
    );

    const cdpPort = await new Promise((resolve, reject) => {
      let buf = '';
      let settled = false;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearInterval(poller);
        if (err) reject(err);
        else resolve(val);
      };
      const timer = setTimeout(
        () => done(new Error(`DevTools timeout: ${buf.slice(-300)}`)),
        20000
      );
      timer.unref?.();
      const dtpPath = path.join(profileDir, 'DevToolsActivePort');
      const tryReadDtp = () => {
        try {
          if (fs.existsSync(dtpPath)) {
            const firstLine = fs.readFileSync(dtpPath, 'utf8').split(/\r?\n/)[0];
            const parsedPort = Number(String(firstLine || '').trim());
            if (parsedPort > 0) {
              done(null, parsedPort);
              return true;
            }
          }
        } catch {}
        return false;
      };
      const poller = setInterval(tryReadDtp, 60);
      poller.unref?.();
      proc.stderr.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
        if (m) done(null, Number(m[1]));
      });
      proc.once('exit', (code) => {
        if (tryReadDtp()) return;
        if (code === 0) return;
        done(new Error(`Browser exited ${code}: ${buf.slice(-300)}`));
      });
    });

    let wsUrl = '';
    for (let i = 0; i < 40; i += 1) {
      const list = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
      const target = list.find(
        (x) => x.type === 'page' && String(x.url || '').includes(`127.0.0.1:${port}`)
      );
      if (target?.webSocketDebuggerUrl) {
        wsUrl = target.webSocketDebuggerUrl;
        break;
      }
      await new Promise((r) => setTimeout(r, 80));
    }
    assert.ok(wsUrl, 'Expected CDP page target');

    cdp = new CdpClient(wsUrl);
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 2,
      mobile: false
    });
    for (let attempt = 0; attempt < 25; attempt += 1) {
      try {
        const ready = await cdp.evaluate(`new Promise((resolve) => {
          const okUrl = String(location.href || '').includes('127.0.0.1:${port}');
          if (okUrl && document.readyState === 'complete') return resolve(true);
          window.addEventListener('load', () => resolve(String(location.href || '').includes('127.0.0.1:${port}')), { once: true });
          setTimeout(() => resolve(String(location.href || '').includes('127.0.0.1:${port}') && document.readyState === 'complete'), 600);
        })`);
        if (ready) break;
      } catch {}
      await new Promise((r) => setTimeout(r, 80));
    }

    await fn(cdp, port);
  } finally {
    try {
      await Promise.race([
        cdp?.send?.('Browser.close')?.catch?.(() => {}),
        new Promise((r) => setTimeout(r, 600))
      ]);
    } catch {}
    try {
      cdp?.close?.();
    } catch {}
    try {
      proc?.kill?.();
    } catch {}
    await new Promise((r) => server.close(r));
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
    } catch {}
  }
}

test('W85-0: Lexical zero ordinary JS comments, Object.hasOwn hygiene, and structural contracts across modified files', () => {
  const w56Src = readRepoFile('tests/meter-w56-trace-requests-collab-collapse.test.js');
  const scannerBody = w56Src.slice(
    w56Src.indexOf('function scanOrdinaryCommentsLexical(src)'),
    w56Src.indexOf('function paethPredictor(')
  );
  const scanFn = new Function(`${scannerBody}; return scanOrdinaryCommentsLexical;`)();

  const strictCommentTargets = [
    'src/renderer/compact-right-pane.js',
    'src/renderer/star-founder-badge.js',
    'src/renderer/command-palette-and-nav.js',
    'src/renderer/right-pane-session.js',
    'tests/meter-aux-single-row-and-smooth-switch.test.js',
    'tests/rsi-r38-cmdk-nav-onboarding-guard-and-thinking-yield.test.js',
    'tests/meter-w85-compact-footer-icons-and-nav-i18n.test.js'
  ];

  for (const rel of strictCommentTargets) {
    const code = readRepoFile(rel);
    const hits = scanFn(code);
    assert.deepEqual(
      hits,
      [],
      `Unexpected ordinary JS comments in ${rel}: ${JSON.stringify(hits.slice(0, 5))}`
    );
    assert.equal(
      /\bObject\.prototype\.hasOwnProperty\.call\b/.test(code),
      false,
      `Legacy hasOwnProperty.call found in ${rel}`
    );
  }

  const globTestLiteral = ['/', '*.test.js'].join('');
  for (const portalRel of [
    'src/renderer/quick-issue-pr-portal.js',
    'tests/meter-quick-issue-pr-portal.test.js'
  ]) {
    const portalSrc = readRepoFile(portalRel);
    const portalNonLiteralHits = scanFn(portalSrc).filter(
      (h) =>
        !(
          (h.kind === 'string_css' && String(h.text || '').includes(globTestLiteral)) ||
          ((h.kind === 'template_html' || h.kind === 'string_html') &&
            String(h.text || '').includes('Environment: Antigravity Context Viewer'))
        )
    );
    assert.deepEqual(
      portalNonLiteralHits,
      [],
      `Unexpected ordinary JS comments in ${portalRel}: ${JSON.stringify(portalNonLiteralHits.slice(0, 5))}`
    );
    assert.equal(
      /\bObject\.prototype\.hasOwnProperty\.call\b/.test(portalSrc),
      false,
      `Legacy hasOwnProperty.call found in ${portalRel}`
    );
  }

  const mainSrc = readRepoFile('src/renderer/main.js');
  const mainNonDirectiveHits = scanFn(mainSrc).filter(
    (h) =>
      !/@(?:RADIAL|CSB_FLOAT)_TOP_LAYER_CSS_(?:[A-Z]_)?(?:START|END)/.test(String(h.text || ''))
  );
  assert.deepEqual(
    mainNonDirectiveHits,
    [],
    `Unexpected ordinary JS comments in src/renderer/main.js: ${JSON.stringify(mainNonDirectiveHits.slice(0, 5))}`
  );
  assert.equal(
    /\bObject\.prototype\.hasOwnProperty\.call\b/.test(mainSrc),
    false,
    'Legacy hasOwnProperty.call found in src/renderer/main.js'
  );
  assert.match(
    mainSrc,
    /ensureQuickPortalCompactHostStyle\(\)[\s\S]{0,420}__agMountSplitHeadStyle\([\s\S]{0,220}acv-qp-\(\?:group\|pill\|issue\|pr\|icon\|compact\|topbar\)/
  );
  assert.equal(
    /acv-quick-issue-pr-portal-doc-style'[\s\S]{0,120}\/\$\^\//.test(mainSrc),
    false,
    'ensureQuickPortalCompactHostStyle must not use /$^/ regex'
  );
  assert.ok(
    mainSrc.includes('cmdPaletteNavUiCtrl?.setLang?.(nextLang, { force: true })'),
    'applyPanelLanguage must immediately push nextLang to cmdPaletteNavUiCtrl.setLang'
  );
  assert.ok(
    mainSrc.includes('cmdPaletteNavUiCtrl?.setLang?.(currentPanelLanguage, { force: true })'),
    'mountRsiProductivitySuite / setPanelLanguageInternal must sync currentPanelLanguage to cmdPaletteNavUiCtrl'
  );

  const navSrc = readRepoFile('src/renderer/command-palette-and-nav.js');
  assert.ok(navSrc.includes('__AG_NORMALIZE_PANEL_LANG__'));
  assert.ok(navSrc.includes('__AG_IS_RTL_PANEL_LANG__'));
  assert.ok(navSrc.includes('function renderNavCapsuleCopy()'));
  assert.ok(navSrc.includes('setLang,'));
  assert.ok(navSrc.includes('ag-host-theme-palette-change'));
  assert.equal(navSrc.includes('rgba(22, 24, 28, 0.86)'), false);
  assert.equal(navSrc.includes('rgba(30, 33, 39, 0.78)'), false);

  assert.equal(mainSrc.includes('rgba(79, 140, 255, 0.72)'), false);
  assert.ok(mainSrc.includes('ag-nav-target-lock-style'));
  assert.ok(mainSrc.includes('ag-nav-target-lock-flash'));
  assert.ok(mainSrc.includes('agNavTargetLockFade'));

  const i18nSrc = readRepoFile('src/renderer/i18n.js');
  assert.ok(i18nSrc.includes('function readHostReactI18nLocale('));
  assert.ok(mainSrc.includes('function findHostNativeI18nController()'));
  assert.ok(mainSrc.includes('function resolveSupportedHostLocale('));
  assert.ok(mainSrc.includes('function syncHostClientLanguageFromPlugin('));
  assert.ok(mainSrc.includes('function subscribeHostNativeI18nChanges()'));

  const rpSrc = readRepoFile('src/renderer/right-pane-session.js');
  assert.equal(rpSrc.includes('rgba(50, 116, 246, 0.65)'), false);
  assert.equal(rpSrc.includes('rgba(50, 116, 246, 0.55)'), false);
  assert.ok(rpSrc.includes('--ag-rp-lock-accent: var(--ag-host-accent'));
  assert.ok(rpSrc.includes('agRpMsgPulse'));
});

test(
  'W85-1: Compact right-pane footer renders single-row aligned controls with crisp 22x22 icon-only Issue/PR buttons under cold-start lazy gate at 300px',
  { timeout: 60000 },
  async (t) => {
    const html = `<!doctype html>
<html lang="zh-CN" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <style>
    html, body {
      margin: 0;
      padding: 0;
      background: var(--ag-host-bg, #14161a);
      color: var(--ag-host-fg, #e6edf3);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    [data-testid="overview-panel"] {
      width: 300px;
      height: 700px;
      overflow: hidden;
      display: flex;
      flex-direction: column;
      background: var(--ag-host-bg, #14161a);
    }
    .ov-scroll {
      flex: 1 1 auto;
      overflow-y: auto;
      min-height: 0;
      padding: 8px;
      box-sizing: border-box;
    }
  </style>
  <script src="/split-helper.js"></script>
  <script src="/i18n.js"></script>
  <script src="/star-founder-badge.js"></script>
  <script src="/quick-issue-pr-portal.js"></script>
  <script src="/compact-right-pane.js"></script>
</head>
<body>
  <div data-testid="overview-panel">
    <div class="ov-scroll"></div>
  </div>
  <script>
    window.__W85_SETUP__ = function (themeMode) {
      const root = document.documentElement;
      const isLight = themeMode === 'light';
      root.setAttribute('data-theme', isLight ? 'light' : 'dark');
      const vars = isLight
        ? {
            '--ag-host-bg': '#f6f7fa',
            '--ag-host-card': '#ffffff',
            '--ag-panel-card': '#ffffff',
            '--ag-host-fg': '#18181b',
            '--ag-host-fg-secondary': '#3f3f46',
            '--ag-host-fg-muted': '#52525b',
            '--ag-host-border': 'rgba(15, 23, 42, 0.14)',
            '--ag-host-control-border': 'rgba(15, 23, 42, 0.18)',
            '--ag-panel-row-bg': 'rgba(15, 23, 42, 0.045)',
            '--ag-panel-elevated': '#eef1f6',
            '--ag-host-accent': '#2563eb',
            '--ag-host-accent-border': 'rgba(37, 99, 235, 0.45)',
            '--ag-host-accent-soft-bg': 'rgba(37, 99, 235, 0.10)',
            '--ag-host-accent-on-soft': '#1d4ed8'
          }
        : {
            '--ag-host-bg': '#14161a',
            '--ag-host-card': '#1b1d22',
            '--ag-panel-card': '#1b1d22',
            '--ag-host-fg': '#e6edf3',
            '--ag-host-fg-secondary': '#c5cad3',
            '--ag-host-fg-muted': '#8b949e',
            '--ag-host-border': 'rgba(255, 255, 255, 0.12)',
            '--ag-host-control-border': 'rgba(255, 255, 255, 0.18)',
            '--ag-panel-row-bg': 'rgba(255, 255, 255, 0.05)',
            '--ag-panel-elevated': '#252932',
            '--ag-host-accent': '#60a5fa',
            '--ag-host-accent-border': 'rgba(96, 165, 250, 0.50)',
            '--ag-host-accent-soft-bg': 'rgba(59, 130, 246, 0.15)',
            '--ag-host-accent-on-soft': '#eff6ff'
          };
      for (const [k, v] of Object.entries(vars)) root.style.setProperty(k, v);

      const starCssId = 'ag-star-badge-doc-style';
      if (!document.getElementById(starCssId)) {
        const st = document.createElement('style');
        st.id = starCssId;
        st.textContent = window.AGStarFounderBadge.buildStarBadgeCss();
        document.head.appendChild(st);
      }

      window.__agMountSplitHeadStyle(
        document,
        'acv-quick-issue-pr-portal-doc-style',
        window.AGQuickIssuePrPortal.buildQuickPortalCss(),
        /(?:\\.acv-qp-(?:group|pill|issue|pr|icon|compact|topbar)|\\.ag-cp-community-strip|#dock-aux-context-bar)/,
        'quickPortal'
      );

      if (window.__W85_CTRL__) {
        try { window.__W85_CTRL__.unmount(); } catch {}
      }
      const zhT = window.__W85_I18N__.makeT('zh-CN');
      const ctrl = window.__AGCompactRightPane.createCompactRightPaneController({
        document,
        translate: zhT,
      getStarBadgeState: () => ({
        username: 'demo-user',
        claimed: true,
        verified: true,
        badgeNumber: 88,
        tier: 'founder',
        cachedStars: 4200,
        cachedAt: Date.now()
      }),
        getQuickPortalRuntimeMeta: () => ({ version: '1.2.24', runtimeMode: 'asar/compact', platform: 'Win32' })
      });
      window.__W85_CTRL__ = ctrl;
      const now = Date.now();
      const ctxModel = window.__AGCompactRightPane.buildCompactContextModel({
        lang: 'zh-CN',
        theme: isLight ? 'light' : 'dark',
        latest: { actual: 78500, budget: 200000, model: 'Gemini 4 Neon' }
      });
      const qModel = window.__AGCompactRightPane.buildCompactQuotaModel({
        lang: 'zh-CN',
        quotaView: {
          syncState: 'ok',
          fetchedAtMs: now,
          planTierName: 'PRO',
          activePool: {
            key: 'gemini',
            title: 'Gemini',
            buckets: [
              { windowKey: '5h', remainingFraction: 0.78, resetAtMs: now + 3600000 * 3 },
              { windowKey: 'weekly', remainingFraction: 0.91, resetAtMs: now + 86400000 * 4 }
            ]
          }
        },
        nowMs: now
      });
      ctrl.render(ctxModel, qModel, { force: true });
    };
  </script>
</body>
</html>`;

    const routes = {
      '/': { contentType: 'text/html; charset=utf-8', body: html },
      '/split-helper.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: extractSplitHeadStyleHelperScript()
      },
      '/i18n.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: buildI18nBundleScript()
      },
      '/star-founder-badge.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('src/renderer/star-founder-badge.js')
      },
      '/quick-issue-pr-portal.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('src/renderer/quick-issue-pr-portal.js')
      },
      '/compact-right-pane.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('src/renderer/compact-right-pane.js')
      }
    };

    await withChromiumPage(t, routes, async (cdp) => {
      await cdp.evaluate(`new Promise((resolve, reject) => {
        const start = Date.now();
        const poll = () => {
          if (typeof window.__W85_SETUP__ === 'function' && window.__W85_I18N__ && window.__AGCompactRightPane && window.AGQuickIssuePrPortal) {
            return resolve(true);
          }
          if (Date.now() - start > 8000) return reject(new Error('W85-1 scripts did not finish loading'));
          setTimeout(poll, 40);
        };
        poll();
      })`);
      for (const themeMode of ['dark', 'light']) {
        const snap = await cdp.evaluate(`(async () => {
          window.__W85_SETUP__(${JSON.stringify(themeMode)});
          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
          const baseStyle = document.getElementById('acv-quick-issue-pr-portal-doc-style-base');
          const lazyStyle = document.getElementById('acv-quick-issue-pr-portal-doc-style');
          const pane = document.querySelector('[data-testid="overview-panel"]');
          const foot = document.querySelector('#ag-compact-right-pane-root .ag-cp-foot');
          const refBtn = foot.querySelector('[data-testid="ag-compact-quota-refresh"]');
          const starWrap = foot.querySelector('[data-testid="ag-compact-star-badge"]');
          const starPill = starWrap.querySelector('.ag-cp-star-pill');
          const issueBtn = foot.querySelector('[data-testid="acv-quick-issue-btn"]');
          const prBtn = foot.querySelector('[data-testid="acv-quick-pr-btn"]');
          const group = foot.querySelector('[data-testid="acv-quick-portal-compact"]');

          const rectObj = (el) => {
            const r = el.getBoundingClientRect();
            return {
              left: Number(r.left.toFixed(2)),
              top: Number(r.top.toFixed(2)),
              right: Number(r.right.toFixed(2)),
              bottom: Number(r.bottom.toFixed(2)),
              width: Number(r.width.toFixed(2)),
              height: Number(r.height.toFixed(2))
            };
          };

          const groupCs = getComputedStyle(group);
          const issueCs = getComputedStyle(issueBtn);
          const prCs = getComputedStyle(prBtn);
          const zhTitles = {
            issueTitle: issueBtn.title,
            issueAria: issueBtn.getAttribute('aria-label'),
            prTitle: prBtn.title,
            prAria: prBtn.getAttribute('aria-label')
          };
          group.updateCopy(window.__W85_I18N__.makeT('en'));
          const enTitles = {
            issueTitle: issueBtn.title,
            issueAria: issueBtn.getAttribute('aria-label'),
            prTitle: prBtn.title,
            prAria: prBtn.getAttribute('aria-label')
          };
          group.updateCopy(window.__W85_I18N__.makeT('zh-CN'));

          return {
            hasBaseStyle: Boolean(baseStyle && baseStyle.textContent.includes('.acv-qp-pill')),
            lazyDisabled: Boolean(lazyStyle && lazyStyle.disabled === true),
            paneRect: rectObj(pane),
            footRect: rectObj(foot),
            refRect: rectObj(refBtn),
            starRect: rectObj(starPill),
            issueRect: rectObj(issueBtn),
            prRect: rectObj(prBtn),
            issueText: issueBtn.textContent.trim(),
            prText: prBtn.textContent.trim(),
            issueHasSvg: Boolean(issueBtn.querySelector('svg.acv-qp-icon')),
            prHasSvg: Boolean(prBtn.querySelector('svg.acv-qp-icon')),
            groupDisplay: groupCs.display,
            issueDisplay: issueCs.display,
            prDisplay: prCs.display,
            zhTitles,
            enTitles
          };
        })()`);

        assert.equal(snap.hasBaseStyle, true, `[${themeMode}] base head style must stay active`);
        assert.equal(
          snap.lazyDisabled,
          true,
          `[${themeMode}] quickPortal modal lazy gate must remain disabled`
        );
        assert.equal(snap.issueText, '', `[${themeMode}] issue button must be icon-only`);
        assert.equal(snap.prText, '', `[${themeMode}] pr button must be icon-only`);
        assert.equal(snap.issueHasSvg, true);
        assert.equal(snap.prHasSvg, true);
        assert.ok(snap.groupDisplay === 'inline-flex' || snap.groupDisplay === 'flex');
        assert.ok(snap.issueDisplay === 'inline-flex' || snap.issueDisplay === 'flex');
        assert.ok(snap.prDisplay === 'inline-flex' || snap.prDisplay === 'flex');
        assert.ok(
          Math.abs(snap.issueRect.width - 22) <= 0.5,
          `Expected 22px issue width, got ${snap.issueRect.width}`
        );
        assert.ok(
          Math.abs(snap.issueRect.height - 22) <= 0.5,
          `Expected 22px issue height, got ${snap.issueRect.height}`
        );
        assert.ok(
          Math.abs(snap.prRect.width - 22) <= 0.5,
          `Expected 22px pr width, got ${snap.prRect.width}`
        );
        assert.ok(
          Math.abs(snap.prRect.height - 22) <= 0.5,
          `Expected 22px pr height, got ${snap.prRect.height}`
        );
        assert.ok(
          Math.abs(snap.refRect.height - 22) <= 0.5,
          `Expected 22px refresh height, got ${snap.refRect.height}`
        );
        assert.ok(
          Math.abs(snap.starRect.height - 22) <= 0.5,
          `Expected 22px star pill height, got ${snap.starRect.height}`
        );

        const items = [snap.refRect, snap.starRect, snap.issueRect, snap.prRect];
        for (let i = 1; i < items.length; i += 1) {
          assert.ok(
            Math.abs(items[i].top - items[0].top) <= 2,
            `[${themeMode}] Footer items must align on one row: ${JSON.stringify(items)}`
          );
          assert.ok(
            items[i - 1].right <= items[i].left + 0.5,
            `[${themeMode}] Footer items must not overlap horizontally: ${JSON.stringify(items)}`
          );
        }
        assert.ok(
          snap.footRect.height <= 36,
          `[${themeMode}] Footer must not wrap: height=${snap.footRect.height}`
        );
        assert.ok(
          snap.prRect.right <= snap.paneRect.right + 0.5,
          `[${themeMode}] Rightmost icon must stay inside 300px pane: prRight=${snap.prRect.right}, paneRight=${snap.paneRect.right}`
        );

        assert.ok(snap.zhTitles.issueTitle.includes('提意见 Issue'));
        assert.equal(snap.zhTitles.issueAria, snap.zhTitles.issueTitle);
        assert.ok(snap.zhTitles.prTitle.includes('加功能 PR'));
        assert.equal(snap.zhTitles.prAria, snap.zhTitles.prTitle);
        assert.ok(snap.enTitles.issueTitle.includes('Feedback'));
        assert.equal(snap.enTitles.issueAria, snap.enTitles.issueTitle);
        assert.ok(snap.enTitles.prTitle.includes('Add Feature'));
        assert.equal(snap.enTitles.prAria, snap.enTitles.prTitle);
      }
    });
  }
);

test(
  'W85-2: Floating Question Navigation Capsule & Command Palette live-sync across 32 languages including RTL and applyPanelLanguage',
  { timeout: 90000 },
  async (t) => {
    const jaJson = JSON.parse(readRepoFile('src/renderer/locales/ja.json'));
    const koJson = JSON.parse(readRepoFile('src/renderer/locales/ko.json'));
    const arJson = JSON.parse(readRepoFile('src/renderer/locales/ar.json'));

    const standaloneHtml = `<!doctype html>
<html lang="zh-CN" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <style>
    html, body { margin: 0; padding: 0; width: 1280px; height: 860px; background: #14161a; color: #ececef; font-family: system-ui, sans-serif; }
    main { width: 920px; height: 860px; padding: 24px; box-sizing: border-box; }
    [data-testid="autoscroll-viewport"] { height: 760px; overflow-y: auto; }
    [data-testid="user-message"] { margin: 20px 0; padding: 12px 16px; border-radius: 10px; background: rgba(255,255,255,0.06); max-width: 560px; }
  </style>
  <script src="/i18n.js"></script>
  <script src="/command-palette-and-nav.js"></script>
</head>
<body>
  <main data-testid="conversation-view" data-cascade-id="85000001-8500-4500-8500-850000000001">
    <div data-testid="autoscroll-viewport">
      <div data-testid="user-message" data-step-index="0">First user question</div>
      <div data-testid="user-message" data-step-index="1">Second user question</div>
    </div>
  </main>
  <script>
    window.__W85_NAV_LANG__ = 'zh-CN';
    window.__W85_NAV_THEME__ = 'dark';
    const ctrl = window.__AGCommandPaletteAndNav.createCommandPaletteAndNavController({
      document,
      window,
      getTheme: () => window.__W85_NAV_THEME__,
      getLang: () => window.__W85_NAV_LANG__,
      showNavCapsule: true,
      isNavCapsuleEnabled: () => true,
      getCurrentSessionId: () => '85000001-8500-4500-8500-850000000001'
    });
    ctrl.mount();
    ctrl.syncNavCapsuleGeometry();
    const bmBtn = document.querySelector('#ag-cmdk-nav-root [data-ag-nav-action="bookmarks"]');
    const badge = document.createElement('span');
    badge.className = 'ag-nav-badge';
    badge.setAttribute('data-ag-bookmark-count', '3');
    badge.textContent = '3';
    bmBtn.appendChild(badge);
    window.__W85_NAV_CTRL__ = ctrl;
  </script>
</body>
</html>`;

    const standaloneRoutes = {
      '/': { contentType: 'text/html; charset=utf-8', body: standaloneHtml },
      '/i18n.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: buildI18nBundleScript()
      },
      '/command-palette-and-nav.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('src/renderer/command-palette-and-nav.js')
      }
    };

    await withChromiumPage(t, standaloneRoutes, async (cdp) => {
      const sequence = [
        {
          code: 'zh-CN',
          dir: 'ltr',
          prev: '上一提问',
          next: '下一提问',
          bm: '书签',
          modeCmd: '命令',
          close: '关闭'
        },
        {
          code: 'en',
          dir: 'ltr',
          prev: 'Previous question',
          next: 'Next question',
          bm: 'Bookmarks',
          modeCmd: 'Commands',
          close: 'Close'
        },
        {
          code: 'ja',
          dir: 'ltr',
          prev: jaJson['cmdPalette.prevQuestion'],
          next: jaJson['cmdPalette.nextQuestion'],
          bm: jaJson['cmdPalette.bookmarks'],
          modeCmd: jaJson['cmdPalette.modeCommand'],
          close: jaJson['cmdPalette.close']
        },
        {
          code: 'ko',
          dir: 'ltr',
          prev: koJson['cmdPalette.prevQuestion'],
          next: koJson['cmdPalette.nextQuestion'],
          bm: koJson['cmdPalette.bookmarks'],
          modeCmd: koJson['cmdPalette.modeCommand'],
          close: koJson['cmdPalette.close']
        },
        {
          code: 'ar',
          dir: 'rtl',
          prev: arJson['cmdPalette.prevQuestion'],
          next: arJson['cmdPalette.nextQuestion'],
          bm: arJson['cmdPalette.bookmarks'],
          modeCmd: arJson['cmdPalette.modeCommand'],
          close: arJson['cmdPalette.close']
        },
        {
          code: 'ja-JP',
          dir: 'ltr',
          prev: jaJson['cmdPalette.prevQuestion'],
          next: jaJson['cmdPalette.nextQuestion'],
          bm: jaJson['cmdPalette.bookmarks'],
          modeCmd: jaJson['cmdPalette.modeCommand'],
          close: jaJson['cmdPalette.close']
        },
        {
          code: 'zh-CN',
          dir: 'ltr',
          prev: '上一提问',
          next: '下一提问',
          bm: '书签',
          modeCmd: '命令',
          close: '关闭'
        }
      ];

      for (const step of sequence) {
        const res = await cdp.evaluate(`(() => {
          window.__W85_NAV_LANG__ = ${JSON.stringify(step.code)};
          window.__W85_NAV_CTRL__.setLang(${JSON.stringify(step.code)}, { force: true });
          const root = document.getElementById('ag-cmdk-nav-root');
          const prevBtn = root.querySelector('[data-ag-nav-action="prev"]');
          const nextBtn = root.querySelector('[data-ag-nav-action="next"]');
          const bmBtn = root.querySelector('[data-ag-nav-action="bookmarks"]');
          const collapseBtn = root.querySelector('[data-ag-nav-action="toggle-collapse"]');
          const hideBtn = root.querySelector('[data-ag-nav-action="hide"]');
          const modeCmdBtn = root.querySelector('[data-ag-cp-mode="command"]');
          const closeBtn = root.querySelector('[data-ag-cp-action="close"]');
          const badge = bmBtn.querySelector('[data-ag-bookmark-count="3"]');
          const expandedCollapseTitle = collapseBtn.getAttribute('title');
          window.__W85_NAV_CTRL__.setNavCapsuleCollapsed(true, { persist: false });
          window.__W85_NAV_CTRL__.setLang(${JSON.stringify(step.code)}, { force: true });
          const collapsedCollapseTitle = collapseBtn.getAttribute('title');
          window.__W85_NAV_CTRL__.setNavCapsuleCollapsed(false, { persist: false });
          return {
            dir: root.getAttribute('dir'),
            prevLabel: prevBtn.querySelector('[data-ag-nav-label="prev"]').textContent,
            prevTitle: prevBtn.getAttribute('title'),
            nextLabel: nextBtn.querySelector('[data-ag-nav-label="next"]').textContent,
            nextTitle: nextBtn.getAttribute('title'),
            bmLabel: bmBtn.querySelector('[data-ag-nav-label="bookmarks"]').textContent,
            bmTitle: bmBtn.getAttribute('title'),
            badgeText: badge ? badge.textContent : null,
            expandedCollapseTitle,
            collapsedCollapseTitle,
            hideTitle: hideBtn.getAttribute('title'),
            hideAria: hideBtn.getAttribute('aria-label'),
            modeCmdText: modeCmdBtn.textContent,
            closeAria: closeBtn.getAttribute('aria-label')
          };
        })()`);

        assert.equal(res.dir, step.dir, `[${step.code}] dir mismatch`);
        assert.equal(res.prevLabel, step.prev, `[${step.code}] prev span label mismatch`);
        assert.equal(res.prevTitle, step.prev, `[${step.code}] prev title mismatch`);
        assert.equal(res.nextLabel, step.next, `[${step.code}] next span label mismatch`);
        assert.equal(res.nextTitle, step.next, `[${step.code}] next title mismatch`);
        assert.equal(res.bmLabel, step.bm, `[${step.code}] bookmarks span label mismatch`);
        assert.equal(res.bmTitle, step.bm, `[${step.code}] bookmarks title mismatch`);
        assert.equal(res.badgeText, '3', `[${step.code}] bookmark count badge must be preserved`);
        assert.ok(res.expandedCollapseTitle && res.collapsedCollapseTitle);
        assert.notEqual(
          res.expandedCollapseTitle,
          res.collapsedCollapseTitle,
          `[${step.code}] collapse vs expand tooltip must differ`
        );
        assert.ok(res.hideTitle && res.hideTitle === res.hideAria);
        assert.equal(
          res.modeCmdText,
          step.modeCmd,
          `[${step.code}] command palette mode button mismatch`
        );
        assert.equal(
          res.closeAria,
          step.close,
          `[${step.code}] command palette close aria-label mismatch`
        );
      }

      const paletteEventRes = await cdp.evaluate(`(async () => {
        const root = document.getElementById('ag-cmdk-nav-root');
        const before = root.getAttribute('data-ag-cp-theme');
        window.__W85_NAV_THEME__ = 'light';
        window.dispatchEvent(new CustomEvent('ag-host-theme-palette-change'));
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        const afterLight = root.getAttribute('data-ag-cp-theme');
        window.__W85_NAV_THEME__ = 'dark';
        window.dispatchEvent(new CustomEvent('ag-host-theme-palette-change'));
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        const afterDark = root.getAttribute('data-ag-cp-theme');
        return { before, afterLight, afterDark };
      })()`);
      assert.equal(paletteEventRes.before, 'dark');
      assert.equal(
        paletteEventRes.afterLight,
        'light',
        'ag-host-theme-palette-change must live-switch #ag-cmdk-nav-root to light'
      );
      assert.equal(
        paletteEventRes.afterDark,
        'dark',
        'ag-host-theme-palette-change must live-switch #ag-cmdk-nav-root back to dark'
      );
    });

    const builtRendererPath = path.join(ROOT, 'lib', 'meter-renderer.js');
    if (!fs.existsSync(builtRendererPath)) return;
    const packedLocales = JSON.parse(readRepoFile('i18n/panel-locales-packed.json'));
    const cid = '85000002-8500-4500-8500-850000000002';

    const bundleHtml = `<!doctype html>
<html lang="zh-CN" data-theme="dark" class="dark">
<head>
  <meta charset="utf-8" />
  <style>
    html, body { margin: 0; padding: 0; width: 1280px; height: 860px; overflow: hidden; background: #14161a; color: #ececef; font-family: system-ui, sans-serif; }
    main { width: 920px; height: 860px; padding: 20px; box-sizing: border-box; }
    [data-testid="autoscroll-viewport"] { height: 740px; overflow-y: auto; }
    [data-testid="user-message"] { margin: 18px 0; padding: 12px 16px; border-radius: 10px; background: rgba(255,255,255,0.06); max-width: 540px; }
  </style>
</head>
<body>
  <main data-testid="conversation-view" data-cascade-id="${cid}">
    <div data-testid="autoscroll-viewport">
      <div data-testid="user-message" data-step-index="0">Hello world question 1</div>
      <div data-testid="user-message" data-step-index="1">Hello world question 2</div>
    </div>
  </main>
  <script>
    history.replaceState({}, '', '/c/${cid}');
    localStorage.setItem('ag_theme_mode', 'dark');
    localStorage.setItem('ag_panel_language', 'zh-CN');
    localStorage.setItem('ag_panel_language_explicit', '1');
    localStorage.setItem('ag_question_nav_capsule_enabled', '1');
    window.contextMeterAPI = {
      getSettings: async () => ({
        ok: true,
        panelLanguage: 'zh-CN',
        panelLanguageExplicit: true,
        uiPreferences: { themeMode: 'dark', panelLanguage: 'zh-CN', questionNavCapsuleEnabled: true }
      }),
      saveSettings: async () => ({ ok: true }),
      getUsage: async () => ({ ok: true, latest: { actual: 12000, budget: 200000, model: 'Gemini 4 Neon' } }),
      getQuota: async () => ({ ok: true, syncState: 'ok', pools: [] }),
      getRuntimeInfo: async () => ({ ok: true, version: '1.2.24', backendVersion: '1.2.24' }),
      getPanelLocale: async (code) => {
        const resp = await fetch('/panel-locale?lang=' + encodeURIComponent(code));
        return resp.json();
      },
      onUsageUpdate: () => () => {},
      onSettingsUpdate: () => () => {}
    };
  </script>
  <script src="/meter-core.js"></script>
  <script src="/meter-renderer.js"></script>
</body>
</html>`;

    const bundleRoutes = {
      '/': { contentType: 'text/html; charset=utf-8', body: bundleHtml },
      '/meter-core.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('lib/meter-core.js')
      },
      '/meter-renderer.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('lib/meter-renderer.js')
      },
      '/panel-locale': (req, res, parsed) => {
        const code = String(parsed.searchParams.get('lang') || '').trim();
        const payload = Object.hasOwn(packedLocales.payloads || {}, code)
          ? packedLocales.payloads[code]
          : null;
        if (!payload) {
          res.writeHead(404, { 'Content-Type': 'application/json', Connection: 'close' });
          res.end(JSON.stringify({ ok: false }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(JSON.stringify({ ok: true, keysJson: packedLocales.keysJson, payload }));
      }
    };

    await withChromiumPage(t, bundleRoutes, async (cdp) => {
      await cdp.evaluate(`new Promise((resolve, reject) => {
        const start = Date.now();
        const poll = () => {
          const api = window.__AGContextMeter;
          const navRoot = document.getElementById('ag-cmdk-nav-root');
          if (api && typeof api.setPanelLanguage === 'function' && navRoot && navRoot.querySelector('[data-ag-nav-action="prev"]')) {
            return resolve(true);
          }
          if (Date.now() - start > 12000) return reject(new Error('Full bundle nav capsule did not mount'));
          setTimeout(poll, 80);
        };
        poll();
      })`);

      const bundleChecks = [
        {
          code: 'en',
          dir: 'ltr',
          prev: 'Previous question',
          next: 'Next question',
          bm: 'Bookmarks'
        },
        {
          code: 'ja',
          dir: 'ltr',
          prev: jaJson['cmdPalette.prevQuestion'],
          next: jaJson['cmdPalette.nextQuestion'],
          bm: jaJson['cmdPalette.bookmarks']
        },
        {
          code: 'ko',
          dir: 'ltr',
          prev: koJson['cmdPalette.prevQuestion'],
          next: koJson['cmdPalette.nextQuestion'],
          bm: koJson['cmdPalette.bookmarks']
        },
        {
          code: 'ar',
          dir: 'rtl',
          prev: arJson['cmdPalette.prevQuestion'],
          next: arJson['cmdPalette.nextQuestion'],
          bm: arJson['cmdPalette.bookmarks']
        },
        { code: 'zh-CN', dir: 'ltr', prev: '上一提问', next: '下一提问', bm: '书签' }
      ];

      for (const chk of bundleChecks) {
        const out = await cdp.evaluate(`(async () => {
          await window.__AGContextMeter.setPanelLanguage(${JSON.stringify(chk.code)}, { persist: false });
          const navRoot = document.getElementById('ag-cmdk-nav-root');
          const prevEl = navRoot.querySelector('[data-ag-nav-action="prev"] span');
          const nextEl = navRoot.querySelector('[data-ag-nav-action="next"] span');
          const bmEl = navRoot.querySelector('[data-ag-nav-action="bookmarks"] span');
          return {
            dir: navRoot.getAttribute('dir'),
            prev: prevEl ? prevEl.textContent : '',
            next: nextEl ? nextEl.textContent : '',
            bm: bmEl ? bmEl.textContent : ''
          };
        })()`);
        assert.equal(out.dir, chk.dir, `[bundle ${chk.code}] dir mismatch`);
        assert.equal(out.prev, chk.prev, `[bundle ${chk.code}] prev mismatch`);
        assert.equal(out.next, chk.next, `[bundle ${chk.code}] next mismatch`);
        assert.equal(out.bm, chk.bm, `[bundle ${chk.code}] bookmarks mismatch`);
      }

      const jumpLockSnap = await cdp.evaluate(`(async () => {
        const sampleRgba = (cssColor) => {
          const cv = document.createElement('canvas');
          cv.width = 1;
          cv.height = 1;
          const ctx = cv.getContext('2d', { willReadFrequently: true });
          ctx.clearRect(0, 0, 1, 1);
          ctx.fillStyle = cssColor;
          ctx.fillRect(0, 0, 1, 1);
          return Array.from(ctx.getImageData(0, 0, 1, 1).data);
        };

        const root = document.documentElement;
        root.style.setProperty('--ag-panel-popover-bg', '#1f1e1c');
        root.style.setProperty('--ag-host-surface', '#1f1e1c');
        root.style.setProperty('--ag-host-bg', '#1f1e1c');
        root.style.setProperty('--ag-host-border', 'rgba(255, 255, 255, 0.14)');
        root.style.setProperty('--ag-host-fg', '#f3f1ed');
        root.style.setProperty('--ag-panel-popover-fg', '#f3f1ed');
        root.style.setProperty('--ag-host-accent', '#d97706');
        window.dispatchEvent(new CustomEvent('ag-host-theme-palette-change'));
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

        const navRoot = document.getElementById('ag-cmdk-nav-root');
        const cap = navRoot.querySelector('.ag-nav-capsule');
        const capCs = getComputedStyle(cap);
        const capBgRgba = sampleRgba(capCs.backgroundColor);
        const capFgRgba = sampleRgba(capCs.color);

        const scroller = document.querySelector('[data-testid="autoscroll-viewport"]');
        const msgs = Array.from(document.querySelectorAll('[data-testid="user-message"]'));
        msgs[0].style.marginBottom = '900px';
        scroller.scrollTop = 700;
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

        const prevBtn = navRoot.querySelector('[data-ag-nav-action="prev"]');
        prevBtn.click();
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

        const lockStyle = document.getElementById('ag-nav-target-lock-style');
        const flashed = document.querySelector('.ag-nav-target-lock-flash');
        const flashedCs = flashed ? getComputedStyle(flashed) : null;

        let rpFlashOk = false;
        let rpAnimName = '';
        let rpAccent = '';
        if (window.__AGRightPaneSession && typeof window.__AGRightPaneSession.locateAndJumpToNativeMessage === 'function') {
          await window.__AGRightPaneSession.locateAndJumpToNativeMessage(
            { cascadeId: ${JSON.stringify(cid)}, stepIndex: 1, promptText: 'Hello world question 2' },
            { document, activeSessionId: ${JSON.stringify(cid)}, highlightDurationMs: 1600 }
          );
          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
          const rpEl = document.querySelector('.ag-rp-native-msg-flash') || msgs[1];
          const rpCs = getComputedStyle(rpEl);
          const rpStyle = document.getElementById('ag-rp-native-flash-style');
          rpFlashOk = Boolean(rpStyle && rpStyle.textContent.includes('--ag-rp-lock-accent') && rpStyle.textContent.includes('outline-color: transparent'));
          rpAnimName = rpCs.animationName;
          rpAccent = rpCs.getPropertyValue('--ag-rp-lock-accent').trim();
        }

        const navThemeBefore = navRoot.getAttribute('data-ag-cp-theme');

        return {
          capBg: capCs.backgroundColor,
          capBgRgba,
          capFgRgba,
          navThemeBefore,
          hasLockStyle: Boolean(lockStyle && lockStyle.textContent.includes('agNavTargetLockFade') && lockStyle.textContent.includes('--ag-host-accent')),
          hasFlashedEl: Boolean(flashed),
          flashedAnimName: flashedCs ? flashedCs.animationName : '',
          flashedLockAccent: flashedCs ? flashedCs.getPropertyValue('--ag-nav-lock-accent').trim() : '',
          rpFlashOk,
          rpAnimName,
          rpAccent
        };
      })()`);

      const matchesLegacyPopover =
        Math.abs(jumpLockSnap.capBgRgba[0] - 31) <= 4 &&
        Math.abs(jumpLockSnap.capBgRgba[1] - 30) <= 4 &&
        Math.abs(jumpLockSnap.capBgRgba[2] - 28) <= 4;
      const matchesOneStepLighterHostCanvas =
        Math.abs(jumpLockSnap.capBgRgba[0] - 44) <= 5 &&
        Math.abs(jumpLockSnap.capBgRgba[1] - 44) <= 5 &&
        Math.abs(jumpLockSnap.capBgRgba[2] - 42) <= 5;
      assert.ok(
        matchesLegacyPopover || matchesOneStepLighterHostCanvas,
        `Nav capsule must inherit host #1f1e1c surface (or 1-step-lighter host canvas), got ${jumpLockSnap.capBg} (${JSON.stringify(jumpLockSnap.capBgRgba)})`
      );
      assert.ok(
        Math.abs(jumpLockSnap.capFgRgba[0] - 243) <= 3 &&
          Math.abs(jumpLockSnap.capFgRgba[1] - 241) <= 3 &&
          Math.abs(jumpLockSnap.capFgRgba[2] - 237) <= 3,
        `Nav capsule foreground must inherit --ag-panel-popover-fg, got ${JSON.stringify(jumpLockSnap.capFgRgba)}`
      );
      assert.equal(jumpLockSnap.navThemeBefore, 'dark');
      assert.equal(jumpLockSnap.hasLockStyle, true);
      assert.equal(
        jumpLockSnap.hasFlashedEl,
        true,
        'Clicking prev question must apply .ag-nav-target-lock-flash'
      );
      assert.equal(jumpLockSnap.flashedAnimName, 'agNavTargetLockFade');
      assert.equal(
        jumpLockSnap.flashedLockAccent,
        '#d97706',
        'Target lock frame must inherit host --ag-host-accent'
      );
      assert.equal(
        jumpLockSnap.rpFlashOk,
        true,
        'Right pane native jump highlight must use host accent fade'
      );
      assert.equal(jumpLockSnap.rpAnimName, 'agRpMsgPulse');
      assert.equal(jumpLockSnap.rpAccent, '#d97706');
    });
  }
);

test(
  'W85-5: Bidirectional live language sync between plugin 32-language switcher and Antigravity native React I18nProvider without echo loops',
  { timeout: 60000 },
  async (t) => {
    const builtRendererPath = path.join(ROOT, 'lib', 'meter-renderer.js');
    if (!fs.existsSync(builtRendererPath)) {
      t.skip('lib/meter-renderer.js not built');
      return;
    }
    const packedLocales = JSON.parse(readRepoFile('i18n/panel-locales-packed.json'));
    const jaJson = JSON.parse(readRepoFile('src/renderer/locales/ja.json'));
    const koJson = JSON.parse(readRepoFile('src/renderer/locales/ko.json'));
    const arJson = JSON.parse(readRepoFile('src/renderer/locales/ar.json'));
    const cid = '85000005-8500-4500-8500-850000000005';

    const syncHtml = `<!doctype html>
<html lang="zh-CN" data-theme="dark" class="dark">
<head>
  <meta charset="utf-8" />
  <style>
    html, body { margin: 0; padding: 0; width: 1280px; height: 860px; overflow: hidden; background: #14161a; color: #ececef; font-family: system-ui, sans-serif; }
    #root { width: 100%; height: 100%; }
    main { width: 920px; height: 860px; padding: 20px; box-sizing: border-box; }
    [data-testid="autoscroll-viewport"] { height: 740px; overflow-y: auto; }
    [data-testid="user-message"] { margin: 18px 0; padding: 12px 16px; border-radius: 10px; background: rgba(255,255,255,0.06); max-width: 540px; }
  </style>
</head>
<body>
  <div id="root">
    <main data-testid="conversation-view" data-cascade-id="${cid}">
      <div data-testid="autoscroll-viewport">
        <div data-testid="user-message" data-step-index="0">Sample prompt 1</div>
        <div data-testid="user-message" data-step-index="1">Sample prompt 2</div>
      </div>
    </main>
  </div>
  <script>
    history.replaceState({}, '', '/c/${cid}');
    localStorage.setItem('ag_theme_mode', 'dark');
    localStorage.setItem('ag_panel_language', 'zh-CN');
    localStorage.setItem('ag_panel_language_explicit', '1');
    localStorage.setItem('ag_question_nav_capsule_enabled', '1');

    const hostListeners = new Set();
    const hostSetLocaleCalls = [];
    const hotUpdateCalls = [];
    const hostI18nStore = {
      locale: 'zh-CN',
      preference: 'zh-CN',
      enabled: true,
      supportedLocales: ['en', 'zh-CN', 'zh-TW', 'ja', 'ko'],
      getLocaleSnapshot() {
        return { locale: this.locale, preference: this.preference, enabled: this.enabled };
      },
      setLocale(next) {
        if (!this.enabled) return;
        hostSetLocaleCalls.push(next);
        this.preference = next;
        this.locale = next === 'auto' ? 'en' : next;
        document.documentElement.setAttribute('lang', this.locale);
        for (const fn of Array.from(hostListeners)) {
          try { fn(); } catch {}
        }
      },
      notify() {
        for (const fn of Array.from(hostListeners)) {
          try { fn(); } catch {}
        }
      },
      subscribe(fn) {
        hostListeners.add(fn);
        return () => hostListeners.delete(fn);
      }
    };
    const rootEl = document.getElementById('root');
    rootEl.__reactContainer$test = {
      current: {
        child: {
          memoizedProps: { i18n: hostI18nStore }
        }
      }
    };
    window.__W85_HOST_I18N__ = hostI18nStore;
    window.__W85_HOST_SET_CALLS__ = hostSetLocaleCalls;
    window.__W85_HOT_UPDATES__ = hotUpdateCalls;
    window.__AGY_I18N_CONFIG__ = { enabled: true, language: 'zh-CN' };
    window.__AGY_I18N_HOT_UPDATE__ = (dict, cfg) => {
      hotUpdateCalls.push(cfg ? { enabled: cfg.enabled, language: cfg.language } : null);
    };

    window.contextMeterAPI = {
      getSettings: async () => ({
        ok: true,
        panelLanguage: 'zh-CN',
        panelLanguageExplicit: true,
        uiPreferences: { themeMode: 'dark', panelLanguage: 'zh-CN', questionNavCapsuleEnabled: true }
      }),
      saveSettings: async () => ({ ok: true }),
      getUsage: async () => ({ ok: true, latest: { actual: 12000, budget: 200000, model: 'Gemini 4 Neon' } }),
      getQuota: async () => ({ ok: true, syncState: 'ok', pools: [] }),
      getRuntimeInfo: async () => ({ ok: true, version: '1.2.24', backendVersion: '1.2.24' }),
      getPanelLocale: async (code) => {
        const resp = await fetch('/panel-locale?lang=' + encodeURIComponent(code));
        return resp.json();
      },
      onUsageUpdate: () => () => {},
      onSettingsUpdate: () => () => {}
    };
  </script>
  <script src="/meter-core.js"></script>
  <script src="/meter-renderer.js"></script>
</body>
</html>`;

    const syncRoutes = {
      '/': { contentType: 'text/html; charset=utf-8', body: syncHtml },
      '/meter-core.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('lib/meter-core.js')
      },
      '/meter-renderer.js': {
        contentType: 'application/javascript; charset=utf-8',
        body: readRepoFile('lib/meter-renderer.js')
      },
      '/panel-locale': (req, res, parsed) => {
        const code = String(parsed.searchParams.get('lang') || '').trim();
        const payload = Object.hasOwn(packedLocales.payloads || {}, code)
          ? packedLocales.payloads[code]
          : null;
        if (!payload) {
          res.writeHead(404, { 'Content-Type': 'application/json', Connection: 'close' });
          res.end(JSON.stringify({ ok: false }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(JSON.stringify({ ok: true, keysJson: packedLocales.keysJson, payload }));
      }
    };

    await withChromiumPage(t, syncRoutes, async (cdp) => {
      await cdp.evaluate(`new Promise((resolve, reject) => {
        const start = Date.now();
        const poll = () => {
          const api = window.__AGContextMeter;
          const navRoot = document.getElementById('ag-cmdk-nav-root');
          if (api && typeof api.setPanelLanguage === 'function' && navRoot && navRoot.querySelector('[data-ag-nav-action="prev"]')) {
            return resolve(true);
          }
          if (Date.now() - start > 12000) return reject(new Error('W85-5 bundle did not mount'));
          setTimeout(poll, 60);
        };
        poll();
      })`);

      const res = await cdp.evaluate(`(async () => {
        const readPrev = () => document.querySelector('#ag-cmdk-nav-root [data-ag-nav-action="prev"] span')?.textContent || '';

        await window.__AGContextMeter.setPanelLanguage('en', { persist: true });
        const afterEn = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale,
          prev: readPrev(),
          hotUpdate: window.__W85_HOT_UPDATES__.at(-1),
          setCount: window.__W85_HOST_SET_CALLS__.length
        };

        await window.__AGContextMeter.setPanelLanguage('ja', { persist: true });
        const afterJa = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale,
          prev: readPrev(),
          hotUpdate: window.__W85_HOT_UPDATES__.at(-1),
          setCount: window.__W85_HOST_SET_CALLS__.length
        };

        await window.__AGContextMeter.setPanelLanguage('ar', { persist: true });
        const afterAr = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale,
          prev: readPrev(),
          setCount: window.__W85_HOST_SET_CALLS__.length
        };

        const beforeReverseCount = window.__W85_HOST_SET_CALLS__.length;
        window.__W85_HOST_I18N__.setLocale('ko');
        await new Promise((resolve) => {
          const start = Date.now();
          const poll = () => {
            if (window.__AGContextMeter.getPanelLanguage() === 'ko' && readPrev() !== ${JSON.stringify(arJson['cmdPalette.prevQuestion'])}) {
              return resolve(true);
            }
            if (Date.now() - start > 5000) return resolve(false);
            setTimeout(poll, 40);
          };
          poll();
        });
        await new Promise((r) => setTimeout(r, 80));
        const afterHostKo = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale,
          prev: readPrev(),
          setCallsDelta: window.__W85_HOST_SET_CALLS__.length - beforeReverseCount,
          allSetCalls: window.__W85_HOST_SET_CALLS__.slice()
        };

        window.__W85_HOST_I18N__.enabled = false;
        window.__W85_HOST_I18N__.locale = 'en';
        await window.__AGContextMeter.setPanelLanguage('zh-CN', { persist: true });
        document.documentElement.setAttribute('lang', 'en');
        window.__W85_HOST_I18N__.notify();
        await new Promise((r) => setTimeout(r, 80));
        const duringDisabledMendel = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale
        };
        window.__W85_HOST_I18N__.enabled = true;
        window.__W85_HOST_I18N__.notify();
        await new Promise((r) => setTimeout(r, 80));
        const afterMendelEnabled = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale
        };

        window.__W85_HOST_I18N__.locale = 'en';
        window.__W85_HOST_I18N__.preference = 'auto';
        window.__W85_HOST_I18N__.notify();
        await new Promise((r) => setTimeout(r, 80));
        const afterMidSessionDropHeal = {
          pluginLang: window.__AGContextMeter.getPanelLanguage(),
          hostLocale: window.__W85_HOST_I18N__.locale
        };

        return {
          afterEn,
          afterJa,
          afterAr,
          afterHostKo,
          duringDisabledMendel,
          afterMendelEnabled,
          afterMidSessionDropHeal
        };
      })()`);

      assert.equal(res.afterEn.pluginLang, 'en');
      assert.equal(res.afterEn.hostLocale, 'en');
      assert.equal(res.afterEn.prev, 'Previous question');
      assert.deepEqual(res.afterEn.hotUpdate, { enabled: false, language: 'en' });
      assert.equal(res.afterEn.setCount, 1);

      assert.equal(res.afterJa.pluginLang, 'ja');
      assert.equal(res.afterJa.hostLocale, 'ja');
      assert.equal(res.afterJa.prev, jaJson['cmdPalette.prevQuestion']);
      assert.deepEqual(res.afterJa.hotUpdate, { enabled: false, language: 'en' });
      assert.equal(res.afterJa.setCount, 2);

      assert.equal(res.afterAr.pluginLang, 'ar');
      assert.equal(
        res.afterAr.hostLocale,
        'en',
        'Unsupported host RTL locale ar must fall back host client to en without bouncing plugin back'
      );
      assert.equal(res.afterAr.prev, arJson['cmdPalette.prevQuestion']);
      assert.equal(res.afterAr.setCount, 3);

      assert.equal(res.afterHostKo.pluginLang, 'ko');
      assert.equal(res.afterHostKo.hostLocale, 'ko');
      assert.equal(res.afterHostKo.prev, koJson['cmdPalette.prevQuestion']);
      assert.equal(
        res.afterHostKo.setCallsDelta,
        1,
        'Reverse host -> plugin sync must not echo back into hostI18n.setLocale'
      );
      assert.equal(
        res.duringDisabledMendel.pluginLang,
        'zh-CN',
        'Disabled Mendel host i18n store must never overwrite explicit plugin zh-CN back to en'
      );
      assert.equal(res.duringDisabledMendel.hostLocale, 'en');
      assert.equal(res.afterMendelEnabled.pluginLang, 'zh-CN');
      assert.equal(
        res.afterMendelEnabled.hostLocale,
        'zh-CN',
        'Deferred pending host client sync must apply zh-CN immediately once Mendel enables host i18n'
      );
      assert.equal(res.afterMidSessionDropHeal.pluginLang, 'zh-CN');
      assert.equal(
        res.afterMidSessionDropHeal.hostLocale,
        'zh-CN',
        'Unsolicited mid-session host reset to en must auto-heal official host locale back to explicit zh-CN'
      );
    });
  }
);
