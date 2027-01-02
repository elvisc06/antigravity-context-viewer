'use strict';

const path = require('path');
const { execFile } = require('child_process');

const LS_WATCHDOG_SNAPSHOT_TIMEOUT_MS = 3500;
const LS_WATCHDOG_MAX_SNAPSHOT_PROCS = 60;
const LS_WATCHDOG_SILENT_STALL_DEFAULT_MS = 40000;
const LS_WATCHDOG_MODEL_WAIT_DEFAULT_MS = 75000;
const LS_WATCHDOG_HEAVY_MODEL_WAIT_MS = 210000;
const LS_WATCHDOG_MODEL_WAIT_MAX_MS = 300000;
const LS_WATCHDOG_GENERATING_CEILING_DEFAULT_MS = 120000;
const LS_WATCHDOG_HEAVY_GENERATING_CEILING_MS = 270000;
const LS_WATCHDOG_CHECKPOINT_STALL_DEFAULT_MS = 240000;
const LS_WATCHDOG_COMPACT_USER_INPUT_GRACE_MS = 150000;
const LS_WATCHDOG_SUBAGENT_START_MIN_MS = 45000;
const LS_WATCHDOG_SUBAGENT_START_COLD_MS = 75000;
const LS_WATCHDOG_SUBAGENT_START_MAX_AGE_MS = 30 * 60 * 1000;
const LS_WATCHDOG_PRE_SPAWN_MIN_MS = 60000;
const LS_WATCHDOG_STREAM_CONFIRM_GAP_DEFAULT_MS = 15000;
const LS_WATCHDOG_FLEET_STALL_DEFAULT_MS = 45000;
const LS_WATCHDOG_CANARY_RECENCY_MS = 25000;
const LS_WATCHDOG_SUBAGENT_ORPHAN_GRACE_MS = 180000;
const LS_WATCHDOG_SEND_SLA_DEFAULT_MS = 25000;
const LS_WATCHDOG_TRAJECTORY_LOAD_DEFAULT_MS = 12000;
const LS_WATCHDOG_PROBE_BUDGET_DEFAULT_MS = 7000;
const LS_WATCHDOG_SNAPSHOT_CACHE_TTL_MS = 2500;
const LS_WATCHDOG_FLEET_CACHE_TTL_MS = 5000;
const LS_WATCHDOG_PROBE_CACHE_TTL_MS = 3000;
const LS_WATCHDOG_BASELINE_CACHE_MAX = 64;
const LS_WATCHDOG_BASELINE_CACHE_TTL_MS = 10 * 60 * 1000;

const LS_PTY_INFRA_NAME_RE = /^(?:conhost|openconsole|winpty-agent|ptyspawn|conpty)(?:\.exe)?$/i;
const LS_HOOK_CMD_RE =
  /(?:[/\\]hooks[/\\]|rehydrate_after_compact|empty_response_guard|silent_turn_nudge|auto_guard_hook|acv-(?:native|rehydrate)[^\s]*\s+hook\b)/i;
const LS_INFRA_CMD_RE =
  /(?:sidecar_sdk|register_loader|[/\\]sidecars[/\\]|AntigravityContextMeter|live-runtime[/\\]cli\.js|cli\.js\s+watch|mcp[-_]?server|mcp_config|[/\\]mcp[/\\]|@modelcontextprotocol|chrome-devtools-mcp|fastmcp|playwright-mcp|[/\\]\.gemini[/\\]config[/\\]plugins[/\\]|\bcontext-provider\b|Get-CimInstance\s+Win32_Process)/i;
const LS_BOOT_DAEMON_RE =
  /(?:--stdio\b|--server\b|\b(?:daemon|sidecar|lsp|mcp|context-provider)\b)/i;
const LS_BOOT_RUNTIME_DAEMON_RE =
  /(?:(?:^|\s|[/\\])(?:node|python\d*|deno|bun|java|go|ruby|dotnet|electron|npx|uvx|uv)(?:\.exe)?(?:\s|$)|--stdio\b|--server\b|\b(?:daemon|sidecar|lsp|mcp|context-provider)\b)/i;
const LS_INTERACTIVE_SHELL_CMD_RE =
  /(?:^|[/\\])(?:powershell|pwsh|bash|zsh|sh)(?:\.exe)?\b[^\n]*(?:-Command\b|-EncodedCommand\b|-c\b|-lc\b)/i;
const LS_THIN_WRAPPER_CMD_RE = /^(?:.*[/\\])?(?:cmd(?:\.exe)?|sh|bash)\b[^\n]*\s(?:\/c|-c)\s/i;

const WATCHDOG_COMMAND_TOOL_RE =
  /(?:^|[_.:/-])(?:run_command|execute_command|exec_command|command_status|send_command_input|fast_run_checks|run_checks|run_shell|execute_shell|shell_exec|shell_command|run_terminal_command|terminal_exec|terminal_command|run_powershell|bash_exec|bash)(?:$|[_.:/-])|(?:^|[^a-z])(?:runCommand|executeCommand|commandStatus)(?:$|[^a-z])/i;
const WATCHDOG_ASYNC_WAIT_TOOL_RE =
  /(?:^|[_.:/-])(?:invoke_subagent|run_workflow|sleep|browser_subagent|subagent|spawn_subagent|wait_for_subagent|wait_for_task|swarm_wait|wait_for_swarm|await_swarm|wait_for_message|await_message)(?:$|[_.:/-])|(?:^|[^a-z])(?:invokeSubagent|runWorkflow|browserSubagent|swarmWait)(?:$|[^a-z])/i;
const WATCHDOG_ASYNC_CRUD_EXCLUDE_RE =
  /(?:^|[_.:/-])(?:get|list|delete|cancel|remove|read|update|edit|describe|show|check|manage|kill|stop|status|post|send|create|define|register|configure|inspect)_?(?:subagent|swarm|board|message)s?(?:$|[_.:/-])|(?:^|[_.:/-])(?:subagent|swarm)_?(?:status|list|get|cancel|kill|create|delete|manage|post|read|define|register|configure|inspect)(?:$|[_.:/-])/i;
const WATCHDOG_SCHEDULE_WAIT_TOOL_RE =
  /^(?:schedule|mcp_[a-z0-9_-]+_schedule|create_schedule|schedule_(?:timer|wait|task|job|cron)|set_timer)$/i;
const WATCHDOG_SCHEDULE_CRUD_RE =
  /(?:^|[_.:/-])(?:get|list|delete|cancel|remove|read|update|edit|describe|show|check|manage)_?schedule(?:s)?(?:$|[_.:/-])/i;

const UUID_RE = /^[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/i;

const _snapshotSingleFlight = new Map();
const _snapshotCache = new Map();
const _fleetCache = new Map();
const _probeSingleFlight = new Map();
const _probeResultCache = new Map();
const _stepBaselineByCascade = new Map();

function resetWatchdogProbeCachesForTest() {
  _snapshotSingleFlight.clear();
  _snapshotCache.clear();
  _fleetCache.clear();
  _probeSingleFlight.clear();
  _probeResultCache.clear();
  _stepBaselineByCascade.clear();
}

function isWatchdogAsyncWaitToolName(rawName) {
  const name = String(rawName || '').trim().slice(0, 128);
  if (!name) return false;
  if (WATCHDOG_SCHEDULE_CRUD_RE.test(name)) return false;
  if (WATCHDOG_ASYNC_CRUD_EXCLUDE_RE.test(name)) return false;
  return WATCHDOG_ASYNC_WAIT_TOOL_RE.test(name) || WATCHDOG_SCHEDULE_WAIT_TOOL_RE.test(name);
}

function matchLanguageServerFreezeConsoleMessage(rawMessage, sanitizeFn) {
  const msg = String(rawMessage || '');
  if (!msg) return null;
  const clean = (s) =>
    (typeof sanitizeFn === 'function' ? sanitizeFn(s, { redactPii: true }) : String(s)).slice(
      0,
      240
    );
  if (/conversation_start_confirmation_timed_out/i.test(msg)) {
    return {
      kind: 'start_confirmation_timed_out',
      matchedPattern: 'conversation_start_confirmation_timed_out',
      excerpt: clean(msg)
    };
  }
  if (
    /(?:timed out waiting for conversation start|StartCascade\b[^\n]{0,160}(?:deadline_exceeded|timed?\s*out|unresponsive))/i.test(
      msg
    )
  ) {
    return {
      kind: 'start_confirmation_timed_out',
      matchedPattern: 'start_cascade_timed_out',
      excerpt: clean(msg)
    };
  }
  if (/executor has not processed the previous input yet/i.test(msg)) {
    return {
      kind: 'executor_input_stalled',
      matchedPattern: 'executor_input_stalled',
      excerpt: clean(msg)
    };
  }
  if (
    /(?:SendUserCascadeMessage\b[^\n]{0,160}(?:failed_precondition|deadline_exceeded|timed?\s*out)|cascade\s+executor[^\n]{0,120}(?:stalled|deadlocked|not accepting input))/i.test(
      msg
    )
  ) {
    return {
      kind: 'executor_input_stalled',
      matchedPattern: 'send_user_cascade_stalled',
      excerpt: clean(msg)
    };
  }
  if (
    /(?:LanguageServerService\b[^\n]{0,160}(?:DEADLINE_EXCEEDED|ECONNREFUSED|socket hang up|upstream request timeout)|language[\s_-]*server(?:\.exe)?[^\n]{0,120}(?:heartbeat timed?\s*out|ipc channel closed|exited unexpectedly))/i.test(
      msg
    )
  ) {
    return {
      kind: 'ls_rpc_unresponsive',
      matchedPattern: 'ls_rpc_console_unresponsive',
      excerpt: clean(msg)
    };
  }
  return null;
}

function parsePosixEtimeToSec(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  const m = /^(?:(\d+)-)?(?:(\d{1,2}):)?(\d{1,2}):(\d{2})$/.exec(s);
  if (!m) return null;
  const days = m[1] ? Number(m[1]) : 0;
  const hours = m[2] ? Number(m[2]) : 0;
  const mins = Number(m[3]);
  const secs = Number(m[4]);
  if (![days, hours, mins, secs].every(Number.isFinite)) return null;
  return days * 86400 + hours * 3600 + mins * 60 + secs;
}

function classifyLanguageServerChildProcess(proc, context = {}) {
  if (!proc || typeof proc !== 'object') return 'infra';
  const pid = Number(proc.pid) || 0;
  const name = String(proc.name || '').trim();
  const cmd = String(proc.commandLine || '').trim();
  const rootSet = context.rootSet instanceof Set ? context.rootSet : new Set();
  if (rootSet.has(pid) || /^language_server/i.test(name)) {
    return 'root';
  }
  if (LS_PTY_INFRA_NAME_RE.test(name)) {
    return 'infra';
  }
  if (LS_HOOK_CMD_RE.test(cmd)) {
    return 'hook';
  }
  if (LS_INFRA_CMD_RE.test(cmd)) {
    return 'infra';
  }
  const ageSec = Number.isFinite(Number(proc.ageSec)) ? Number(proc.ageSec) : null;
  const rootAgeSec = Number.isFinite(Number(context.rootAgeSec))
    ? Number(context.rootAgeSec)
    : null;
  const nameCmd = `${name} ${cmd}`;
  const isInteractiveShell = LS_INTERACTIVE_SHELL_CMD_RE.test(cmd);
  if (
    ageSec !== null &&
    rootAgeSec !== null &&
    rootAgeSec >= 20 &&
    ageSec >= 10 &&
    Math.abs(rootAgeSec - ageSec) <= 15 &&
    !isInteractiveShell &&
    LS_BOOT_RUNTIME_DAEMON_RE.test(nameCmd)
  ) {
    return 'infra';
  }
  if (ageSec !== null && ageSec >= 300 && !isInteractiveShell) {
    if (rootAgeSec !== null) {
      const startedWithLsBoot = rootAgeSec >= 120 && ageSec >= Math.max(300, rootAgeSec - 90);
      if (startedWithLsBoot && LS_BOOT_RUNTIME_DAEMON_RE.test(nameCmd)) {
        return 'infra';
      }
    } else if (ageSec >= 1800 && LS_BOOT_DAEMON_RE.test(nameCmd)) {
      return 'infra';
    }
  }
  return 'transient_command';
}

function classifyLanguageServerProcessTree(snapshot = {}) {
  const rawList = Array.isArray(snapshot?.processes) ? snapshot.processes : [];
  const hostLsPid =
    Number.isInteger(Number(snapshot?.hostLsPid)) && Number(snapshot.hostLsPid) > 0
      ? Number(snapshot.hostLsPid)
      : null;
  const rootSet = new Set(
    hostLsPid
      ? [hostLsPid]
      : rawList
          .filter((p) => /^language_server/i.test(String(p?.name || '')))
          .map((p) => Number(p.pid))
  );
  for (const p of rawList) {
    if (/^language_server/i.test(String(p?.name || '')) && Number(p?.pid) > 0) {
      rootSet.add(Number(p.pid));
    }
  }
  let rootAgeSec = null;
  for (const p of rawList) {
    if (rootSet.has(Number(p?.pid)) && Number.isFinite(Number(p?.ageSec))) {
      const a = Number(p.ageSec);
      if (rootAgeSec === null || a > rootAgeSec) rootAgeSec = a;
    }
  }

  const byPid = new Map();
  const childrenByPid = new Map();
  for (const p of rawList) {
    const pid = Number(p?.pid) || 0;
    const ppid = Number(p?.ppid) || 0;
    if (pid > 0) {
      byPid.set(pid, p);
      if (ppid > 0) {
        if (!childrenByPid.has(ppid)) childrenByPid.set(ppid, []);
        childrenByPid.get(ppid).push(pid);
      }
    }
  }

  const directRoleByPid = new Map();
  for (const p of rawList) {
    const pid = Number(p?.pid) || 0;
    if (pid <= 0) continue;
    directRoleByPid.set(pid, classifyLanguageServerChildProcess(p, { rootSet, rootAgeSec }));
  }

  const resolvedRoleByPid = new Map();
  const resolveRole = (pid) => {
    if (resolvedRoleByPid.has(pid)) return resolvedRoleByPid.get(pid);
    const direct = directRoleByPid.get(pid) || 'transient_command';
    if (direct === 'root' || direct === 'infra' || direct === 'hook') {
      resolvedRoleByPid.set(pid, direct);
      return direct;
    }
    const visited = new Set([pid]);
    let cur = byPid.get(pid);
    while (cur && Number(cur.ppid) > 0) {
      const ppid = Number(cur.ppid);
      if (visited.has(ppid) || rootSet.has(ppid)) break;
      visited.add(ppid);
      const pRole = directRoleByPid.get(ppid);
      if (pRole === 'infra' || pRole === 'hook') {
        resolvedRoleByPid.set(pid, pRole);
        return pRole;
      }
      cur = byPid.get(ppid);
    }
    resolvedRoleByPid.set(pid, direct);
    return direct;
  };

  for (const p of rawList) {
    const pid = Number(p?.pid) || 0;
    if (pid > 0) resolveRole(pid);
  }

  for (let pass = 0; pass < 6; pass += 1) {
    let changed = false;
    for (let i = rawList.length - 1; i >= 0; i -= 1) {
      const p = rawList[i];
      const pid = Number(p?.pid) || 0;
      if (pid <= 0 || resolvedRoleByPid.get(pid) !== 'transient_command') continue;
      const cmdLine = String(p?.commandLine || '').trim();
      if (!LS_THIN_WRAPPER_CMD_RE.test(cmdLine)) continue;
      const kids = childrenByPid.get(pid) || [];
      if (kids.length === 0) continue;
      const kidRoles = kids.map((kid) => resolvedRoleByPid.get(kid) || 'transient_command');
      if (kidRoles.every((r) => r === 'infra' || r === 'hook')) {
        resolvedRoleByPid.set(pid, kidRoles.includes('hook') ? 'hook' : 'infra');
        changed = true;
      }
    }
    if (!changed) break;
  }

  let childCount = 0;
  let transientCommandChildCount = 0;
  let infraChildCount = 0;
  let hookChildCount = 0;
  const transientCommandChildren = [];
  const classifiedProcesses = rawList.map((p) => {
    const pid = Number(p?.pid) || 0;
    const role = pid > 0 ? resolveRole(pid) : 'infra';
    if (role !== 'root') {
      childCount += 1;
      if (role === 'transient_command') {
        transientCommandChildCount += 1;
        transientCommandChildren.push({
          pid,
          ppid: Number(p?.ppid) || 0,
          name: String(p?.name || '').slice(0, 80),
          ageSec: Number.isFinite(Number(p?.ageSec)) ? Number(p.ageSec) : null,
          cpuTime: Number.isFinite(Number(p?.cpuTime)) ? Number(p.cpuTime) : null,
          ioBytes: Number.isFinite(Number(p?.ioBytes)) ? Number(p.ioBytes) : null,
          commandLine: String(p?.commandLine || '')
        });
      } else if (role === 'hook') {
        hookChildCount += 1;
      } else {
        infraChildCount += 1;
      }
    }
    return { ...p, role };
  });

  return {
    childCount,
    transientCommandChildCount,
    infraChildCount,
    hookChildCount,
    transientCommandChildren,
    processes: classifiedProcesses
  };
}

function captureLanguageServerProcessTreeSnapshotAsync(options = {}, deps = {}) {
  const detectHostLsFn =
    typeof deps.detectCurrentHostLanguageServer === 'function'
      ? deps.detectCurrentHostLanguageServer
      : () => null;
  const sanitizeCmdFn =
    typeof deps.sanitizeProcessCommandLineForDiagnostic === 'function'
      ? deps.sanitizeProcessCommandLineForDiagnostic
      : (s) => String(s || '').slice(0, 220);

  const hostLs = detectHostLsFn(options);
  const hostLsPid = hostLs && Number.isInteger(hostLs.pid) && hostLs.pid > 0 ? hostLs.pid : null;
  const isCustomExec = typeof options._execFile === 'function';
  const cacheKey = `${options.platform || process.platform}:${hostLsPid || 'any'}`;
  const nowMs = Date.now();

  if (!isCustomExec && options.bypassSnapshotCache !== true) {
    const cached = _snapshotCache.get(cacheKey);
    if (cached && nowMs - cached.atMs < LS_WATCHDOG_SNAPSHOT_CACHE_TTL_MS) {
      return Promise.resolve(cached.value);
    }
    const inflight = _snapshotSingleFlight.get(cacheKey);
    if (inflight) return inflight;
  }

  const capturedAt = new Date().toISOString();
  const execFileFn = isCustomExec ? options._execFile : execFile;
  const platform = options.platform || process.platform;
  const timeoutMs = Number.isFinite(Number(options.timeoutMs))
    ? Math.max(500, Math.min(10000, Number(options.timeoutMs)))
    : LS_WATCHDOG_SNAPSHOT_TIMEOUT_MS;

  const finishWithProcesses = (rawProcesses) => {
    const classified = classifyLanguageServerProcessTree({ hostLsPid, processes: rawProcesses });
    const safeProcesses = classified.processes.map((p) => ({
      ...p,
      commandLine: sanitizeCmdFn(p.commandLine)
    }));
    const safeTransientChildren = classified.transientCommandChildren.map((p) => ({
      ...p,
      commandLine: sanitizeCmdFn(p.commandLine)
    }));
    return {
      capturedAt,
      platform,
      hostLsPid,
      processes: safeProcesses,
      childCount: classified.childCount,
      transientCommandChildCount: classified.transientCommandChildCount,
      infraChildCount: classified.infraChildCount,
      hookChildCount: classified.hookChildCount,
      transientCommandChildren: safeTransientChildren
    };
  };

  const emptyResult = (error) => ({
    capturedAt,
    platform,
    hostLsPid,
    processes: [],
    childCount: 0,
    transientCommandChildCount: 0,
    infraChildCount: 0,
    hookChildCount: 0,
    transientCommandChildren: [],
    ...(error ? { error } : {})
  });

  const runPromise =
    platform === 'win32'
      ? new Promise((resolve) => {
          const psScript = [
            '$ErrorActionPreference = "SilentlyContinue"',
            '$all = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CreationDate, CommandLine, KernelModeTime, UserModeTime, ReadTransferCount, WriteTransferCount)',
            '$byParent = @{}',
            'foreach ($p in $all) { $pp = [int]$p.ParentProcessId; if (-not $byParent.ContainsKey($pp)) { $byParent[$pp] = New-Object System.Collections.ArrayList }; [void]$byParent[$pp].Add($p) }',
            `$rootPids = @(${hostLsPid ? hostLsPid : ''})`,
            'if ($rootPids.Count -eq 0) { $rootPids = @($all | Where-Object { $_.Name -like "language_server*" } | ForEach-Object { [int]$_.ProcessId }) }',
            '$byId = @{}',
            'foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }',
            '$queue = New-Object System.Collections.Queue',
            '$seen = @{}',
            'foreach ($rp in $rootPids) { if ($rp -gt 0 -and -not $seen.ContainsKey($rp)) { $seen[$rp] = $true; $queue.Enqueue($rp) } }',
            '$out = New-Object System.Collections.ArrayList',
            '$now = Get-Date',
            `while ($queue.Count -gt 0 -and $out.Count -lt ${LS_WATCHDOG_MAX_SNAPSHOT_PROCS}) {`,
            '  $cur = $queue.Dequeue()',
            '  if ($byId.ContainsKey($cur)) {',
            '    $proc = $byId[$cur]',
            '    $ageSec = $null',
            '    if ($proc.CreationDate) { try { $ageSec = [math]::Round(($now - $proc.CreationDate).TotalSeconds, 1) } catch {} }',
            '    $cpuTime = $null; $ioBytes = $null',
            '    try { $cpuTime = [double]$proc.KernelModeTime + [double]$proc.UserModeTime } catch {}',
            '    try { $ioBytes = [double]$proc.ReadTransferCount + [double]$proc.WriteTransferCount } catch {}',
            '    [void]$out.Add([pscustomobject]@{ pid = [int]$proc.ProcessId; ppid = [int]$proc.ParentProcessId; name = [string]$proc.Name; ageSec = $ageSec; cpuTime = $cpuTime; ioBytes = $ioBytes; commandLine = [string]$proc.CommandLine })',
            '  }',
            '  if ($byParent.ContainsKey($cur)) {',
            '    foreach ($ch in $byParent[$cur]) { $cp = [int]$ch.ProcessId; if (-not $seen.ContainsKey($cp)) { $seen[$cp] = $true; $queue.Enqueue($cp) } }',
            '  }',
            '}',
            'ConvertTo-Json -InputObject @($out) -Compress -Depth 3'
          ].join('; ');
          try {
            execFileFn(
              'powershell.exe',
              ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', psScript],
              {
                encoding: 'utf8',
                timeout: timeoutMs,
                windowsHide: true,
                maxBuffer: 512 * 1024
              },
              (err, stdout) => {
                if (err && !stdout) {
                  resolve(emptyResult(err?.message || 'ps_snapshot_failed'));
                  return;
                }
                try {
                  const raw = String(stdout || '').trim();
                  const parsed = raw ? JSON.parse(raw) : [];
                  const arr = Array.isArray(parsed) ? parsed : parsed ? [parsed] : [];
                  const rawProcesses = arr
                    .slice(0, LS_WATCHDOG_MAX_SNAPSHOT_PROCS)
                    .map((item) => ({
                      pid: Number(item?.pid) || 0,
                      ppid: Number(item?.ppid) || 0,
                      name: String(item?.name || '').slice(0, 80),
                      ageSec: Number.isFinite(Number(item?.ageSec)) ? Number(item.ageSec) : null,
                      cpuTime: Number.isFinite(Number(item?.cpuTime)) ? Number(item.cpuTime) : null,
                      ioBytes: Number.isFinite(Number(item?.ioBytes)) ? Number(item.ioBytes) : null,
                      commandLine: String(item?.commandLine || '')
                    }))
                    .filter((item) => item.pid > 0);
                  resolve(finishWithProcesses(rawProcesses));
                } catch (parseErr) {
                  resolve(emptyResult(parseErr?.message || 'ps_snapshot_parse_failed'));
                }
              }
            );
          } catch (spawnErr) {
            resolve(emptyResult(spawnErr?.message || 'ps_snapshot_spawn_failed'));
          }
        })
      : new Promise((resolve) => {
          try {
            execFileFn(
              'ps',
              ['-eo', 'pid=,ppid=,etime=,args='],
              {
                encoding: 'utf8',
                timeout: timeoutMs,
                maxBuffer: 512 * 1024
              },
              (err, stdout) => {
                if (err && !stdout) {
                  resolve(emptyResult(err?.message || 'ps_snapshot_failed'));
                  return;
                }
                const byId = new Map();
                const byParent = new Map();
                const rootPids = [];
                if (hostLsPid) rootPids.push(hostLsPid);
                for (const line of String(stdout || '').split(/\r?\n/)) {
                  const m = line
                    .trim()
                    .match(/^(\d+)\s+(\d+)\s+(?:((?:\d+-)?(?:\d{1,2}:)?\d{1,2}:\d{2})\s+)?(.+)$/);
                  if (!m) continue;
                  const pid = Number(m[1]);
                  const ppid = Number(m[2]);
                  const ageSec = m[3] ? parsePosixEtimeToSec(m[3]) : null;
                  const rest = String(m[4] || '').trim();
                  const firstTok = rest.split(/\s+/)[0] || '';
                  const name = path.posix.basename(firstTok.replace(/\\/g, '/')).slice(0, 80);
                  const rec = { pid, ppid, name, ageSec, commandLine: rest };
                  byId.set(pid, rec);
                  if (!byParent.has(ppid)) byParent.set(ppid, []);
                  byParent.get(ppid).push(rec);
                  if (!hostLsPid && /^language_server/i.test(name)) rootPids.push(pid);
                }
                const seen = new Set();
                const queue = [];
                for (const rp of rootPids) {
                  if (rp > 0 && !seen.has(rp)) {
                    seen.add(rp);
                    queue.push(rp);
                  }
                }
                const rawProcesses = [];
                while (queue.length > 0 && rawProcesses.length < LS_WATCHDOG_MAX_SNAPSHOT_PROCS) {
                  const cur = queue.shift();
                  const rec = byId.get(cur);
                  if (rec) rawProcesses.push(rec);
                  for (const ch of byParent.get(cur) || []) {
                    if (!seen.has(ch.pid)) {
                      seen.add(ch.pid);
                      queue.push(ch.pid);
                    }
                  }
                }
                resolve(finishWithProcesses(rawProcesses));
              }
            );
          } catch (spawnErr) {
            resolve(emptyResult(spawnErr?.message || 'ps_snapshot_spawn_failed'));
          }
        });

  if (!isCustomExec) {
    _snapshotSingleFlight.set(cacheKey, runPromise);
    runPromise
      .then((res) => {
        if (!res?.error) {
          _snapshotCache.set(cacheKey, { atMs: Date.now(), value: res });
          if (_snapshotCache.size > 16) {
            const oldestKey = _snapshotCache.keys().next().value;
            if (oldestKey !== undefined) _snapshotCache.delete(oldestKey);
          }
        }
      })
      .finally(() => {
        if (_snapshotSingleFlight.get(cacheKey) === runPromise) {
          _snapshotSingleFlight.delete(cacheKey);
        }
      });
  }

  return runPromise;
}

function buildWatchdogStepSignatureSafe(step) {
  if (!step || typeof step !== 'object') return '';
  try {
    const collectorMod = require('./meter-collector');
    if (typeof collectorMod?.buildLastStepSignature === 'function') {
      return collectorMod.buildLastStepSignature(step);
    }
  } catch {}
  return '';
}

function extractWatchdogStepToolNames(step) {
  if (!step || typeof step !== 'object') return [];
  const names = [];
  const seen = new Set();
  const pushName = (raw) => {
    const s = String(raw || '').trim().slice(0, 128);
    if (s && !seen.has(s) && names.length < 64) {
      seen.add(s);
      names.push(s);
    }
  };
  pushName(step.metadata?.toolCall?.name);
  pushName(step.metadata?.toolCall?.toolName);
  pushName(step.metadata?.toolCall?.functionName);
  pushName(step.metadata?.tool_call?.name);
  pushName(step.metadata?.tool_call?.tool_name);
  pushName(step.metadata?.toolName);
  pushName(step.toolCall?.name);
  pushName(step.toolCall?.toolName);
  pushName(step.toolCall?.functionName);
  pushName(step.tool_call?.name);
  pushName(step.generic?.toolCall?.name);
  pushName(step.generic?.toolName);
  pushName(step.generic?.name);
  pushName(step.genericToolCall?.name);
  pushName(step.mcpTool?.toolName);
  pushName(step.mcpTool?.name);
  pushName(step.mcpToolCall?.name);
  const plannerCallLists = [
    step.plannerResponse?.toolCalls,
    step.plannerResponse?.tool_calls,
    step.toolCalls,
    step.tool_calls
  ];
  for (const list of plannerCallLists) {
    if (!Array.isArray(list)) continue;
    const cap = Math.min(list.length, 64);
    for (let i = 0; i < cap; i += 1) {
      const tc = list[i];
      if (!tc || typeof tc !== 'object') continue;
      pushName(tc.name || tc.function?.name || tc.functionName || tc.toolName);
      if (names.length >= 64) break;
    }
    if (names.length >= 64) break;
  }
  return names;
}

function isCompactSlashTextForWatchdog(raw) {
  if (typeof raw !== 'string') return { matched: false, hasExtra: false };
  const s = raw.trim();
  if (!s) return { matched: false, hasExtra: false };
  const patterns = [
    /^\/compact(?:\s+([\s\S]*))?$/i,
    /^\[\/?compact\]\(slashCommand;compact\)(?:\s+([\s\S]*))?$/i,
    /^\[\/?compact\]\(slash_command:\/\/compact\)(?:\s+([\s\S]*))?$/i
  ];
  for (const re of patterns) {
    const m = re.exec(s);
    if (m) {
      return { matched: true, hasExtra: Boolean(m[1] && m[1].trim()) };
    }
  }
  if (s.toLowerCase() === 'slash_command://compact') {
    return { matched: true, hasExtra: false };
  }
  return { matched: false, hasExtra: false };
}

function hasCompactScopeItemInNode(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 5) return false;
  const sc = node.slashCommand || node.slash_command || (node.case === 'slashCommand' ? node.value : null);
  if (sc && typeof sc === 'object') {
    const info = sc.info || sc;
    const names = [info?.name, info?.displayName, info?.display_name, sc.name, sc.command];
    for (const nm of names) {
      const clean = String(nm || '').trim().toLowerCase();
      if (clean === 'compact' || clean === '/compact') return true;
    }
  }
  for (const subKey of ['item', 'chunk', 'value', 'scopeItem', 'scope_item']) {
    if (node[subKey] && typeof node[subKey] === 'object' && hasCompactScopeItemInNode(node[subKey], depth + 1)) {
      return true;
    }
  }
  return false;
}

function detectCompactUserInputStep(step) {
  if (!step || typeof step !== 'object') {
    return { isCompactUserInput: false, compactHasAppendedPrompt: false };
  }
  const ui = step.userInput || step.user_input || null;
  if (!ui || typeof ui !== 'object') {
    return { isCompactUserInput: false, compactHasAppendedPrompt: false };
  }
  let matchedCompact = false;
  let hasAppendedPrompt = false;
  for (const k of ['query', 'userResponse', 'user_response', 'text', 'messageText', 'message_text']) {
    if (typeof ui[k] === 'string' && ui[k].trim()) {
      const hit = isCompactSlashTextForWatchdog(ui[k]);
      if (hit.matched) {
        matchedCompact = true;
        if (hit.hasExtra) hasAppendedPrompt = true;
      }
    }
  }
  const items = Array.isArray(ui.items) ? ui.items : [];
  let nonCompactTextAfter = false;
  for (const it of items) {
    if (typeof it === 'string') {
      const hit = isCompactSlashTextForWatchdog(it);
      if (hit.matched) {
        matchedCompact = true;
        if (hit.hasExtra) hasAppendedPrompt = true;
      } else if (matchedCompact && it.trim()) {
        nonCompactTextAfter = true;
      }
      continue;
    }
    if (!it || typeof it !== 'object') continue;
    if (hasCompactScopeItemInNode(it, 0)) {
      matchedCompact = true;
      continue;
    }
    const txt = typeof it.text === 'string'
      ? it.text
      : (typeof it.chunk?.text === 'string'
        ? it.chunk.text
        : (it.chunk?.case === 'text' && typeof it.chunk.value === 'string' ? it.chunk.value : (typeof it.item?.text === 'string' ? it.item.text : '')));
    if (txt) {
      const hit = isCompactSlashTextForWatchdog(txt);
      if (hit.matched) {
        matchedCompact = true;
        if (hit.hasExtra) hasAppendedPrompt = true;
      } else if (txt.trim()) {
        nonCompactTextAfter = true;
      }
    }
  }
  if (matchedCompact && nonCompactTextAfter) hasAppendedPrompt = true;
  return { isCompactUserInput: matchedCompact, compactHasAppendedPrompt: Boolean(matchedCompact && hasAppendedPrompt) };
}

function extractExpectedSubagentCountFromStep(step) {
  if (!step || typeof step !== 'object') return 1;
  const subObj = step.invokeSubagent || step.invoke_subagent || step.subagent || null;
  if (subObj && typeof subObj === 'object') {
    for (const k of ['subagents', 'tasks', 'agents', 'invocations']) {
      if (Array.isArray(subObj[k]) && subObj[k].length > 0) {
        return Math.min(32, subObj[k].length);
      }
    }
  }
  const argCandidates = [
    step.metadata?.toolCall?.arguments,
    step.metadata?.toolCall?.args,
    step.toolCall?.arguments,
    step.toolCall?.args
  ];
  for (const rawArgs of argCandidates) {
    let parsed = rawArgs;
    if (typeof rawArgs === 'string' && rawArgs.trim().startsWith('{')) {
      try { parsed = JSON.parse(rawArgs); } catch { parsed = null; }
    }
    if (parsed && typeof parsed === 'object') {
      for (const k of ['subagents', 'tasks', 'agents', 'invocations']) {
        if (Array.isArray(parsed[k]) && parsed[k].length > 0) {
          return Math.min(32, parsed[k].length);
        }
      }
    }
  }
  return 1;
}

function classifyCascadeStepForWatchdog(step) {
  if (!step || typeof step !== 'object') {
    return {
      inspected: false,
      lastStepType: '',
      lastStepStatus: '',
      toolName: '',
      toolNames: [],
      isTerminalStep: false,
      isTerminalErrorStep: false,
      isTerminalCanceledStep: false,
      isWaitingForUser: false,
      isAsyncWaitStep: false,
      isInvokeSubagentStep: false,
      expectedSubagentCount: 1,
      isCommandExecutionStep: false,
      isPendingToolCallPlanner: false,
      isGeneratingPlanner: false,
      isTerminalPlannerDone: false,
      hasEffectiveCompletion: false,
      isUserInput: false,
      isCompactUserInput: false,
      compactHasAppendedPrompt: false,
      isCheckpointStep: false,
      isCheckpointFailed: false,
      isRunningCheckpoint: false,
      isCompletedCheckpoint: false,
      checkpointCompletedAtMs: null,
      isCompletedScheduleWaitStep: false,
      isTerminalPassiveNotice: false,
      isEmptyGeneratingPlanner: false,
      isCleanModelWait: false,
      isHeavyStep: false,
      latestStepSignature: '',
      stepStartedAtMs: null,
      lastStepUpdatedAtMs: null
    };
  }
  const stepType = String(
    step.type || step.stepType || step.metadata?.stepType || ''
  ).toUpperCase();
  const stepStatus = String(step.status || step.metadata?.status || '').toUpperCase();
  const isPlannerStep = /PLANNER_RESPONSE/i.test(stepType);
  const toolNames = extractWatchdogStepToolNames(step);
  const isWaitingForUser = Boolean(
    /WAITING|PENDING_CONFIRMATION|AWAITING_USER|APPROVAL/i.test(stepStatus) ||
      step.waitingForUser === true ||
      step.waiting_for_user === true
  );
  const isTerminalStep = /DONE|COMPLETED|ERROR|FAILED|CANCELED|CANCELLED/i.test(stepStatus);
  const checkpointObj = step.checkpoint && typeof step.checkpoint === 'object' ? step.checkpoint : null;
  const isCheckpointStep = Boolean(/CHECKPOINT/i.test(stepType) || checkpointObj);
  const checkpointFailed = Boolean(
    checkpointObj?.modelSummarizationFailed === true ||
      checkpointObj?.model_summarization_failed === true
  );
  const isTerminalErrorStep = Boolean(
    /ERROR|FAILED/i.test(stepStatus) ||
      checkpointFailed ||
      (isTerminalStep && Boolean(step.error || step.errorMessage || step.metadata?.error))
  );
  const isTerminalCanceledStep = /CANCELED|CANCELLED/i.test(stepStatus);
  const isRunningCheckpoint = Boolean(isCheckpointStep && !isTerminalStep && !checkpointFailed);
  const isCompletedCheckpoint = Boolean(
    isCheckpointStep && isTerminalStep && !isTerminalErrorStep && !isTerminalCanceledStep
  );
  const hasPlannerToolCalls = Boolean(
    (Array.isArray(step.plannerResponse?.toolCalls) && step.plannerResponse.toolCalls.length > 0) ||
      (Array.isArray(step.plannerResponse?.tool_calls) &&
        step.plannerResponse.tool_calls.length > 0) ||
      (Array.isArray(step.toolCalls) && step.toolCalls.length > 0) ||
      (Array.isArray(step.tool_calls) && step.tool_calls.length > 0)
  );
  const allowPlannerToolExec = Boolean(
    isPlannerStep && hasPlannerToolCalls && /^(?:CORTEX_STEP_STATUS_)?RUNNING$/i.test(stepStatus)
  );
  const allowStepToolInspect = !isPlannerStep || allowPlannerToolExec;
  const isInvokeSubagentType = Boolean(
    allowStepToolInspect &&
      (/INVOKE_SUBAGENT/i.test(stepType) ||
        Boolean(step.invokeSubagent && typeof step.invokeSubagent === 'object') ||
        Boolean(step.invoke_subagent && typeof step.invoke_subagent === 'object') ||
        toolNames.some((n) => /(?:^|[_.:/-])(?:invoke_subagent|spawn_subagent)(?:$|[_.:/-])|^invokeSubagent$/i.test(n)))
  );
  const isInvokeSubagentStep = Boolean(isInvokeSubagentType && !isTerminalStep && !isWaitingForUser);
  const expectedSubagentCount = isInvokeSubagentType ? extractExpectedSubagentCountFromStep(step) : 1;
  const isAsyncWaitType = Boolean(
    allowStepToolInspect &&
      (/SUBAGENT|INVOKE_SUBAGENT|RUN_WORKFLOW|SCHEDULE|SWARM_WAIT/i.test(stepType) ||
        (step.browserSubagent && typeof step.browserSubagent === 'object') ||
        (step.subagent && typeof step.subagent === 'object') ||
        (step.invokeSubagent && typeof step.invokeSubagent === 'object') ||
        (step.invoke_subagent && typeof step.invoke_subagent === 'object') ||
        toolNames.some((n) => isWatchdogAsyncWaitToolName(n)))
  );
  const isAsyncWaitStep = Boolean(isAsyncWaitType && !isTerminalStep && !isWaitingForUser);
  const isCommandType = Boolean(
    allowStepToolInspect &&
      (/RUN_COMMAND|COMMAND_STATUS|SHELL|EXECUTE_COMMAND/i.test(stepType) ||
        (step.runCommand && typeof step.runCommand === 'object') ||
        (step.commandStatus && typeof step.commandStatus === 'object') ||
        toolNames.some((n) => WATCHDOG_COMMAND_TOOL_RE.test(n)))
  );
  const isCommandExecutionStep = Boolean(
    isCommandType && !isTerminalStep && !isWaitingForUser && !isAsyncWaitStep
  );
  const isPendingToolCallPlanner = Boolean(isPlannerStep && isTerminalStep && hasPlannerToolCalls);
  const isTerminalPlannerDone = Boolean(
    isPlannerStep && isTerminalStep && !hasPlannerToolCalls && !isWaitingForUser
  );
  const isUserInput = /USER_INPUT/i.test(stepType);
  const compactUserMeta = isUserInput
    ? detectCompactUserInputStep(step)
    : { isCompactUserInput: false, compactHasAppendedPrompt: false };
  const hasScheduleCrudTool = toolNames.some((n) => WATCHDOG_SCHEDULE_CRUD_RE.test(n));
  const isScheduleWaitTool = Boolean(
    !hasScheduleCrudTool &&
      ((/SCHEDULE/i.test(stepType) && !WATCHDOG_SCHEDULE_CRUD_RE.test(stepType)) ||
        toolNames.some((n) => WATCHDOG_SCHEDULE_WAIT_TOOL_RE.test(n)))
  );
  const isCompletedScheduleWaitStep = Boolean(
    isTerminalStep &&
      !isWaitingForUser &&
      !/ERROR|FAILED|CANCELED|CANCELLED/i.test(stepStatus) &&
      isScheduleWaitTool
  );
  const isTerminalPassiveNotice = Boolean(
    isTerminalStep &&
      !isPlannerStep &&
      !isUserInput &&
      !isWaitingForUser &&
      !hasPlannerToolCalls &&
      (/SYSTEM_MESSAGE|SYSTEM|NOTIFICATION|EVENT|WAKEUP|TIMER|EPHEMERAL_MESSAGE|CHECKPOINT/i.test(
        stepType
      ) ||
        (/GENERIC/i.test(stepType) && toolNames.length === 0))
  );
  const prObj =
    step.plannerResponse && typeof step.plannerResponse === 'object' ? step.plannerResponse : null;
  const hasPlannerOutput = Boolean(
    String(
      prObj?.modifiedResponse || prObj?.modified_response || prObj?.response || step.response || ''
    ).trim() || String(prObj?.thinking || step.thinking || '').trim()
  );
  const hasEffectiveCompletion = Boolean(
    isTerminalStep &&
      !isTerminalErrorStep &&
      !isTerminalCanceledStep &&
      !isUserInput &&
      ((isTerminalPlannerDone && hasPlannerOutput) ||
        (!isPlannerStep && !isTerminalPassiveNotice && !isCheckpointStep && toolNames.length > 0))
  );
  const isEmptyGeneratingPlanner = Boolean(
    isPlannerStep &&
      !isTerminalStep &&
      !isWaitingForUser &&
      !hasPlannerToolCalls &&
      !hasPlannerOutput
  );
  const isGeneratingPlanner = Boolean(
    isPlannerStep &&
      !isTerminalStep &&
      !isWaitingForUser &&
      /GENERATING|STREAMING/i.test(stepStatus) &&
      !isEmptyGeneratingPlanner
  );
  const isCleanModelWait = Boolean(
    (isTerminalStep || isEmptyGeneratingPlanner) &&
      !isPendingToolCallPlanner &&
      !isWaitingForUser &&
      !isAsyncWaitStep &&
      !isCommandExecutionStep &&
      !isRunningCheckpoint
  );
  const startedRaw =
    step.metadata?.startedAt || step.metadata?.createdAt || step.startedAt || step.createdAt || '';
  const parsedStarted = startedRaw ? Date.parse(String(startedRaw)) : NaN;
  const updatedRaw =
    step.metadata?.completedAt ||
    step.metadata?.updatedAt ||
    step.metadata?.createdAt ||
    step.updatedAt ||
    step.createdAt ||
    '';
  const parsedUpdated = updatedRaw ? Date.parse(String(updatedRaw)) : NaN;
  const checkpointCompletedAtMs = isCompletedCheckpoint && Number.isFinite(parsedUpdated)
    ? parsedUpdated
    : null;
  const rawThinkingLen = String(step.plannerResponse?.thinking || step.plannerResponse?.thought || step.thinking || '').length;
  let rawToolArgLen = 0;
  const tcArr = step.plannerResponse?.toolCalls || step.plannerResponse?.tool_calls || step.toolCalls || step.tool_calls;
  if (Array.isArray(tcArr)) {
    for (const tc of tcArr) {
      rawToolArgLen += String(tc?.arguments || tc?.argumentsJson || tc?.argsJson || tc?.input || '').length;
    }
  }
  const isHeavyStep = Boolean(rawThinkingLen >= 2000 || rawToolArgLen >= 16384);
  return {
    inspected: true,
    lastStepType: stepType,
    lastStepStatus: stepStatus,
    toolName: toolNames[0] || '',
    toolNames,
    isTerminalStep,
    isTerminalErrorStep,
    isTerminalCanceledStep,
    isWaitingForUser,
    isAsyncWaitStep,
    isInvokeSubagentStep,
    expectedSubagentCount,
    isCommandExecutionStep,
    isPendingToolCallPlanner,
    isGeneratingPlanner,
    isTerminalPlannerDone,
    hasEffectiveCompletion,
    isUserInput,
    isCompactUserInput: compactUserMeta.isCompactUserInput,
    compactHasAppendedPrompt: compactUserMeta.compactHasAppendedPrompt,
    isCheckpointStep,
    isCheckpointFailed: Boolean(isCheckpointStep && checkpointFailed),
    isRunningCheckpoint,
    isCompletedCheckpoint,
    checkpointCompletedAtMs,
    isCompletedScheduleWaitStep,
    isTerminalPassiveNotice,
    isEmptyGeneratingPlanner,
    isCleanModelWait,
    isHeavyStep,
    latestStepSignature: buildWatchdogStepSignatureSafe(step),
    stepStartedAtMs: Number.isFinite(parsedStarted) ? parsedStarted : null,
    lastStepUpdatedAtMs: Number.isFinite(parsedUpdated) ? parsedUpdated : null
  };
}

function isRpcTimeoutOrTransportError(err) {
  if (!err) return false;
  const msg = String(err?.message || err || '');
  const code = String(err?.code || '');
  return /timeout|timed?\s*out|deadline_exceeded|econnrefused|econnreset|etimedout|epipe|socket hang up|network|aborted|HTTP 50[234]\b/i.test(
    `${code} ${msg}`
  );
}

async function inspectCascadeTailStepForWatchdog(
  callRpcFn,
  cascadeId,
  numTotalSteps,
  probeTimeoutMs
) {
  if (!cascadeId || !UUID_RE.test(cascadeId)) {
    return { inspected: false, timedOut: false };
  }
  const numericSteps =
    Number.isFinite(Number(numTotalSteps)) && Number(numTotalSteps) > 0
      ? Number(numTotalSteps)
      : null;
  if (numericSteps === null) {
    return { inspected: false, timedOut: false };
  }
  const stepOffset = Math.max(0, numericSteps - 8);
  try {
    const page = await callRpcFn(
      'GetCascadeTrajectorySteps',
      {
        cascadeId,
        stepOffset,
        trajectoryVerbosity: 1
      },
      probeTimeoutMs
    );
    const steps = Array.isArray(page?.steps) ? page.steps : [];
    if (steps.length === 0) {
      return { inspected: false, timedOut: false };
    }
    const finalStep = steps[steps.length - 1];
    let focusStep = finalStep;
    let focusIndex = steps.length - 1;
    let hasActiveStep = false;
    for (let i = steps.length - 1; i >= 0; i -= 1) {
      const st = steps[i];
      const stStatus = String(st?.status || st?.metadata?.status || '').toUpperCase();
      if (
        /RUNNING|PENDING|GENERATING|QUEUED|WAITING|EXECUTING|STREAMING|IN_PROGRESS|STARTED/i.test(
          stStatus
        )
      ) {
        focusStep = st;
        focusIndex = i;
        hasActiveStep = true;
        break;
      }
    }
    const info = classifyCascadeStepForWatchdog(focusStep);
    const tailStepIndex = stepOffset + focusIndex;
    const finalStepSignature = buildWatchdogStepSignatureSafe(finalStep);
    const isLastStepFocus = focusStep === finalStep;
    const hasMissingToolResult = Boolean(
      !hasActiveStep && isLastStepFocus && info.isPendingToolCallPlanner
    );
    const hasOtherActiveStep = Boolean(
      hasActiveStep &&
        steps.some((st) => {
          if (st === focusStep) return false;
          const stStatus = String(st?.status || st?.metadata?.status || '').toUpperCase();
          return /RUNNING|PENDING|GENERATING|QUEUED|WAITING|EXECUTING|STREAMING|IN_PROGRESS|STARTED/i.test(
            stStatus
          );
        })
    );
    let compactFollowupPending = false;
    if (info.isCompletedCheckpoint && !hasActiveStep) {
      for (let i = focusIndex - 1; i >= 0; i -= 1) {
        const prevInfo = classifyCascadeStepForWatchdog(steps[i]);
        if (prevInfo.isUserInput) {
          if (prevInfo.compactHasAppendedPrompt) compactFollowupPending = true;
          break;
        }
        if (prevInfo.isTerminalPlannerDone) break;
      }
    }
    const isCleanModelWait = Boolean(
      ((!hasActiveStep && info.isTerminalStep) ||
        (hasActiveStep && info.isEmptyGeneratingPlanner && !hasOtherActiveStep)) &&
        !hasMissingToolResult &&
        !info.isWaitingForUser &&
        !info.isAsyncWaitStep &&
        !info.isCommandExecutionStep &&
        !info.isRunningCheckpoint
    );
    let isTerminalBackgroundWaitEligible = false;
    let isScheduledWaitIdle = false;
    if (
      !hasActiveStep &&
      isLastStepFocus &&
      info.isTerminalStep &&
      !info.isWaitingForUser &&
      !info.isPendingToolCallPlanner &&
      !info.isUserInput &&
      !compactFollowupPending
    ) {
      const hasScheduleCompletionSinceLastUserInput = (startIdx) => {
        for (let i = startIdx; i >= 0; i -= 1) {
          const prevInfo = classifyCascadeStepForWatchdog(steps[i]);
          if (prevInfo.isUserInput) return false;
          if (prevInfo.isCompletedScheduleWaitStep) return true;
        }
        return false;
      };
      if (info.isTerminalPlannerDone) {
        isTerminalBackgroundWaitEligible = true;
        isScheduledWaitIdle = hasScheduleCompletionSinceLastUserInput(steps.length - 2);
      } else if (info.isCompletedScheduleWaitStep) {
        isTerminalBackgroundWaitEligible = true;
        isScheduledWaitIdle = true;
      } else if (info.isTerminalPassiveNotice) {
        let allPassiveInWindow = true;
        for (let i = steps.length - 2; i >= 0; i -= 1) {
          const prevInfo = classifyCascadeStepForWatchdog(steps[i]);
          if (prevInfo.isTerminalPassiveNotice) continue;
          allPassiveInWindow = false;
          if (prevInfo.isUserInput) break;
          if (prevInfo.isCompletedScheduleWaitStep) {
            isTerminalBackgroundWaitEligible = true;
            isScheduledWaitIdle = true;
            break;
          }
          if (prevInfo.isTerminalPlannerDone) {
            isTerminalBackgroundWaitEligible = true;
            isScheduledWaitIdle = hasScheduleCompletionSinceLastUserInput(i - 1);
            break;
          }
          break;
        }
        if (allPassiveInWindow) {
          isTerminalBackgroundWaitEligible = true;
        }
      }
    }
    let windowHasEffectiveCompletion = Boolean(info.hasEffectiveCompletion);
    if (!windowHasEffectiveCompletion && !hasActiveStep && !info.isTerminalErrorStep && !info.isUserInput) {
      for (let i = steps.length - 2; i >= 0; i -= 1) {
        const prevInfo = classifyCascadeStepForWatchdog(steps[i]);
        if (prevInfo.isUserInput) break;
        if (prevInfo.hasEffectiveCompletion) {
          windowHasEffectiveCompletion = true;
          break;
        }
        if (!prevInfo.isTerminalPassiveNotice) break;
      }
    }
    return {
      ...info,
      tailStepIndex,
      compactFollowupPending,
      hasEffectiveCompletion: windowHasEffectiveCompletion,
      latestStepSignature: finalStepSignature || info.latestStepSignature,
      hasMissingToolResult,
      isCleanModelWait,
      isTerminalBackgroundWaitEligible,
      isScheduledWaitIdle,
      timedOut: false,
      stepCountObserved: Math.max(numericSteps, stepOffset + steps.length)
    };
  } catch (err) {
    return {
      inspected: false,
      timedOut: isRpcTimeoutOrTransportError(err),
      error: String(err?.message || '')
    };
  }
}

function extractTrajectoryHierarchyMeta(info, selfCidLower = '') {
  if (!info || typeof info !== 'object') {
    return {
      parentCascadeId: '',
      rootCascadeId: '',
      nestingDepth: 0,
      isSubagent: false,
      hasRunningSubagents: false,
      backgroundTaskCount: 0,
      notFullyIdle: false
    };
  }
  const meta =
    info.trajectoryMetadata && typeof info.trajectoryMetadata === 'object'
      ? info.trajectoryMetadata
      : null;
  const pickValidUuid = (...vals) => {
    for (const v of vals) {
      const s = typeof v === 'string' ? v.trim() : '';
      if (s && UUID_RE.test(s)) return s.toLowerCase();
    }
    return '';
  };
  let parentCascadeId = pickValidUuid(
    meta?.parentConversationId,
    meta?.parentCascadeId,
    meta?.parent_conversation_id,
    meta?.parent_cascade_id,
    info.parentConversationId,
    info.parentCascadeId,
    info.parent_conversation_id,
    info.parent_cascade_id
  );
  if (selfCidLower && parentCascadeId === selfCidLower) parentCascadeId = '';
  let rootCascadeId = pickValidUuid(
    meta?.rootConversationId,
    meta?.rootCascadeId,
    meta?.root_conversation_id,
    meta?.root_cascade_id,
    info.rootConversationId,
    info.rootCascadeId,
    info.root_conversation_id,
    info.root_cascade_id
  );
  if (selfCidLower && rootCascadeId === selfCidLower) rootCascadeId = '';
  const rawDepth = Number(meta?.nestingDepth ?? meta?.nesting_depth ?? info.nestingDepth ?? info.nesting_depth ?? 0);
  const nestingDepth = Number.isFinite(rawDepth) && rawDepth > 0 ? Math.min(16, Math.floor(rawDepth)) : 0;
  const hasSubagentSpec = Boolean(
    (meta?.subagentSpec && typeof meta.subagentSpec === 'object') ||
      (info.subagentSpec && typeof info.subagentSpec === 'object')
  );
  const isSubagent = Boolean(parentCascadeId || nestingDepth > 0 || hasSubagentSpec);
  const activeSub = Number(info.activeSubagentCount ?? info.active_subagent_count ?? 0);
  const hasRunningSubagents = Boolean(
    info.hasRunningSubagents === true ||
      info.has_running_subagents === true ||
      info.hasActiveChildren === true ||
      info.has_active_children === true ||
      (Number.isFinite(activeSub) && activeSub > 0)
  );
  const bgRaw = Number(info.backgroundTaskCount ?? info.background_task_count ?? 0);
  const backgroundTaskCount = Number.isFinite(bgRaw) && bgRaw > 0 ? Math.floor(bgRaw) : 0;
  const notFullyIdle = Boolean(info.notFullyIdle === true || info.not_fully_idle === true);
  return {
    parentCascadeId,
    rootCascadeId,
    nestingDepth,
    isSubagent,
    hasRunningSubagents,
    backgroundTaskCount,
    notFullyIdle
  };
}

function isTrajectorySummaryWaitingOnAsyncChildren(info, ctx = null) {
  if (!info || typeof info !== 'object') return false;
  const meta = extractTrajectoryHierarchyMeta(info);
  if (meta.hasRunningSubagents) return true;
  if (ctx && ctx.ignoreStickyBackgroundTaskCount === true) return false;
  if (meta.backgroundTaskCount > 0) return true;
  return false;
}

function summarizeFleetTrajectoriesForWatchdog(allRes, nowMs, stallThresholdMs) {
  const summaries =
    allRes?.trajectorySummaries && typeof allRes.trajectorySummaries === 'object'
      ? allRes.trajectorySummaries
      : null;
  if (!summaries) {
    return {
      inspected: false,
      fleetRunningCount: 0,
      fleetActiveProgressCount: 0,
      fleetStalledCascadeIds: [],
      fleetStalledCount: 0,
      fleetAsyncWaitingCascadeIds: [],
      deadlockedParentIds: new Set(),
      hierarchyByLower: new Map(),
      directChildrenByParent: new Map(),
      runningStateByLower: new Map(),
      zeroStepSubagentCandidates: [],
      summaries: null,
      summariesByLower: null
    };
  }
  const summariesByLower = Object.create(null);
  const hierarchyByLower = new Map();
  const childrenByParent = new Map();
  const directChildrenByParent = new Map();
  const runningStateByLower = new Map();

  for (const [cid, info] of Object.entries(summaries)) {
    if (!UUID_RE.test(cid) || !info || typeof info !== 'object') continue;
    const cidLower = cid.toLowerCase();
    summariesByLower[cidLower] = info;
    const hMeta = extractTrajectoryHierarchyMeta(info, cidLower);
    hierarchyByLower.set(cidLower, hMeta);
    if (info.annotations?.archived === true) continue;

    const stVal = info.status;
    const stStr = typeof stVal === 'string' ? stVal.trim().toUpperCase() : '';
    const waitingArr = Array.isArray(info.waitingSteps)
      ? info.waitingSteps
      : Array.isArray(info.waiting_steps)
        ? info.waiting_steps
        : null;
    const isWaitingOrCanceling = Boolean(
      (waitingArr && waitingArr.length > 0) || /WAITING|CANCELING/i.test(stStr) || stVal === 3
    );
    const isCanceledOrError = Boolean(
      /CANCELED|CANCELLED|ERROR|FAILED|INTERRUPTED|KILLED|ABORTED/i.test(stStr) ||
        info.interrupted === true ||
        info.killed === true
    );
    const isRunning =
      !isWaitingOrCanceling &&
      !isCanceledOrError &&
      Boolean(
        stVal === 2 ||
          stVal === 4 ||
          stStr.includes('RUNNING') ||
          stStr.includes('BUSY') ||
          stStr.includes('EXECUTING') ||
          stStr.includes('STREAMING')
      );
    const createdMs = Date.parse(info.createdTime || info.createdAt || '') || 0;
    const modMs =
      Date.parse(info.lastModifiedTime || info.updatedAt || info.createdTime || '') || 0;
    const stepCountRaw = Number(info.stepCount ?? info.numTotalSteps);
    const stepCount = Number.isFinite(stepCountRaw) && stepCountRaw >= 0 ? Math.floor(stepCountRaw) : null;
    const isStale = Boolean(modMs > 0 && nowMs - modMs >= stallThresholdMs);
    runningStateByLower.set(cidLower, {
      cid,
      info,
      hMeta,
      isRunning,
      isWaitingOrCanceling,
      isCanceledOrError,
      stepCount,
      createdMs: createdMs || modMs,
      modMs,
      isStale
    });

    if (hMeta.parentCascadeId && hMeta.parentCascadeId !== cidLower) {
      let arr = childrenByParent.get(hMeta.parentCascadeId);
      if (!arr) {
        arr = [];
        childrenByParent.set(hMeta.parentCascadeId, arr);
      }
      arr.push(cidLower);
      let directArr = directChildrenByParent.get(hMeta.parentCascadeId);
      if (!directArr) {
        directArr = [];
        directChildrenByParent.set(hMeta.parentCascadeId, directArr);
      }
      directArr.push(cidLower);
    }
    if (
      hMeta.rootCascadeId &&
      hMeta.rootCascadeId !== cidLower &&
      hMeta.rootCascadeId !== hMeta.parentCascadeId
    ) {
      let arr = childrenByParent.get(hMeta.rootCascadeId);
      if (!arr) {
        arr = [];
        childrenByParent.set(hMeta.rootCascadeId, arr);
      }
      arr.push(cidLower);
    }
  }

  const zeroStepSubagentCandidates = [];
  for (const [cidLower, rec] of runningStateByLower.entries()) {
    const { cid, hMeta, stepCount, createdMs, isCanceledOrError } = rec;
    if (!hMeta.isSubagent) continue;
    if (stepCount !== 0) continue;
    if (isCanceledOrError) continue;
    if (!(createdMs > 0)) continue;
    const ageMs = nowMs - createdMs;
    if (ageMs < LS_WATCHDOG_SUBAGENT_START_MIN_MS || ageMs > LS_WATCHDOG_SUBAGENT_START_MAX_AGE_MS) {
      continue;
    }
    const parentKey = hMeta.parentCascadeId || hMeta.rootCascadeId || '';
    if (!parentKey) continue;
    const parentRec = runningStateByLower.get(parentKey);
    const rootRec = hMeta.rootCascadeId ? runningStateByLower.get(hMeta.rootCascadeId) : null;
    const parentOrRootRunning = Boolean(parentRec?.isRunning || rootRec?.isRunning);
    if (!parentOrRootRunning) continue;
    const siblings = directChildrenByParent.get(parentKey) || childrenByParent.get(parentKey) || [];
    let siblingActiveCount = 0;
    for (const sibLower of siblings) {
      if (sibLower === cidLower) continue;
      const sibRec = runningStateByLower.get(sibLower);
      if (!sibRec || sibRec.isCanceledOrError) continue;
      if (
        (sibRec.stepCount !== null && sibRec.stepCount >= 2) ||
        (!sibRec.isRunning && sibRec.stepCount !== null && sibRec.stepCount > 0)
      ) {
        siblingActiveCount += 1;
      }
    }
    const requiredStartupMs = siblingActiveCount > 0
      ? LS_WATCHDOG_SUBAGENT_START_MIN_MS
      : LS_WATCHDOG_SUBAGENT_START_COLD_MS;
    const parentCid = parentRec?.cid || hMeta.parentCascadeId;
    const rootCid = rootRec?.cid || hMeta.rootCascadeId || parentCid;
    zeroStepSubagentCandidates.push({
      cid,
      cidLower,
      parentCascadeId: parentCid,
      parentLower: parentKey,
      rootCascadeId: rootCid,
      jumpCascadeId: rootCid || parentCid || cid,
      nestingDepth: hMeta.nestingDepth || 1,
      createdMs,
      ageMs,
      siblingActiveCount,
      requiredStartupMs
    });
  }
  zeroStepSubagentCandidates.sort((a, b) => b.ageMs - a.ageMs);

  const evaluateSubtreeChildren = (rootLower) => {
    const visited = new Set([rootLower]);
    let frontier = childrenByParent.get(rootLower) || [];
    let runningChildren = 0;
    let liveProgressChildren = 0;
    let depth = 0;
    while (frontier.length > 0 && depth < 8) {
      const nextFrontier = [];
      for (const chLower of frontier) {
        if (visited.has(chLower)) continue;
        visited.add(chLower);
        const st = runningStateByLower.get(chLower);
        if (st && st.isRunning) {
          runningChildren += 1;
          if (!st.isStale) liveProgressChildren += 1;
        }
        const grand = childrenByParent.get(chLower);
        if (grand && grand.length > 0) {
          for (const g of grand) {
            if (!visited.has(g)) nextFrontier.push(g);
          }
        }
      }
      frontier = nextFrontier;
      depth += 1;
    }
    return { runningChildren, liveProgressChildren };
  };

  let fleetRunningCount = 0;
  let fleetActiveProgressCount = 0;
  const fleetStalledCascadeIds = [];
  const fleetAsyncWaitingCascadeIds = [];
  const deadlockedParentIds = new Set();

  for (const [cidLower, rec] of runningStateByLower.entries()) {
    if (!rec.isRunning) continue;
    fleetRunningCount += 1;
    const { cid, hMeta, modMs, isStale } = rec;
    if (modMs > 0 && nowMs - modMs >= -5000 && nowMs - modMs < LS_WATCHDOG_CANARY_RECENCY_MS) {
      fleetActiveProgressCount += 1;
    }
    const subtree = evaluateSubtreeChildren(cidLower);
    if (subtree.runningChildren > 0) {
      if (subtree.liveProgressChildren > 0) {
        fleetAsyncWaitingCascadeIds.push(cid);
        continue;
      }
      deadlockedParentIds.add(cidLower);
    } else if (hMeta.hasRunningSubagents) {
      const orphanGraceMs = Math.max(LS_WATCHDOG_SUBAGENT_ORPHAN_GRACE_MS, stallThresholdMs * 2);
      if (modMs === 0 || nowMs - modMs < orphanGraceMs) {
        fleetAsyncWaitingCascadeIds.push(cid);
        continue;
      }
      deadlockedParentIds.add(cidLower);
    }
    if (isStale) {
      fleetStalledCascadeIds.push(cid);
    }
  }
  return {
    inspected: true,
    fleetRunningCount,
    fleetActiveProgressCount,
    fleetStalledCascadeIds,
    fleetStalledCount: fleetStalledCascadeIds.length,
    fleetAsyncWaitingCascadeIds,
    deadlockedParentIds,
    hierarchyByLower,
    directChildrenByParent,
    runningStateByLower,
    zeroStepSubagentCandidates,
    summaries,
    summariesByLower
  };
}

function lookupFleetSummary(fleet, cid) {
  if (!fleet || !cid) return null;
  const key = String(cid).trim();
  if (fleet.summaries && Object.hasOwn(fleet.summaries, key)) {
    return fleet.summaries[key];
  }
  const lower = key.toLowerCase();
  if (fleet.summariesByLower && Object.hasOwn(fleet.summariesByLower, lower)) {
    return fleet.summariesByLower[lower];
  }
  return null;
}

function resolveEffectiveCommandChildCount(snap, stepInfo, nowMs = Date.now()) {
  const getClassifiedOnce = () => {
    if (Number.isFinite(Number(snap?.transientCommandChildCount))) {
      return {
        transientCommandChildCount: Number(snap.transientCommandChildCount),
        infraChildCount: Number(snap?.infraChildCount || 0),
        hookChildCount: Number(snap?.hookChildCount || 0),
        transientCommandChildren: Array.isArray(snap?.transientCommandChildren)
          ? snap.transientCommandChildren
          : null
      };
    }
    if (Array.isArray(snap?.processes) && snap.processes.length > 0) {
      const c = classifyLanguageServerProcessTree(snap);
      return {
        transientCommandChildCount: c.transientCommandChildCount,
        infraChildCount: c.infraChildCount,
        hookChildCount: c.hookChildCount,
        transientCommandChildren: c.transientCommandChildren
      };
    }
    const legacy = Number(snap?.childCount || 0);
    return {
      transientCommandChildCount: legacy,
      infraChildCount: 0,
      hookChildCount: 0,
      transientCommandChildren: null
    };
  };

  const base = getClassifiedOnce();
  if (stepInfo?.inspected && !stepInfo.isCommandExecutionStep) {
    return {
      effectiveCommandChildCount: 0,
      transientCommandChildCount: base.transientCommandChildCount,
      infraChildCount: base.infraChildCount,
      hookChildCount: base.hookChildCount
    };
  }

  let effectiveCount = base.transientCommandChildCount;
  if (
    effectiveCount > 0 &&
    stepInfo?.inspected &&
    stepInfo.isCommandExecutionStep &&
    Number.isFinite(Number(stepInfo.stepStartedAtMs)) &&
    Array.isArray(base.transientCommandChildren) &&
    base.transientCommandChildren.length > 0
  ) {
    const stepAgeSec = Math.max(0, (nowMs - Number(stepInfo.stepStartedAtMs)) / 1000);
    const matchingChildren = base.transientCommandChildren.filter((ch) => {
      if (ch.ageSec === null || !Number.isFinite(Number(ch.ageSec))) return true;
      return Number(ch.ageSec) <= stepAgeSec + 15;
    });
    effectiveCount = matchingChildren.length;
  }

  return {
    effectiveCommandChildCount: effectiveCount,
    transientCommandChildCount: base.transientCommandChildCount,
    infraChildCount: base.infraChildCount,
    hookChildCount: base.hookChildCount
  };
}

function createWatchdogProbeRunner(deps = {}) {
  const {
    normalizeLoopbackOrigin,
    createLsOriginRpcCaller,
    isProbeAuthOrEndpointMismatchError,
    sanitizeDiagnosticString,
    emitVerifiedLsHealthAlert,
    clearActiveLsHealthAlertForRecovery,
    isAutoAbortSubagentEnabled,
    normalizeWorkspacePathForMatch,
    extractSummaryWorkspacePaths,
    captureSnapshotAsync
  } = deps;

  function checkOrUpdateGeneratingStreamBaseline(
    safeOrigin,
    cidLower,
    stepInfo,
    cand,
    nowMs,
    streamConfirmGapMs
  ) {
    const curSig = String(stepInfo?.latestStepSignature || '');
    const curSteps = Number.isFinite(Number(stepInfo?.stepCountObserved))
      ? Number(stepInfo.stepCountObserved)
      : null;
    if (!curSig) {
      return { state: 'confirmed_zero_growth', observedStepSignature: '', elapsedSinceBaselineMs: 0 };
    }
    const cacheKey = `${safeOrigin}|${cidLower}`;
    if (!_stepBaselineByCascade.has(cacheKey) && _stepBaselineByCascade.size >= LS_WATCHDOG_BASELINE_CACHE_MAX) {
      for (const [k, v] of _stepBaselineByCascade.entries()) {
        if (!v || nowMs - v.lastSeenAtMs > LS_WATCHDOG_BASELINE_CACHE_TTL_MS) {
          _stepBaselineByCascade.delete(k);
        }
      }
      while (_stepBaselineByCascade.size >= LS_WATCHDOG_BASELINE_CACHE_MAX) {
        const oldestKey = _stepBaselineByCascade.keys().next().value;
        if (oldestKey === undefined) break;
        _stepBaselineByCascade.delete(oldestKey);
      }
    }
    const prev = _stepBaselineByCascade.get(cacheKey);
    const expired = Boolean(prev && nowMs - prev.lastSeenAtMs > LS_WATCHDOG_BASELINE_CACHE_TTL_MS);
    if (
      prev &&
      !expired &&
      prev.sig === curSig &&
      (curSteps === null || prev.stepCount === null || curSteps <= prev.stepCount)
    ) {
      if (nowMs < prev.firstSeenAtMs) {
        prev.firstSeenAtMs = nowMs;
      }
      prev.lastSeenAtMs = nowMs;
      const elapsedSinceBaselineMs = Math.max(0, nowMs - prev.firstSeenAtMs);
      if (elapsedSinceBaselineMs < streamConfirmGapMs) {
        return {
          state: 'observing_stream',
          observedStepSignature: curSig,
          elapsedSinceBaselineMs
        };
      }
      return {
        state: 'confirmed_zero_growth',
        observedStepSignature: curSig,
        elapsedSinceBaselineMs
      };
    }
    const advanced = Boolean(
      (prev &&
        !expired &&
        (prev.sig !== curSig ||
          (curSteps !== null && prev.stepCount !== null && curSteps > prev.stepCount))) ||
        (cand?.lastStepSignature && cand.lastStepSignature !== curSig)
    );
    _stepBaselineByCascade.set(cacheKey, {
      sig: curSig,
      stepCount: curSteps,
      firstSeenAtMs: nowMs,
      lastSeenAtMs: nowMs
    });
    return {
      state: advanced ? 'progressing' : 'observing_stream',
      observedStepSignature: curSig,
      elapsedSinceBaselineMs: 0
    };
  }

  async function verifyCandidateState(callRpcFn, cand, ctx) {
    const {
      safeOrigin,
      nowMs,
      probeTimeoutMs,
      getBudgetTimeout,
      getLazySnap,
      fleet,
      stalledMsFallback,
      streamConfirmGapMs,
      isCustomRpc
    } = ctx;
    const cidLower = cand.cascadeId.toLowerCase();
    const sumInfo = lookupFleetSummary(fleet, cand.cascadeId);
    const hMeta =
      fleet?.hierarchyByLower?.get(cidLower) || extractTrajectoryHierarchyMeta(sumInfo, cidLower);
    const isFleetAsyncExempt = Boolean(
      Array.isArray(fleet?.fleetAsyncWaitingCascadeIds) &&
        fleet.fleetAsyncWaitingCascadeIds.some((id) => String(id || '').toLowerCase() === cidLower)
    );
    if (
      isFleetAsyncExempt ||
      (hMeta.hasRunningSubagents && !fleet?.deadlockedParentIds?.has(cidLower))
    ) {
      return { outcome: 'healthy', reason: 'waiting_async_task', cascadeId: cand.cascadeId };
    }
    let head = null;
    let cStatus = '';
    let cSteps = null;
    const canSkipHeadRpc = Boolean(
      !isCustomRpc &&
        sumInfo &&
        typeof sumInfo.status === 'string' &&
        sumInfo.status.trim() &&
        Number.isFinite(Number(sumInfo.stepCount)) &&
        Number(sumInfo.stepCount) > 0
    );
    if (canSkipHeadRpc) {
      cStatus = String(sumInfo.status).toUpperCase();
      cSteps = Number(sumInfo.stepCount);
    } else {
      const headTimeout = getBudgetTimeout(probeTimeoutMs);
      if (headTimeout < 350) {
        return { outcome: 'budget_exhausted', cascadeId: cand.cascadeId };
      }
      try {
        head = await callRpcFn(
          'GetCascadeTrajectory',
          { cascadeId: cand.cascadeId, trajectoryVerbosity: 0 },
          headTimeout
        );
        cStatus = String(head?.status || '').toUpperCase();
        if (Number.isFinite(Number(head?.numTotalSteps))) cSteps = Number(head.numTotalSteps);
      } catch (err) {
        return {
          outcome: isRpcTimeoutOrTransportError(err) ? 'rpc_timeout' : 'head_error',
          cascadeId: cand.cascadeId,
          error: String(err?.message || '')
        };
      }
      if (
        isTrajectorySummaryWaitingOnAsyncChildren(head, { ignoreStickyBackgroundTaskCount: true }) &&
        !fleet?.deadlockedParentIds?.has(cidLower)
      ) {
        return { outcome: 'healthy', reason: 'waiting_async_task', cascadeId: cand.cascadeId };
      }
    }
    const runningNow = Boolean(
      cStatus &&
        (cStatus.includes('RUNNING') ||
          cStatus.includes('EXECUTING') ||
          cStatus.includes('STREAMING') ||
          cStatus.includes('ACTIVE'))
    );
    if (cStatus && !runningNow) {
      return {
        outcome: 'healthy',
        reason: 'not_running',
        cascadeId: cand.cascadeId,
        status: cStatus,
        numTotalSteps: cSteps
      };
    }
    if (cand.lastStepCount !== null && cSteps !== null && cSteps > cand.lastStepCount) {
      return {
        outcome: 'healthy',
        reason: 'progressing',
        cascadeId: cand.cascadeId,
        status: cStatus,
        numTotalSteps: cSteps
      };
    }
    const stepTimeout = getBudgetTimeout(probeTimeoutMs);
    const stepInfo =
      stepTimeout >= 350
        ? await inspectCascadeTailStepForWatchdog(
            callRpcFn,
            cand.cascadeId,
            cSteps ?? cand.lastStepCount,
            stepTimeout
          )
        : { inspected: false, timedOut: true };
    if (stepInfo.timedOut) {
      return {
        outcome: 'rpc_timeout',
        cascadeId: cand.cascadeId,
        error: stepInfo.error || 'step_rpc_timeout'
      };
    }
    const observedStepSignature = stepInfo.latestStepSignature || '';
    if (stepInfo.isWaitingForUser) {
      return {
        outcome: 'healthy',
        reason: 'waiting_for_user',
        cascadeId: cand.cascadeId,
        observedStepSignature,
        stepInfo
      };
    }
    if (stepInfo.isRunningCheckpoint) {
      const cpStartMs = stepInfo.stepStartedAtMs !== null && Number.isFinite(Number(stepInfo.stepStartedAtMs)) && Number(stepInfo.stepStartedAtMs) > 0
        ? Number(stepInfo.stepStartedAtMs)
        : (nowMs - (cand.stalledMs ?? stalledMsFallback));
      const cpElapsedMs = Math.max(0, nowMs - cpStartMs);
      const cpThreshold = Number.isFinite(Number(ctx.checkpointStallThresholdMs))
        ? Number(ctx.checkpointStallThresholdMs)
        : LS_WATCHDOG_CHECKPOINT_STALL_DEFAULT_MS;
      if (cpElapsedMs < cpThreshold) {
        return {
          outcome: 'healthy',
          reason: 'compacting',
          compacting: true,
          checkpointPhase: 'active_checkpoint',
          requiredThresholdMs: cpThreshold,
          cascadeId: cand.cascadeId,
          observedStepSignature,
          stepInfo
        };
      }
    }
    if (stepInfo.isCompactUserInput) {
      const uiStartMs = stepInfo.stepStartedAtMs !== null && Number.isFinite(Number(stepInfo.stepStartedAtMs)) && Number(stepInfo.stepStartedAtMs) > 0
        ? Number(stepInfo.stepStartedAtMs)
        : (nowMs - (cand.stalledMs ?? stalledMsFallback));
      const uiElapsedMs = Math.max(0, nowMs - uiStartMs);
      const uiGrace = Number.isFinite(Number(ctx.compactUserInputGraceMs))
        ? Number(ctx.compactUserInputGraceMs)
        : LS_WATCHDOG_COMPACT_USER_INPUT_GRACE_MS;
      if (uiElapsedMs < uiGrace) {
        return {
          outcome: 'healthy',
          reason: 'compacting',
          compacting: true,
          checkpointPhase: 'pre_checkpoint',
          requiredThresholdMs: uiGrace,
          cascadeId: cand.cascadeId,
          observedStepSignature,
          stepInfo
        };
      }
    }
    const isDeadlockedParent = Boolean(fleet?.deadlockedParentIds?.has(cidLower));
    if (stepInfo.isAsyncWaitStep && !isDeadlockedParent) {
      return {
        outcome: 'healthy',
        reason: 'waiting_async_task',
        cascadeId: cand.cascadeId,
        observedStepSignature,
        stepInfo
      };
    }
    const headBgTaskCount = head
      ? extractTrajectoryHierarchyMeta(head, cidLower).backgroundTaskCount
      : 0;
    const effectiveBgTaskCount = Math.max(hMeta.backgroundTaskCount, headBgTaskCount);
    if (
      !isDeadlockedParent &&
      stepInfo.inspected &&
      (stepInfo.isTerminalPlannerDone || stepInfo.isTerminalBackgroundWaitEligible) &&
      (effectiveBgTaskCount > 0 || stepInfo.isScheduledWaitIdle)
    ) {
      return {
        outcome: 'healthy',
        reason: 'waiting_background_task',
        parkedBackgroundTask: true,
        cascadeId: cand.cascadeId,
        observedStepSignature,
        stepInfo
      };
    }
    if (stepInfo.isGeneratingPlanner) {
      const baseRes = checkOrUpdateGeneratingStreamBaseline(
        safeOrigin,
        cidLower,
        stepInfo,
        cand,
        nowMs,
        streamConfirmGapMs
      );
      if (baseRes.state === 'progressing') {
        return {
          outcome: 'healthy',
          reason: 'progressing',
          cascadeId: cand.cascadeId,
          observedStepSignature: baseRes.observedStepSignature,
          stepInfo
        };
      }
      if (baseRes.state === 'observing_stream') {
        return {
          outcome: 'observing_stream',
          reason: 'observing_stream',
          observingStream: true,
          cascadeId: cand.cascadeId,
          observedStepSignature: baseRes.observedStepSignature,
          stepInfo
        };
      }
    } else if (
      cand.lastStepSignature &&
      observedStepSignature &&
      observedStepSignature !== cand.lastStepSignature
    ) {
      _stepBaselineByCascade.delete(`${safeOrigin}|${cidLower}`);
      return {
        outcome: 'healthy',
        reason: 'progressing',
        cascadeId: cand.cascadeId,
        observedStepSignature,
        stepInfo
      };
    }
    let hookChildCount = 0;
    if (
      cSteps !== 0 &&
      !stepInfo.timedOut &&
      !stepInfo.error &&
      (!stepInfo.inspected || stepInfo.isCommandExecutionStep)
    ) {
      const snap = await getLazySnap();
      const childInfo = resolveEffectiveCommandChildCount(snap, stepInfo, nowMs);
      hookChildCount = childInfo.hookChildCount;
      if (childInfo.effectiveCommandChildCount > 0) {
        return {
          outcome: 'healthy',
          reason: 'active_child_process',
          cascadeId: cand.cascadeId,
          observedStepSignature,
          stepInfo,
          childInfo
        };
      }
    }
    const sumModMs = sumInfo?.lastModifiedTime
      ? Date.parse(String(sumInfo.lastModifiedTime)) || 0
      : 0;
    const serverStalledMs = sumModMs > 0 ? Math.max(0, nowMs - sumModMs) : null;
    let candStalledMs = stalledMsFallback;
    if (cand.stalledMs !== null && Number.isFinite(cand.stalledMs)) {
      candStalledMs =
        serverStalledMs !== null
          ? Math.min(cand.stalledMs, serverStalledMs + 5000)
          : cand.stalledMs;
    } else if (serverStalledMs !== null) {
      candStalledMs = serverStalledMs;
    }
    return {
      outcome: 'stalled',
      cascadeId: cand.cascadeId,
      isCleanModelWait: Boolean(stepInfo.isCleanModelWait),
      isGeneratingPlanner: Boolean(stepInfo.isGeneratingPlanner),
      isSubagent: hMeta.isSubagent,
      observedStepSignature,
      stalledMs: candStalledMs,
      lastStepType: stepInfo.lastStepType || '',
      stepInfo,
      hookChildCount
    };
  }

  async function runCheckInternal(origin, payload = {}, options = {}) {
    const safeOrigin = normalizeLoopbackOrigin(origin);
    if (!safeOrigin) {
      return { ok: false, state: 'invalid_origin', unresponsive: false };
    }
    const nowMs = Number.isFinite(Number(options.now)) ? Number(options.now) : Date.now();
    const cascadeId = typeof payload.cascadeId === 'string' ? payload.cascadeId.trim() : '';
    const hasValidCid = UUID_RE.test(cascadeId);
    const probeMode = String(payload.probeMode || '')
      .trim()
      .toLowerCase();
    const rawStalledMs = Number.isFinite(Number(payload.stalledMs))
      ? Math.max(0, Number(payload.stalledMs))
      : 0;
    const stalledMs = Math.min(rawStalledMs, 24 * 3600 * 1000);
    const expectedRunning = payload.expectedRunning === true;
    const probeTimeoutMs = Number.isFinite(Number(options.probeTimeoutMs))
      ? Math.max(200, Math.min(8000, Number(options.probeTimeoutMs)))
      : 2500;
    const probeDelayMs = Number.isFinite(Number(options.probeDelayMs))
      ? Math.max(0, Math.min(3000, Number(options.probeDelayMs)))
      : 600;
    const silentThresholdMs = Number.isFinite(Number(options.silentStallThresholdMs))
      ? Math.max(10000, Number(options.silentStallThresholdMs))
      : LS_WATCHDOG_SILENT_STALL_DEFAULT_MS;
    const hasExplicitModelWaitOpt = Number.isFinite(Number(options.modelWaitStallThresholdMs))
      || (options.allowPayloadThresholdOverride === true && Number.isFinite(Number(payload.modelWaitStallThresholdMs)));
    const hasExplicitGenCeilingOpt = Number.isFinite(Number(options.generatingCeilingMs));
    const isHeavyActiveModel = /\b(?:xhigh|extra[-_\s]?high)\b/i.test(String(payload.activeModel || payload.modelName || ''));
    const rawModelWaitMs = Number.isFinite(Number(options.modelWaitStallThresholdMs))
      ? Number(options.modelWaitStallThresholdMs)
      : options.allowPayloadThresholdOverride === true &&
          Number.isFinite(Number(payload.modelWaitStallThresholdMs))
        ? Number(payload.modelWaitStallThresholdMs)
        : (isHeavyActiveModel ? LS_WATCHDOG_HEAVY_MODEL_WAIT_MS : LS_WATCHDOG_MODEL_WAIT_DEFAULT_MS);
    const modelWaitThresholdMs = Math.max(
      silentThresholdMs,
      Math.min(LS_WATCHDOG_MODEL_WAIT_MAX_MS, rawModelWaitMs)
    );
    const generatingCeilingMs = hasExplicitGenCeilingOpt
      ? Math.max(modelWaitThresholdMs, Math.min(LS_WATCHDOG_MODEL_WAIT_MAX_MS, Number(options.generatingCeilingMs)))
      : Math.max(modelWaitThresholdMs, isHeavyActiveModel ? LS_WATCHDOG_HEAVY_GENERATING_CEILING_MS : LS_WATCHDOG_GENERATING_CEILING_DEFAULT_MS);
    const checkpointStallThresholdMs = Number.isFinite(Number(options.checkpointStallThresholdMs))
      ? Math.max(60000, Math.min(600000, Number(options.checkpointStallThresholdMs)))
      : LS_WATCHDOG_CHECKPOINT_STALL_DEFAULT_MS;
    const compactUserInputGraceMs = Number.isFinite(Number(options.compactUserInputGraceMs))
      ? Math.max(30000, Math.min(300000, Number(options.compactUserInputGraceMs)))
      : LS_WATCHDOG_COMPACT_USER_INPUT_GRACE_MS;
    const preSpawnMinMs = Number.isFinite(Number(options.preSpawnMinMs))
      ? Math.max(15000, Math.min(300000, Number(options.preSpawnMinMs)))
      : LS_WATCHDOG_PRE_SPAWN_MIN_MS;
    const streamConfirmGapMs = Number.isFinite(Number(options.streamConfirmGapMs))
      ? Math.max(0, Math.min(60000, Number(options.streamConfirmGapMs)))
      : LS_WATCHDOG_STREAM_CONFIRM_GAP_DEFAULT_MS;
    const fleetThresholdMs = Number.isFinite(Number(options.fleetStallThresholdMs))
      ? Math.max(10000, Number(options.fleetStallThresholdMs))
      : LS_WATCHDOG_FLEET_STALL_DEFAULT_MS;
    const sendSlaThresholdMs = Number.isFinite(Number(options.sendSlaThresholdMs))
      ? Math.max(5000, Number(options.sendSlaThresholdMs))
      : LS_WATCHDOG_SEND_SLA_DEFAULT_MS;
    const trajectoryLoadThresholdMs = Number.isFinite(Number(options.trajectoryLoadThresholdMs))
      ? Math.max(4000, Number(options.trajectoryLoadThresholdMs))
      : LS_WATCHDOG_TRAJECTORY_LOAD_DEFAULT_MS;
    const totalBudgetMs = Number.isFinite(Number(options.probeBudgetMs))
      ? Math.max(2000, Math.min(14000, Number(options.probeBudgetMs)))
      : LS_WATCHDOG_PROBE_BUDGET_DEFAULT_MS;
    const wallStartMs = Date.now();
    const getBudgetTimeout = (desiredMs = probeTimeoutMs) => {
      const elapsed = Date.now() - wallStartMs;
      const remaining = totalBudgetMs - elapsed;
      if (remaining <= 0) return 0;
      return Math.max(200, Math.min(desiredMs, remaining));
    };

    const callRpcFn = createLsOriginRpcCaller(safeOrigin, options);
    const isCustomRpc =
      typeof options._callRpc === 'function' && options.allowProbeCache !== true;

    let probe1Ok = false;
    let probe2Ok = false;
    let lastProbeError = '';
    let authOrEndpointMismatchCount = 0;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const tOut = getBudgetTimeout(probeTimeoutMs);
      if (tOut < 200) break;
      try {
        await callRpcFn('GetWorkingDirectories', {}, tOut);
        if (attempt === 0) {
          probe1Ok = true;
          break;
        }
        probe2Ok = true;
      } catch (err) {
        lastProbeError = String(err?.message || 'rpc_probe_failed');
        if (isProbeAuthOrEndpointMismatchError(err)) {
          authOrEndpointMismatchCount += 1;
        }
        if (
          attempt === 0 &&
          probeDelayMs > 0 &&
          getBudgetTimeout(probeTimeoutMs) > probeDelayMs + 300
        ) {
          await new Promise((r) => setTimeout(r, probeDelayMs));
        }
      }
    }

    if (!probe1Ok && !probe2Ok) {
      if (authOrEndpointMismatchCount === 2) {
        return {
          ok: true,
          state: 'probe_unavailable',
          unresponsive: false,
          probesFailed: 2,
          error: sanitizeDiagnosticString(lastProbeError, { redactPii: true })
        };
      }
      let emittedAlert = null;
      if (options.emitAlert !== false) {
        emittedAlert = emitVerifiedLsHealthAlert(
          options.wc || null,
          {
            kind: 'ls_rpc_unresponsive',
            matchedPattern: 'ls_rpc_2probe_timeout',
            excerpt: lastProbeError || 'Language server loopback RPC failed 2 consecutive probes',
            cascadeId: cascadeId || undefined,
            stalledMs
          },
          options
        );
      }
      return {
        ok: true,
        state: 'ls_rpc_unresponsive',
        matchedPattern: 'ls_rpc_2probe_timeout',
        unresponsive: true,
        probesFailed: 2,
        ...(emittedAlert && options.wc ? { emittedByMain: true, emittedAlertId: emittedAlert.id || '', emittedAnchorKey: emittedAlert.anchorKey || '' } : {}),
        error: sanitizeDiagnosticString(lastProbeError, { redactPii: true })
      };
    }

    if (typeof clearActiveLsHealthAlertForRecovery === 'function' && probeMode !== 'recovery_ping') {
      clearActiveLsHealthAlertForRecovery({
        kind: 'ls_rpc_unresponsive',
        basicProbeOk: true,
        trajectoryRpcOk: false
      });
    }

    const captureFn =
      typeof options._captureSnapshot === 'function'
        ? options._captureSnapshot
        : captureSnapshotAsync;
    let sharedSnap = null;
    let sharedSnapPromise = null;
    let sharedSnapCaptured = false;
    const getLazySnap = () => {
      if (!sharedSnapPromise) {
        sharedSnapPromise = Promise.resolve(captureFn(options))
          .catch(() => ({ childCount: 0, processes: [] }))
          .then((res) => {
            sharedSnap = res;
            sharedSnapCaptured = true;
            return res;
          });
      }
      return sharedSnapPromise;
    };
    const buildAlertOptions = () =>
      sharedSnapCaptured
        ? { ...options, preCapturedSnapshot: sharedSnap, captureSnapshot: false }
        : { ...options, captureSnapshot: false };

    let cachedFleetInProbe = null;
    const fetchFleetSummary = async (thresholdMs = fleetThresholdMs, forceFresh = false) => {
      if (cachedFleetInProbe && cachedFleetInProbe.thresholdMs === thresholdMs && !forceFresh) {
        return cachedFleetInProbe.result;
      }
      if (!isCustomRpc && !forceFresh && options.bypassProbeCache !== true) {
        const cached = _fleetCache.get(safeOrigin);
        if (cached && Date.now() - cached.atMs < LS_WATCHDOG_FLEET_CACHE_TTL_MS) {
          const summarized = summarizeFleetTrajectoriesForWatchdog(cached.raw, nowMs, thresholdMs);
          cachedFleetInProbe = { thresholdMs, result: summarized };
          return summarized;
        }
      }
      const tOut = getBudgetTimeout(probeTimeoutMs);
      if (tOut < 350) {
        return {
          inspected: false,
          timedOut: true,
          fleetRunningCount: 0,
          fleetStalledCascadeIds: [],
          fleetStalledCount: 0,
          fleetAsyncWaitingCascadeIds: [],
          summaries: null,
          summariesByLower: null
        };
      }
      try {
        const allRes = await callRpcFn('GetAllCascadeTrajectories', {}, tOut);
        if (!isCustomRpc && options.bypassProbeCache !== true && allRes && typeof allRes === 'object') {
          _fleetCache.set(safeOrigin, { atMs: Date.now(), raw: allRes });
          if (_fleetCache.size > 16) {
            const oldestKey = _fleetCache.keys().next().value;
            if (oldestKey !== undefined) _fleetCache.delete(oldestKey);
          }
        }
        const summarized = summarizeFleetTrajectoriesForWatchdog(allRes, nowMs, thresholdMs);
        cachedFleetInProbe = { thresholdMs, result: summarized };
        return summarized;
      } catch (err) {
        return {
          inspected: false,
          timedOut: isRpcTimeoutOrTransportError(err),
          error: String(err?.message || ''),
          fleetRunningCount: 0,
          fleetStalledCascadeIds: [],
          fleetStalledCount: 0,
          fleetAsyncWaitingCascadeIds: [],
          summaries: null,
          summariesByLower: null
        };
      }
    };

    const buildMainEmitMeta = (emitted) => (
      emitted && options.wc
        ? { emittedByMain: true, emittedAlertId: emitted.id || '', emittedAnchorKey: emitted.anchorKey || '' }
        : {}
    );

    const emitTrajectoryTimeoutUnresponsive = (reasonText) => {
      let emittedAlert = null;
      if (options.emitAlert !== false) {
        emittedAlert = emitVerifiedLsHealthAlert(
          options.wc || null,
          {
            kind: 'ls_rpc_unresponsive',
            matchedPattern: 'ls_trajectory_rpc_timeout',
            excerpt:
              reasonText ||
              'Language server trajectory RPC timed out while health endpoint responded',
            cascadeId: hasValidCid ? cascadeId : undefined,
            stalledMs
          },
          { ...options, captureSnapshot: false }
        );
      }
      return {
        ok: true,
        state: 'ls_rpc_unresponsive',
        matchedPattern: 'ls_trajectory_rpc_timeout',
        unresponsive: true,
        rpcResponsive: false,
        stalledMs,
        ...buildMainEmitMeta(emittedAlert),
        error: sanitizeDiagnosticString(reasonText || 'ls_trajectory_rpc_timeout', {
          redactPii: true
        })
      };
    };

    const detectStalledSubagentStartupInFleet = async (fleetObj, scopeOpts = {}) => {
      if (!fleetObj || !fleetObj.inspected) return null;
      const restrictParentLower = typeof scopeOpts.parentLower === 'string' ? scopeOpts.parentLower.toLowerCase() : '';
      const preInspectedParentStep = scopeOpts.parentStepInfo || null;
      const qualified = (Array.isArray(fleetObj.zeroStepSubagentCandidates) ? fleetObj.zeroStepSubagentCandidates : [])
        .filter((cand) => {
          if (cand.ageMs < cand.requiredStartupMs) return false;
          if (restrictParentLower && cand.parentLower !== restrictParentLower && String(cand.rootCascadeId || '').toLowerCase() !== restrictParentLower) {
            return false;
          }
          return true;
        })
        .slice(0, 2);

      const inspectedParentStepByLower = new Map();
      if (restrictParentLower && preInspectedParentStep) {
        inspectedParentStepByLower.set(restrictParentLower, preInspectedParentStep);
      }

      for (const cand of qualified) {
        const directParentRec = fleetObj.runningStateByLower?.get(cand.parentLower) || null;
        const rootLower = String(cand.rootCascadeId || '').toLowerCase();
        const rootRec = rootLower ? (fleetObj.runningStateByLower?.get(rootLower) || null) : null;
        const parentRec = directParentRec && directParentRec.isRunning
          ? directParentRec
          : (rootRec && rootRec.isRunning ? rootRec : null);
        if (!parentRec || !parentRec.isRunning) continue;
        const childRec = fleetObj.runningStateByLower?.get(cand.cidLower) || null;
        if (childRec && Number(childRec.info?.backgroundTaskCount || 0) > 0) continue;
        const parentLookupLower = parentRec.cid.toLowerCase();
        let parentStep = inspectedParentStepByLower.get(parentLookupLower);
        if (!parentStep) {
          const pSteps = parentRec.stepCount;
          if (pSteps !== null && pSteps > 0) {
            const pTimeout = getBudgetTimeout(probeTimeoutMs);
            if (pTimeout >= 350) {
              parentStep = await inspectCascadeTailStepForWatchdog(callRpcFn, parentRec.cid, pSteps, pTimeout);
              inspectedParentStepByLower.set(parentLookupLower, parentStep);
            }
          }
        }
        if (!parentStep || !parentStep.inspected) continue;
        if (!parentStep.isInvokeSubagentStep && !parentStep.isAsyncWaitStep) continue;
        if (
          parentStep.stepStartedAtMs !== null &&
          Number.isFinite(Number(parentStep.stepStartedAtMs)) &&
          Number(parentStep.stepStartedAtMs) > 0 &&
          cand.createdMs < Number(parentStep.stepStartedAtMs) - 10000
        ) {
          continue;
        }
        const childTimeout = getBudgetTimeout(probeTimeoutMs);
        if (childTimeout < 350) break;
        let childHead = null;
        try {
          childHead = await callRpcFn(
            'GetCascadeTrajectory',
            { cascadeId: cand.cid, trajectoryVerbosity: 0 },
            childTimeout
          );
        } catch {
          continue;
        }
        const childSteps = Number(childHead?.numTotalSteps);
        const childStatus = String(childHead?.status || '').toUpperCase();
        if (Number.isFinite(childSteps) && childSteps > 0) continue;
        if (/CANCELED|CANCELLED|ERROR|FAILED|INTERRUPTED/i.test(childStatus)) continue;
        if (Number(childHead?.backgroundTaskCount || childHead?.trajectory?.backgroundTaskCount || 0) > 0) continue;

        const alertPayload = {
          kind: 'subagent_startup_stalled',
          matchedPattern: 'subagent_child_zero_step_stalled',
          stuckPhase: 'child_zero_step',
          excerpt: `Subagent ${cand.cid.slice(0, 8)} stuck at 0 steps for ${Math.round(cand.ageMs / 1000)}s while parent awaits invoke_subagent`,
          cascadeId: cand.cid,
          abortableChildCascadeId: cand.cid,
          parentCascadeId: parentRec.cid || cand.parentCascadeId,
          rootCascadeId: cand.rootCascadeId || parentRec.cid || cand.parentCascadeId,
          jumpCascadeId: cand.jumpCascadeId || cand.rootCascadeId || parentRec.cid || cand.parentCascadeId,
          invokeStepIndex: Number.isInteger(parentStep.tailStepIndex) ? parentStep.tailStepIndex : null,
          parentStepCount: parentRec.stepCount,
          baselineStepCount: 0,
          siblingActiveCount: cand.siblingActiveCount,
          stalledMs: cand.ageMs,
          scope: 'subagent_startup',
          stalledCount: 1,
          stalledCascadeIds: [cand.cid],
          lastStepType: parentStep.lastStepType || 'CORTEX_STEP_TYPE_INVOKE_SUBAGENT'
        };
        const deferForAutoAbort = Boolean(
          payload.autoAbortSubagentActive === true &&
          typeof isAutoAbortSubagentEnabled === 'function' &&
          isAutoAbortSubagentEnabled(options)
        );
        let emittedAlert = null;
        if (!deferForAutoAbort && options.emitAlert !== false && typeof emitVerifiedLsHealthAlert === 'function') {
          emittedAlert = emitVerifiedLsHealthAlert(options.wc || null, alertPayload, { ...options, captureSnapshot: false });
        }
        return {
          ok: true,
          state: 'subagent_startup_stalled',
          stuckPhase: 'child_zero_step',
          stalled: true,
          unresponsive: false,
          rpcResponsive: true,
          cascadeId: cand.cid,
          abortableChildCascadeId: cand.cid,
          parentCascadeId: alertPayload.parentCascadeId,
          rootCascadeId: alertPayload.rootCascadeId,
          jumpCascadeId: alertPayload.jumpCascadeId,
          invokeStepIndex: alertPayload.invokeStepIndex,
          parentStepCount: parentRec.stepCount,
          siblingActiveCount: cand.siblingActiveCount,
          stalledMs: cand.ageMs,
          scope: 'subagent_startup',
          stalledCount: 1,
          stalledCascadeIds: [cand.cid],
          fleetRunningCount: fleetObj.fleetRunningCount,
          fleetActiveProgressCount: fleetObj.fleetActiveProgressCount,
          lastStepType: alertPayload.lastStepType,
          ...(deferForAutoAbort ? { deferredForAutoAbort: true } : {}),
          ...buildMainEmitMeta(emittedAlert)
        };
      }

      const preSpawnCandidates = [];
      const seenPreSpawnLower = new Set();
      if (restrictParentLower && preInspectedParentStep) {
        const rec = fleetObj.runningStateByLower?.get(restrictParentLower);
        if (rec && rec.isRunning) {
          preSpawnCandidates.push({ rec, stepInfo: preInspectedParentStep });
          seenPreSpawnLower.add(restrictParentLower);
        }
        let inspectedDescendants = 0;
        for (const [dLower, dRec] of (fleetObj.runningStateByLower || new Map()).entries()) {
          if (seenPreSpawnLower.has(dLower)) continue;
          if (!dRec.isRunning || !(dRec.stepCount > 0)) continue;
          const inTree = dRec.hMeta?.parentCascadeId === restrictParentLower || dRec.hMeta?.rootCascadeId === restrictParentLower;
          if (!inTree) continue;
          if (dRec.modMs > 0 && (nowMs - dRec.modMs) < preSpawnMinMs) continue;
          let dStep = inspectedParentStepByLower.get(dLower);
          if (!dStep) {
            const dTimeout = getBudgetTimeout(probeTimeoutMs);
            if (dTimeout < 350) break;
            dStep = await inspectCascadeTailStepForWatchdog(callRpcFn, dRec.cid, dRec.stepCount, dTimeout);
            inspectedParentStepByLower.set(dLower, dStep);
            inspectedDescendants += 1;
          }
          if (dStep.inspected && dStep.isInvokeSubagentStep) {
            preSpawnCandidates.push({ rec: dRec, stepInfo: dStep });
            seenPreSpawnLower.add(dLower);
          }
          if (inspectedDescendants >= 2) break;
        }
      } else {
        for (const [pLower, pStep] of inspectedParentStepByLower.entries()) {
          const rec = fleetObj.runningStateByLower?.get(pLower);
          if (rec && rec.isRunning) {
            preSpawnCandidates.push({ rec, stepInfo: pStep });
            seenPreSpawnLower.add(pLower);
          }
        }
        if (preSpawnCandidates.length === 0) {
          for (const [pLower, rec] of (fleetObj.runningStateByLower || new Map()).entries()) {
            if (seenPreSpawnLower.has(pLower)) continue;
            if (!rec.isRunning || !(rec.stepCount > 0)) continue;
            if (rec.modMs > 0 && (nowMs - rec.modMs) < preSpawnMinMs) continue;
            const pTimeout = getBudgetTimeout(probeTimeoutMs);
            if (pTimeout < 350) break;
            const pStep = await inspectCascadeTailStepForWatchdog(callRpcFn, rec.cid, rec.stepCount, pTimeout);
            if (pStep.inspected && pStep.isInvokeSubagentStep) {
              preSpawnCandidates.push({ rec, stepInfo: pStep });
              seenPreSpawnLower.add(pLower);
            }
            if (preSpawnCandidates.length >= 2) break;
          }
        }
      }

      for (const { rec, stepInfo: pStep } of preSpawnCandidates) {
        if (!pStep?.inspected || !pStep.isInvokeSubagentStep) continue;
        if (Number(rec.info?.backgroundTaskCount || 0) > 0) continue;
        const pStartedMs = pStep.stepStartedAtMs !== null && Number.isFinite(Number(pStep.stepStartedAtMs)) && Number(pStep.stepStartedAtMs) > 0
          ? Number(pStep.stepStartedAtMs)
          : (rec.modMs > 0 ? rec.modMs : 0);
        if (!(pStartedMs > 0)) continue;
        const waitAgeMs = Math.max(0, nowMs - pStartedMs);
        if (waitAgeMs < preSpawnMinMs) continue;
        const expectedCount = Math.max(1, Number(pStep.expectedSubagentCount || 1));
        const pLower = rec.cid.toLowerCase();
        const directChildren = fleetObj.directChildrenByParent?.get(pLower) || [];
        let spawnedCount = 0;
        for (const chLower of directChildren) {
          const chRec = fleetObj.runningStateByLower?.get(chLower);
          if (!chRec) continue;
          if (chRec.createdMs >= pStartedMs - 5000) spawnedCount += 1;
        }
        if (spawnedCount >= expectedCount) continue;
        const rootCid = rec.hMeta?.rootCascadeId || rec.cid;
        const alertPayload = {
          kind: 'subagent_startup_stalled',
          matchedPattern: 'subagent_pre_spawn_stalled',
          stuckPhase: 'pre_spawn',
          excerpt: `invoke_subagent stalled before spawning child trajectory (${spawnedCount}/${expectedCount}) for ${Math.round(waitAgeMs / 1000)}s`,
          cascadeId: rec.cid,
          abortableChildCascadeId: null,
          parentCascadeId: rec.cid,
          rootCascadeId: rootCid,
          jumpCascadeId: rootCid,
          invokeStepIndex: Number.isInteger(pStep.tailStepIndex) ? pStep.tailStepIndex : null,
          parentStepCount: rec.stepCount,
          baselineStepCount: rec.stepCount,
          expectedSubagentCount: expectedCount,
          spawnedSubagentCount: spawnedCount,
          stalledMs: waitAgeMs,
          scope: 'subagent_startup',
          stalledCount: 1,
          stalledCascadeIds: [rec.cid],
          lastStepType: pStep.lastStepType || 'CORTEX_STEP_TYPE_INVOKE_SUBAGENT'
        };
        let emittedAlert = null;
        if (options.emitAlert !== false && typeof emitVerifiedLsHealthAlert === 'function') {
          emittedAlert = emitVerifiedLsHealthAlert(options.wc || null, alertPayload, { ...options, captureSnapshot: false });
        }
        return {
          ok: true,
          state: 'subagent_startup_stalled',
          stuckPhase: 'pre_spawn',
          stalled: true,
          unresponsive: false,
          rpcResponsive: true,
          cascadeId: rec.cid,
          abortableChildCascadeId: null,
          parentCascadeId: rec.cid,
          rootCascadeId: rootCid,
          jumpCascadeId: rootCid,
          invokeStepIndex: alertPayload.invokeStepIndex,
          parentStepCount: rec.stepCount,
          expectedSubagentCount: expectedCount,
          spawnedSubagentCount: spawnedCount,
          stalledMs: waitAgeMs,
          scope: 'subagent_startup',
          stalledCount: 1,
          stalledCascadeIds: [rec.cid],
          fleetRunningCount: fleetObj.fleetRunningCount,
          fleetActiveProgressCount: fleetObj.fleetActiveProgressCount,
          lastStepType: alertPayload.lastStepType,
          ...buildMainEmitMeta(emittedAlert)
        };
      }
      return null;
    };

    if (probeMode === 'recovery_ping') {
      const targetKind = String(payload.alertKind || payload.kind || '').trim();
      const targetPattern = String(payload.matchedPattern || '').trim();
      const baselineStepCount = payload.baselineStepCount !== null && payload.baselineStepCount !== undefined && Number.isFinite(Number(payload.baselineStepCount))
        ? Number(payload.baselineStepCount)
        : null;
      const baselineStepSig = typeof payload.baselineStepSig === 'string' ? payload.baselineStepSig : '';
      const parentCidRaw = typeof payload.parentCascadeId === 'string' ? payload.parentCascadeId.trim() : '';
      const parentStepBaseline = payload.parentStepCount !== null && payload.parentStepCount !== undefined && Number.isFinite(Number(payload.parentStepCount))
        ? Number(payload.parentStepCount)
        : null;

      if (targetKind === 'ls_rpc_unresponsive') {
        let trajectoryRpcOk = true;
        if (targetPattern === 'ls_trajectory_rpc_timeout') {
          const fleetPing = await fetchFleetSummary(fleetThresholdMs, true);
          trajectoryRpcOk = Boolean(fleetPing.inspected && !fleetPing.timedOut);
        }
        if (trajectoryRpcOk && typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({
            kind: 'ls_rpc_unresponsive',
            matchedPattern: targetPattern,
            basicProbeOk: true,
            trajectoryRpcOk,
            fromRecoveryPing: true,
            reason: 'recovered'
          });
        }
        return {
          ok: true,
          state: trajectoryRpcOk ? 'recovery_check_passed' : 'still_stalled',
          recovered: false,
          rpcCheckPassed: trajectoryRpcOk,
          trajectoryRpcOk,
          unresponsive: !trajectoryRpcOk,
          rpcResponsive: trajectoryRpcOk
        };
      }

      if (targetKind === 'fleet_sessions_stalled') {
        const stalledIds = Array.isArray(payload.stalledCascadeIds)
          ? payload.stalledCascadeIds.map((id) => String(id || '').trim()).filter((id) => UUID_RE.test(id)).slice(0, 12)
          : [];
        const fleetPing = await fetchFleetSummary(fleetThresholdMs, true);
        if (fleetPing.timedOut) {
          return { ok: true, state: 'still_stalled', recovered: false, unresponsive: true, rpcResponsive: false };
        }
        const remainingStalledIds = [];
        const healthyIds = [];
        for (const sid of stalledIds) {
          const rec = fleetPing.runningStateByLower?.get(sid.toLowerCase());
          if (rec && rec.isRunning && rec.isStale) {
            remainingStalledIds.push(sid);
          } else {
            healthyIds.push(sid);
          }
        }
        if (remainingStalledIds.length === 0) {
          if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({ kind: 'fleet_sessions_stalled', reason: 'fleet_recovered' });
          }
          return {
            ok: true,
            state: 'recovered',
            recovered: true,
            reason: 'fleet_recovered',
            remainingStalledIds: [],
            unresponsive: false,
            rpcResponsive: true
          };
        }
        if (healthyIds.length > 0 && typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({
            kind: 'fleet_sessions_stalled',
            healthyCascadeIds: healthyIds,
            reason: remainingStalledIds.length === 1 ? 'fleet_downgraded_single' : 'fleet_partial_recovered'
          });
        }
        return {
          ok: true,
          state: remainingStalledIds.length === 1 ? 'downgrade_single' : 'still_stalled',
          recovered: false,
          remainingStalledIds,
          downgradeToSingle: remainingStalledIds.length === 1 ? remainingStalledIds[0] : null,
          ...(options.wc && healthyIds.length > 0 ? { syncedByMain: true } : {}),
          unresponsive: false,
          rpcResponsive: true
        };
      }

      if (targetKind === 'subagent_startup_stalled') {
        const childCid = hasValidCid ? cascadeId : '';
        const stuckPhase = String(payload.stuckPhase || (childCid ? 'child_zero_step' : 'pre_spawn'));
        let childExited = false;
        let childProgressed = false;
        if (stuckPhase === 'child_zero_step' && childCid) {
          try {
            const cHead = await callRpcFn(
              'GetCascadeTrajectory',
              { cascadeId: childCid, trajectoryVerbosity: 0 },
              getBudgetTimeout(probeTimeoutMs)
            );
            const cStepsNow = Number(cHead?.numTotalSteps);
            const cStatusNow = String(cHead?.status || '').toUpperCase();
            if (Number.isFinite(cStepsNow) && cStepsNow > 0) {
              childProgressed = true;
            } else if (/CANCELED|CANCELLED|ERROR|FAILED|INTERRUPTED/i.test(cStatusNow)) {
              childExited = true;
            }
          } catch (err) {
            if (/not_found/i.test(String(err?.message || ''))) {
              childExited = true;
            }
          }
        }
        if (childProgressed) {
          if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({
              kind: 'subagent_startup_stalled',
              cascadeId: childCid,
              reason: 'subagent_started'
            });
          }
          return {
            ok: true,
            state: 'recovered',
            recovered: true,
            reason: 'subagent_started',
            unresponsive: false,
            rpcResponsive: true
          };
        }
        let parentAdvanced = false;
        if (UUID_RE.test(parentCidRaw)) {
          try {
            const pHead = await callRpcFn(
              'GetCascadeTrajectory',
              { cascadeId: parentCidRaw, trajectoryVerbosity: 0 },
              getBudgetTimeout(probeTimeoutMs)
            );
            const pStepsNow = Number(pHead?.numTotalSteps);
            const pStatusNow = String(pHead?.status || '').toUpperCase();
            const pNotRunning = Boolean(pStatusNow && !/RUNNING|EXECUTING|STREAMING|ACTIVE/i.test(pStatusNow));
            if (pNotRunning) {
              parentAdvanced = true;
            } else if (parentStepBaseline !== null && Number.isFinite(pStepsNow) && pStepsNow > parentStepBaseline) {
              parentAdvanced = true;
            } else if (Number.isFinite(pStepsNow) && pStepsNow > 0) {
              const pTail = await inspectCascadeTailStepForWatchdog(
                callRpcFn,
                parentCidRaw,
                pStepsNow,
                getBudgetTimeout(probeTimeoutMs)
              );
              if (pTail.inspected && !pTail.isInvokeSubagentStep && !pTail.isAsyncWaitStep) {
                parentAdvanced = true;
              }
            }
          } catch { }
        }
        if ((childExited && parentAdvanced) || (stuckPhase === 'pre_spawn' && parentAdvanced) || (parentAdvanced && !childCid)) {
          if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({
              kind: 'subagent_startup_stalled',
              cascadeId: childCid || parentCidRaw,
              reason: childExited ? 'subagent_aborted_and_parent_unblocked' : 'parent_unblocked'
            });
          }
          return {
            ok: true,
            state: 'recovered',
            recovered: true,
            reason: childExited ? 'subagent_aborted_and_parent_unblocked' : 'parent_unblocked',
            unresponsive: false,
            rpcResponsive: true
          };
        }
        return {
          ok: true,
          state: 'still_stalled',
          recovered: false,
          childExited,
          parentAdvanced,
          unresponsive: false,
          rpcResponsive: true
        };
      }

      if (targetKind === 'start_confirmation_timed_out') {
        const sentAtMs = Number.isFinite(Number(payload.sentAtMs)) ? Number(payload.sentAtMs) : 0;
        const fleetPing = await fetchFleetSummary(fleetThresholdMs, true);
        if (fleetPing.summaries && sentAtMs > 0) {
          for (const [cid, info] of Object.entries(fleetPing.summaries)) {
            if (!UUID_RE.test(cid) || !info || typeof info !== 'object') continue;
            const createdMs = Date.parse(info.createdTime || info.lastModifiedTime || '') || 0;
            const stepsVal = Number(info.stepCount || 0);
            if (createdMs >= sentAtMs - 5000 && stepsVal > 0) {
              if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
                clearActiveLsHealthAlertForRecovery({
                  kind: 'start_confirmation_timed_out',
                  reason: 'new_session_created'
                });
              }
              return {
                ok: true,
                state: 'recovered',
                recovered: true,
                reason: 'new_session_created',
                matchedCascadeId: cid,
                unresponsive: false,
                rpcResponsive: true
              };
            }
          }
        }
        return { ok: true, state: 'still_stalled', recovered: false, unresponsive: false, rpcResponsive: true };
      }

      if (hasValidCid) {
        let head = null;
        try {
          head = await callRpcFn(
            'GetCascadeTrajectory',
            { cascadeId, trajectoryVerbosity: 0 },
            getBudgetTimeout(probeTimeoutMs)
          );
        } catch (err) {
          return {
            ok: true,
            state: isRpcTimeoutOrTransportError(err) ? 'still_stalled' : 'head_unavailable',
            recovered: false,
            unresponsive: isRpcTimeoutOrTransportError(err),
            rpcResponsive: !isRpcTimeoutOrTransportError(err)
          };
        }
        const statusNow = String(head?.status || '').toUpperCase();
        const stepsNow = Number.isFinite(Number(head?.numTotalSteps)) ? Number(head.numTotalSteps) : null;
        const isCanceledStatus = /CANCELED|CANCELLED/i.test(statusNow);
        const isErrorStatus = /ERROR|FAILED/i.test(statusNow);
        const isRunningStatus = Boolean(
          !statusNow || /RUNNING|EXECUTING|STREAMING|ACTIVE/i.test(statusNow)
        );
        if (isCanceledStatus) {
          if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({ cascadeId, kind: targetKind || undefined, reason: 'user_canceled' });
          }
          return {
            ok: true,
            state: 'recovered',
            recovered: true,
            reason: 'user_canceled',
            trajectoryStatus: statusNow,
            numTotalSteps: stepsNow,
            unresponsive: false,
            rpcResponsive: true
          };
        }
        if (isErrorStatus) {
          return {
            ok: true,
            state: 'ended_without_reply',
            recovered: false,
            endedWithoutReply: true,
            diagnosticKind: 'stalled_turn_ended_without_reply',
            trajectoryStatus: statusNow,
            numTotalSteps: stepsNow,
            unresponsive: false,
            rpcResponsive: true
          };
        }
        const tailInfo = (stepsNow !== null && stepsNow > 0)
          ? await inspectCascadeTailStepForWatchdog(
            callRpcFn,
            cascadeId,
            stepsNow,
            getBudgetTimeout(probeTimeoutMs)
          )
          : { inspected: false, timedOut: false };
        if (tailInfo.timedOut) {
          return { ok: true, state: 'still_stalled', recovered: false, unresponsive: false, rpcResponsive: true };
        }
        const stepsAdvanced = Boolean(
          baselineStepCount !== null && stepsNow !== null && stepsNow > baselineStepCount
        );
        const sigAdvanced = Boolean(
          baselineStepSig && tailInfo.latestStepSignature && tailInfo.latestStepSignature !== baselineStepSig
        );
        if (isRunningStatus) {
          if (
            tailInfo.isWaitingForUser ||
            tailInfo.isRunningCheckpoint ||
            tailInfo.isAsyncWaitStep ||
            ((stepsAdvanced || sigAdvanced) && !tailInfo.isTerminalErrorStep)
          ) {
            const recReason = tailInfo.isWaitingForUser
              ? 'waiting_for_user'
              : (tailInfo.isRunningCheckpoint ? 'compacting' : 'progress_resumed');
            if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
              clearActiveLsHealthAlertForRecovery({ cascadeId, kind: targetKind || undefined, reason: recReason });
            }
            return {
              ok: true,
              state: 'recovered',
              recovered: true,
              reason: recReason,
              trajectoryStatus: statusNow,
              numTotalSteps: stepsNow,
              observedStepSignature: tailInfo.latestStepSignature || '',
              unresponsive: false,
              rpcResponsive: true
            };
          }
          return {
            ok: true,
            state: 'still_stalled',
            recovered: false,
            trajectoryStatus: statusNow,
            numTotalSteps: stepsNow,
            observedStepSignature: tailInfo.latestStepSignature || '',
            unresponsive: false,
            rpcResponsive: true
          };
        }
        if (tailInfo.isTerminalCanceledStep) {
          if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({ cascadeId, kind: targetKind || undefined, reason: 'user_canceled' });
          }
          return {
            ok: true,
            state: 'recovered',
            recovered: true,
            reason: 'user_canceled',
            trajectoryStatus: statusNow,
            numTotalSteps: stepsNow,
            unresponsive: false,
            rpcResponsive: true
          };
        }
        const validIdleCompletion = Boolean(
          !tailInfo.isTerminalErrorStep &&
          tailInfo.hasEffectiveCompletion &&
          (stepsAdvanced || sigAdvanced || (baselineStepCount === null && !baselineStepSig))
        );
        if (validIdleCompletion) {
          if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({ cascadeId, kind: targetKind || undefined, reason: 'completed_with_output' });
          }
          return {
            ok: true,
            state: 'recovered',
            recovered: true,
            reason: 'completed_with_output',
            trajectoryStatus: statusNow,
            numTotalSteps: stepsNow,
            observedStepSignature: tailInfo.latestStepSignature || '',
            unresponsive: false,
            rpcResponsive: true
          };
        }
        return {
          ok: true,
          state: 'ended_without_reply',
          recovered: false,
          endedWithoutReply: true,
          diagnosticKind: 'stalled_turn_ended_without_reply',
          trajectoryStatus: statusNow,
          numTotalSteps: stepsNow,
          observedStepSignature: tailInfo.latestStepSignature || '',
          lastStepType: tailInfo.lastStepType || undefined,
          unresponsive: false,
          rpcResponsive: true
        };
      }
      return { ok: true, state: 'healthy', recovered: false, unresponsive: false, rpcResponsive: true };
    }

    if (probeMode === 'trajectory_load') {
      if (!hasValidCid) {
        return {
          ok: true,
          state: 'healthy',
          unresponsive: false,
          rpcResponsive: true,
          stalledMs
        };
      }
      const fleet = await fetchFleetSummary(fleetThresholdMs, true);
      if (fleet.timedOut) {
        return emitTrajectoryTimeoutUnresponsive(
          fleet.error || 'GetAllCascadeTrajectories timed out during conversation load check'
        );
      }
      if (lookupFleetSummary(fleet, cascadeId)) {
        if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({ kind: 'trajectory_load_stalled', cascadeId });
        }
        return {
          ok: true,
          state: 'healthy',
          inMemory: true,
          unresponsive: false,
          rpcResponsive: true,
          cascadeId,
          stalledMs
        };
      }
      const loadProbeTimeoutMs = getBudgetTimeout(Math.min(4500, Math.max(probeTimeoutMs, 3000)));
      if (loadProbeTimeoutMs < 350) {
        return {
          ok: true,
          state: 'healthy',
          loadPending: true,
          unresponsive: false,
          rpcResponsive: true,
          cascadeId,
          stalledMs
        };
      }
      const isNotFoundErr = (err) => {
        const msg = String(err?.message || err || '');
        return /(?:^|\b)(?:not_found|trajectory not found|conversation[^\n]{0,40}not found)(?:\b|$)/i.test(
          msg
        );
      };
      const isMethodUnavailableErr = (err) => {
        const msg = String(err?.message || err || '');
        return (
          /(?:unimplemented|404 page not found|method not found|unknown method|HTTP 404)/i.test(
            msg
          ) && !isNotFoundErr(err)
        );
      };
      let loadTimedOut = false;
      let loadNotFound = false;
      let loadErrMsg = '';
      try {
        await callRpcFn(
          'GetConversationMetadata',
          { conversationId: cascadeId, cascadeId },
          loadProbeTimeoutMs
        );
      } catch (metaErr) {
        if (isNotFoundErr(metaErr)) {
          loadNotFound = true;
        } else if (isMethodUnavailableErr(metaErr)) {
          const fallbackTimeoutMs = getBudgetTimeout(
            Math.min(4500, Math.max(probeTimeoutMs, 3000))
          );
          if (fallbackTimeoutMs >= 350) {
            try {
              await callRpcFn(
                'GetCascadeTrajectory',
                { cascadeId, trajectoryVerbosity: 0 },
                fallbackTimeoutMs
              );
            } catch (trajErr) {
              if (isNotFoundErr(trajErr)) {
                loadNotFound = true;
              } else if (isRpcTimeoutOrTransportError(trajErr)) {
                loadTimedOut = true;
                loadErrMsg = String(trajErr?.message || 'GetCascadeTrajectory timed out');
              } else if (isProbeAuthOrEndpointMismatchError(trajErr)) {
                return {
                  ok: true,
                  state: 'probe_unavailable',
                  unresponsive: false,
                  rpcResponsive: true,
                  cascadeId,
                  stalledMs
                };
              }
            }
          }
        } else if (isRpcTimeoutOrTransportError(metaErr)) {
          loadTimedOut = true;
          loadErrMsg = String(metaErr?.message || 'GetConversationMetadata timed out');
        } else if (isProbeAuthOrEndpointMismatchError(metaErr)) {
          return {
            ok: true,
            state: 'probe_unavailable',
            unresponsive: false,
            rpcResponsive: true,
            cascadeId,
            stalledMs
          };
        }
      }
      if (loadTimedOut && stalledMs >= trajectoryLoadThresholdMs) {
        const excerpt = `Historical conversation cold-load timed out after ${Math.round(stalledMs / 1000)}s while base LS RPC responded (${loadErrMsg || 'load_timeout'})`;
        let emittedAlert = null;
        if (options.emitAlert !== false) {
          emittedAlert = emitVerifiedLsHealthAlert(
            options.wc || null,
            {
              kind: 'trajectory_load_stalled',
              matchedPattern: 'ls_trajectory_load_timeout',
              excerpt,
              cascadeId,
              stalledMs,
              scope: 'trajectory_loader'
            },
            { ...options, captureSnapshot: false }
          );
        }
        return {
          ok: true,
          state: 'trajectory_load_stalled',
          stalled: true,
          unresponsive: false,
          rpcResponsive: true,
          cascadeId,
          stalledMs,
          scope: 'trajectory_loader',
          ...buildMainEmitMeta(emittedAlert),
          error: sanitizeDiagnosticString(loadErrMsg || 'ls_trajectory_load_timeout', {
            redactPii: true
          })
        };
      }
      if (!loadTimedOut && typeof clearActiveLsHealthAlertForRecovery === 'function') {
        clearActiveLsHealthAlertForRecovery({ kind: 'trajectory_load_stalled', cascadeId });
      }
      return {
        ok: true,
        state: 'healthy',
        ...(loadNotFound ? { notFound: true } : {}),
        ...(loadTimedOut ? { loadPending: true } : {}),
        unresponsive: false,
        rpcResponsive: true,
        cascadeId,
        stalledMs
      };
    }
    if (probeMode === 'start_cascade_sla') {
      const sentAtMs = Number.isFinite(Number(payload.sentAtMs))
        ? Number(payload.sentAtMs)
        : nowMs - stalledMs;
      const reqWorkspace = normalizeWorkspacePathForMatch(payload.workspacePath || '');
      const knownSet = new Set(
        Array.isArray(payload.knownCascadeIds)
          ? payload.knownCascadeIds
              .slice(0, 512)
              .map((id) =>
                String(id || '')
                  .trim()
                  .toLowerCase()
              )
              .filter((id) => UUID_RE.test(id))
          : []
      );
      const fleet = await fetchFleetSummary(fleetThresholdMs, true);
      if (fleet.timedOut && stalledMs >= sendSlaThresholdMs) {
        return emitTrajectoryTimeoutUnresponsive(
          fleet.error || 'GetAllCascadeTrajectories timed out during new chat start'
        );
      }
      if (!fleet.inspected && !fleet.timedOut) {
        return {
          ok: true,
          state: 'probe_unavailable',
          unresponsive: false,
          rpcResponsive: true,
          stalledMs
        };
      }
      if (fleet.summaries && sentAtMs > 0) {
        for (const [cid, info] of Object.entries(fleet.summaries)) {
          if (!UUID_RE.test(cid) || !info || typeof info !== 'object') continue;
          const rawCreated = String(
            info.createdTime || info.createdAt || info.creationTime || info.created_time
            || info.trajectoryMetadata?.createdAt || info.annotations?.createdTime || ''
          ).trim();
          const hasExplicitCreatedTime = Boolean(rawCreated);
          const explicitCreatedMs = hasExplicitCreatedTime ? (Date.parse(rawCreated) || 0) : 0;
          const stepCountVal = Number.isFinite(Number(info.stepCount))
            ? Number(info.stepCount)
            : null;
          if (knownSet.has(cid.toLowerCase()) && !(explicitCreatedMs >= sentAtMs - 2000 && stepCountVal !== 0)) {
            continue;
          }
          if (!hasExplicitCreatedTime && knownSet.size === 0 && stepCountVal !== null && stepCountVal > 2) {
            continue;
          }
          if (stepCountVal !== null && stepCountVal === 0) {
            continue;
          }
          const createdMs = explicitCreatedMs || Date.parse(info.lastModifiedTime || '') || 0;
          if (createdMs >= sentAtMs - 5000 && createdMs <= nowMs + 60000) {
            const workspaces = extractSummaryWorkspacePaths(info);
            if (!reqWorkspace || explicitCreatedMs >= sentAtMs - 2000 || workspaces.length === 0 || workspaces.includes(reqWorkspace)) {
              return {
                ok: true,
                state: 'progressing',
                unresponsive: false,
                rpcResponsive: true,
                matchedCascadeId: cid
              };
            }
          }
        }
      }
      if (stalledMs >= sendSlaThresholdMs) {
        const scope = fleet.fleetStalledCount >= 2 ? 'multi_session_fleet' : 'single_session';
        let emittedAlert = null;
        if (options.emitAlert !== false) {
          emittedAlert = emitVerifiedLsHealthAlert(
            options.wc || null,
            {
              kind: 'start_confirmation_timed_out',
              matchedPattern: 'start_cascade_sla_timeout',
              excerpt: `New chat creation timed out after ${Math.round(stalledMs / 1000)}s without cascade confirmation`,
              stalledMs,
              scope,
              stalledCount: fleet.fleetStalledCount || 1,
              stalledCascadeIds: fleet.fleetStalledCascadeIds
            },
            buildAlertOptions()
          );
        }
        return {
          ok: true,
          state: 'start_confirmation_timed_out',
          unresponsive: false,
          stalled: true,
          rpcResponsive: true,
          stalledMs,
          scope,
          ...buildMainEmitMeta(emittedAlert),
          fleetRunningCount: fleet.fleetRunningCount,
          fleetStalledCount: fleet.fleetStalledCount,
          fleetStalledCascadeIds: fleet.fleetStalledCascadeIds
        };
      }
      return { ok: true, state: 'healthy', unresponsive: false, rpcResponsive: true, stalledMs };
    }

    if (probeMode === 'fleet_stalled') {
      const activeCidRaw =
        typeof payload.activeCascadeId === 'string' ? payload.activeCascadeId.trim() : '';
      const activeCidLower = UUID_RE.test(activeCidRaw) ? activeCidRaw.toLowerCase() : '';
      const fleet = await fetchFleetSummary(fleetThresholdMs);
      if (
        fleet.timedOut &&
        (!Array.isArray(payload.candidates) || payload.candidates.length === 0)
      ) {
        return emitTrajectoryTimeoutUnresponsive(
          fleet.error || 'GetAllCascadeTrajectories timed out during fleet check'
        );
      }
      const rawCandidates = Array.isArray(payload.candidates) ? payload.candidates.slice(0, 16) : [];
      const candidateIds = [];
      const seenCand = new Set();
      for (const item of rawCandidates) {
        const cid = typeof item === 'string' ? item.trim() : String(item?.cascadeId || '').trim();
        const cidLower = cid.toLowerCase();
        if (UUID_RE.test(cid) && !seenCand.has(cidLower)) {
          seenCand.add(cidLower);
          candidateIds.push({
            cascadeId: cid,
            lastStepCount: Number.isFinite(Number(item?.lastStepCount))
              ? Number(item.lastStepCount)
              : null,
            lastStepSignature:
              typeof item?.lastStepSignature === 'string' ? item.lastStepSignature : '',
            stalledMs: Number.isFinite(Number(item?.stalledMs))
              ? Math.max(0, Number(item.stalledMs))
              : null
          });
        }
      }
      for (const cid of fleet.fleetStalledCascadeIds) {
        const cidLower = String(cid || '')
          .trim()
          .toLowerCase();
        if (cidLower && !seenCand.has(cidLower)) {
          seenCand.add(cidLower);
          candidateIds.push({
            cascadeId: cid,
            lastStepCount: null,
            lastStepSignature: '',
            stalledMs: null
          });
        }
      }
      const topLevelCands = [];
      const subagentCands = [];
      for (const cand of candidateIds) {
        const hMeta = fleet.hierarchyByLower?.get(cand.cascadeId.toLowerCase());
        if (hMeta && hMeta.isSubagent) subagentCands.push(cand);
        else topLevelCands.push(cand);
      }
      const inspectList = [...topLevelCands, ...subagentCands].slice(0, 4);
      const subagentStartupHit = await detectStalledSubagentStartupInFleet(fleet);
      if (subagentStartupHit) {
        return subagentStartupHit;
      }
      if (inspectList.length === 0) {
        return {
          ok: true,
          state: 'healthy',
          unresponsive: false,
          rpcResponsive: true,
          fleetRunningCount: fleet.fleetRunningCount,
          fleetActiveProgressCount: fleet.fleetActiveProgressCount,
          stalledCount: 0,
          healthyCascadeIds: []
        };
      }
      const verifyResults = await Promise.all(
        inspectList.map((cand) =>
          verifyCandidateState(callRpcFn, cand, {
            safeOrigin,
            nowMs,
            probeTimeoutMs,
            getBudgetTimeout,
            getLazySnap,
            fleet,
            stalledMsFallback: stalledMs,
            streamConfirmGapMs,
            checkpointStallThresholdMs,
            compactUserInputGraceMs,
            isCustomRpc
          })
        )
      );
      const stalledCandidates = [];
      const healthyCascadeIds = [];
      const parkedBackgroundCascadeIds = [];
      const observedStepSignatures = Object.create(null);
      let rpcTimeoutCount = 0;
      let lastTimeoutError = '';
      let lastObservedStepType = '';
      let lastHookChildCount = 0;
      for (const vr of verifyResults) {
        if (vr.observedStepSignature && vr.cascadeId) {
          observedStepSignatures[vr.cascadeId] = vr.observedStepSignature;
        }
        if (vr.outcome === 'healthy') {
          healthyCascadeIds.push(vr.cascadeId);
          if (vr.parkedBackgroundTask === true) {
            parkedBackgroundCascadeIds.push(vr.cascadeId);
          }
          if (vr.reason !== 'not_running' && typeof clearActiveLsHealthAlertForRecovery === 'function') {
            clearActiveLsHealthAlertForRecovery({ cascadeId: vr.cascadeId, reason: vr.reason || 'progress_resumed' });
          }
        } else if (vr.outcome === 'rpc_timeout') {
          rpcTimeoutCount += 1;
          if (vr.error) lastTimeoutError = vr.error;
        } else if (vr.outcome === 'stalled') {
          if (vr.lastStepType) lastObservedStepType = vr.lastStepType;
          lastHookChildCount = Math.max(lastHookChildCount, Number(vr.hookChildCount || 0));
          stalledCandidates.push(vr);
        }
      }
      if (
        rpcTimeoutCount >= 2 ||
        (rpcTimeoutCount >= 1 && inspectList.length === 1 && fleet.timedOut)
      ) {
        return emitTrajectoryTimeoutUnresponsive(
          lastTimeoutError || `${rpcTimeoutCount} trajectory probes timed out`
        );
      }
      const getCandidateFleetThresholdMs = (item) => {
        const base = item.isGeneratingPlanner ? generatingCeilingMs : fleetThresholdMs;
        return item.isSubagent ? Math.max(base, generatingCeilingMs) : base;
      };
      const fleetAlertOptions = buildAlertOptions();
      const fleetQualified = stalledCandidates.filter(
        (item) => item.stalledMs >= getCandidateFleetThresholdMs(item)
      );
      const confirmedStalled = fleetQualified.map((item) => item.cascadeId);
      if (confirmedStalled.length >= 2) {
        const maxFleetStalledMs = fleetQualified.reduce(
          (acc, item) => Math.max(acc, item.stalledMs),
          stalledMs
        );
        let emittedAlert = null;
        if (options.emitAlert !== false) {
          emittedAlert = emitVerifiedLsHealthAlert(
            options.wc || null,
            {
              kind: 'fleet_sessions_stalled',
              matchedPattern: 'fleet_sessions_stalled_confirmed',
              excerpt: `${confirmedStalled.length} concurrent sessions stalled with no step progress`,
              cascadeId: confirmedStalled[0],
              stalledMs: maxFleetStalledMs,
              scope: 'multi_session_fleet',
              stalledCount: confirmedStalled.length,
              stalledCascadeIds: confirmedStalled,
              lastStepType: lastObservedStepType || undefined,
              hookChildCount: lastHookChildCount
            },
            fleetAlertOptions
          );
        }
        return {
          ok: true,
          state: 'fleet_sessions_stalled',
          unresponsive: false,
          stalled: true,
          rpcResponsive: true,
          scope: 'multi_session_fleet',
          cascadeId: confirmedStalled[0],
          stalledMs: maxFleetStalledMs,
          stalledCount: confirmedStalled.length,
          stalledCascadeIds: confirmedStalled,
          healthyCascadeIds,
          parkedBackgroundCascadeIds,
          observedStepSignatures,
          lastStepType: lastObservedStepType || undefined,
          fleetRunningCount: Math.max(fleet.fleetRunningCount, confirmedStalled.length),
          fleetActiveProgressCount: fleet.fleetActiveProgressCount,
          hookChildCount: lastHookChildCount,
          ...buildMainEmitMeta(emittedAlert)
        };
      }
      if (stalledCandidates.length >= 1) {
        const only = stalledCandidates.slice().sort((a, b) => b.stalledMs - a.stalledMs)[0];
        const isForegroundSession = Boolean(
          activeCidLower && only.cascadeId.toLowerCase() === activeCidLower
        );
        const onlyHeavyStep = Boolean(only.stepInfo?.isHeavyStep);
        const effBgWaitMs = (!hasExplicitModelWaitOpt && onlyHeavyStep)
          ? Math.max(modelWaitThresholdMs, LS_WATCHDOG_HEAVY_MODEL_WAIT_MS)
          : modelWaitThresholdMs;
        const requiredBgThresholdMs = only.isGeneratingPlanner
          ? generatingCeilingMs
          : only.isCleanModelWait
            ? effBgWaitMs
            : only.isSubagent
              ? generatingCeilingMs
              : silentThresholdMs;
        const effectiveBgStalledMs = Math.max(only.stalledMs, 0);
        const onlyLower = only.cascadeId.toLowerCase();
        const onlyMeta =
          fleet.hierarchyByLower?.get(onlyLower) ||
          extractTrajectoryHierarchyMeta(lookupFleetSummary(fleet, only.cascadeId), onlyLower);
        const onlyParentDeadlocked = Boolean(
          (onlyMeta.parentCascadeId && fleet.deadlockedParentIds?.has(onlyMeta.parentCascadeId)) ||
          (onlyMeta.rootCascadeId && fleet.deadlockedParentIds?.has(onlyMeta.rootCascadeId)) ||
          fleet.deadlockedParentIds?.size > 0
        );
        const shouldSuppressSubagentOrCanary = Boolean(
          fleet.fleetActiveProgressCount > 0 ||
          (only.isSubagent && !onlyParentDeadlocked && fleet.fleetRunningCount > 1)
        );
        if (
          !isForegroundSession &&
          effectiveBgStalledMs >= requiredBgThresholdMs &&
          shouldSuppressSubagentOrCanary
        ) {
          return {
            ok: true,
            state: 'healthy',
            backgroundWorkerDegraded: true,
            suppressedGlobalAlert: true,
            unresponsive: false,
            rpcResponsive: true,
            stalledCascadeIds: [only.cascadeId],
            healthyCascadeIds,
            parkedBackgroundCascadeIds,
            observedStepSignatures,
            fleetRunningCount: Math.max(fleet.fleetRunningCount, 1),
            fleetActiveProgressCount: fleet.fleetActiveProgressCount,
            stalledCount: 0
          };
        }
        if (effectiveBgStalledMs >= requiredBgThresholdMs) {
          const emittedKind = isForegroundSession
            ? 'silent_turn_stalled'
            : 'background_session_stalled';
          const emittedScope = isForegroundSession ? 'single_session' : 'background_session';
          let emittedAlert = null;
          if (options.emitAlert !== false) {
            emittedAlert = emitVerifiedLsHealthAlert(
              options.wc || null,
              {
                kind: emittedKind,
                matchedPattern: isForegroundSession
                  ? 'silent_turn_stalled_no_child_no_progress'
                  : 'background_session_silent_stalled',
                excerpt: isForegroundSession
                  ? `Turn stalled for ${Math.round(effectiveBgStalledMs / 1000)}s with no step progress`
                  : `Background session stalled for ${Math.round(effectiveBgStalledMs / 1000)}s with no step progress`,
                cascadeId: only.cascadeId,
                stalledMs: effectiveBgStalledMs,
                scope: emittedScope,
                stalledCount: 1,
                stalledCascadeIds: [only.cascadeId],
                lastStepType: only.lastStepType || lastObservedStepType || undefined,
                hookChildCount: lastHookChildCount
              },
              fleetAlertOptions
            );
          }
          return {
            ok: true,
            state: emittedKind,
            unresponsive: false,
            stalled: true,
            rpcResponsive: true,
            scope: emittedScope,
            cascadeId: only.cascadeId,
            stalledMs: effectiveBgStalledMs,
            stalledCount: 1,
            ...buildMainEmitMeta(emittedAlert),
            stalledCascadeIds: [only.cascadeId],
            healthyCascadeIds,
            parkedBackgroundCascadeIds,
            observedStepSignatures,
            lastStepType: only.lastStepType || lastObservedStepType || undefined,
            fleetRunningCount: Math.max(fleet.fleetRunningCount, 1),
            fleetActiveProgressCount: fleet.fleetActiveProgressCount,
            hookChildCount: lastHookChildCount
          };
        }
        return {
          ok: true,
          state: 'healthy',
          cascadeId: only.cascadeId,
          ...(only.isCleanModelWait || only.isGeneratingPlanner
            ? { waitingModelTtft: true, requiredThresholdMs: requiredBgThresholdMs }
            : {}),
          unresponsive: false,
          rpcResponsive: true,
          healthyCascadeIds,
          parkedBackgroundCascadeIds,
          observedStepSignatures,
          fleetRunningCount: Math.max(fleet.fleetRunningCount, 1),
          fleetActiveProgressCount: fleet.fleetActiveProgressCount,
          stalledCount: 0
        };
      }
      if (healthyCascadeIds.length > 0 && typeof clearActiveLsHealthAlertForRecovery === 'function') {
        clearActiveLsHealthAlertForRecovery({
          kind: 'fleet_sessions_stalled',
          healthyCascadeIds,
          fleetStalledCascadeIds: fleet.fleetStalledCascadeIds,
          reason: 'fleet_recovered'
        });
      }
      return {
        ok: true,
        state: 'healthy',
        unresponsive: false,
        rpcResponsive: true,
        healthyCascadeIds,
        parkedBackgroundCascadeIds,
        observedStepSignatures,
        fleetRunningCount: fleet.fleetRunningCount,
        fleetActiveProgressCount: fleet.fleetActiveProgressCount,
        stalledCount: 0
      };
    }

    if (probeMode === 'send_sla') {
      const rpcInFlight = payload.rpcInFlight === true;
      const stageNorm = String(payload.stage || '').toLowerCase();
      const sentAtMs = Number.isFinite(Number(payload.sentAtMs)) ? Number(payload.sentAtMs) : 0;
      const prevStepCount = Number.isFinite(Number(payload.lastStepCount))
        ? Number(payload.lastStepCount)
        : null;
      const prevStepSig =
        typeof payload.lastStepSignature === 'string' ? payload.lastStepSignature : '';
      let trajStatus = '';
      let numTotalSteps = null;
      let stepInfo = { inspected: false, timedOut: false };
      let headTimedOut = false;
      let headMissing = false;
      if (hasValidCid) {
        try {
          const head = await callRpcFn(
            'GetCascadeTrajectory',
            { cascadeId, trajectoryVerbosity: 0 },
            getBudgetTimeout(probeTimeoutMs)
          );
          trajStatus = String(head?.status || '').toUpperCase();
          if (Number.isFinite(Number(head?.numTotalSteps)))
            numTotalSteps = Number(head.numTotalSteps);
          if (
            !rpcInFlight &&
            isTrajectorySummaryWaitingOnAsyncChildren(head, { ignoreStickyBackgroundTaskCount: true })
          ) {
            return {
              ok: true,
              state: 'waiting_async_task',
              waitingAsyncTask: true,
              unresponsive: false,
              rpcResponsive: true,
              trajectoryStatus: trajStatus,
              numTotalSteps
            };
          }
        } catch (err) {
          if (isRpcTimeoutOrTransportError(err)) headTimedOut = true;
          else headMissing = true;
        }
        if (headTimedOut && stalledMs >= sendSlaThresholdMs) {
          return emitTrajectoryTimeoutUnresponsive(
            'GetCascadeTrajectory timed out during send SLA check'
          );
        }
        if (headMissing && !rpcInFlight) {
          return {
            ok: true,
            state: 'healthy',
            headUnavailable: true,
            unresponsive: false,
            rpcResponsive: true
          };
        }
        if (prevStepCount !== null && numTotalSteps !== null && numTotalSteps > prevStepCount) {
          return {
            ok: true,
            state: 'progressing',
            unresponsive: false,
            rpcResponsive: true,
            trajectoryStatus: trajStatus,
            numTotalSteps
          };
        }
        stepInfo = await inspectCascadeTailStepForWatchdog(
          callRpcFn,
          cascadeId,
          numTotalSteps ?? prevStepCount,
          getBudgetTimeout(probeTimeoutMs)
        );
        if (stepInfo.timedOut && stalledMs >= sendSlaThresholdMs) {
          return emitTrajectoryTimeoutUnresponsive(
            stepInfo.error || 'GetCascadeTrajectorySteps timed out during send SLA check'
          );
        }
        if (!rpcInFlight && stepInfo.isRunningCheckpoint) {
          const cpStartMs = stepInfo.stepStartedAtMs !== null && Number.isFinite(Number(stepInfo.stepStartedAtMs)) && Number(stepInfo.stepStartedAtMs) > 0
            ? Number(stepInfo.stepStartedAtMs)
            : (sentAtMs > 0 ? sentAtMs : nowMs - stalledMs);
          if (Math.max(0, nowMs - cpStartMs) < checkpointStallThresholdMs) {
            return {
              ok: true,
              state: 'compacting',
              compacting: true,
              checkpointPhase: 'active_checkpoint',
              requiredThresholdMs: checkpointStallThresholdMs,
              unresponsive: false,
              rpcResponsive: true,
              trajectoryStatus: trajStatus,
              numTotalSteps,
              lastStepType: stepInfo.lastStepType
            };
          }
        }
        if (!rpcInFlight && stepInfo.isCompactUserInput) {
          const uiStartMs = stepInfo.stepStartedAtMs !== null && Number.isFinite(Number(stepInfo.stepStartedAtMs)) && Number(stepInfo.stepStartedAtMs) > 0
            ? Number(stepInfo.stepStartedAtMs)
            : (sentAtMs > 0 ? sentAtMs : nowMs - stalledMs);
          if (Math.max(0, nowMs - uiStartMs) < compactUserInputGraceMs) {
            return {
              ok: true,
              state: 'compacting',
              compacting: true,
              checkpointPhase: 'pre_checkpoint',
              requiredThresholdMs: compactUserInputGraceMs,
              unresponsive: false,
              rpcResponsive: true,
              trajectoryStatus: trajStatus,
              numTotalSteps,
              lastStepType: stepInfo.lastStepType
            };
          }
        }
        if (!rpcInFlight && stepInfo.isWaitingForUser) {
          return {
            ok: true,
            state: 'waiting_for_user',
            unresponsive: false,
            rpcResponsive: true,
            waitingForUser: true,
            trajectoryStatus: trajStatus,
            numTotalSteps,
            lastStepType: stepInfo.lastStepType
          };
        }
        if (!rpcInFlight && stepInfo.isAsyncWaitStep) {
          return {
            ok: true,
            state: 'waiting_async_task',
            waitingAsyncTask: true,
            unresponsive: false,
            rpcResponsive: true,
            trajectoryStatus: trajStatus,
            numTotalSteps,
            lastStepType: stepInfo.lastStepType
          };
        }
        if (
          prevStepSig &&
          stepInfo.latestStepSignature &&
          stepInfo.latestStepSignature !== prevStepSig
        ) {
          return {
            ok: true,
            state: 'progressing',
            unresponsive: false,
            rpcResponsive: true,
            trajectoryStatus: trajStatus,
            numTotalSteps,
            lastStepType: stepInfo.lastStepType
          };
        }
        const isTerminalCascade = Boolean(
          trajStatus && /COMPLETED|IDLE|CANCELED|CANCELLED|ERROR|FAILED/i.test(trajStatus)
        );
        if (
          !rpcInFlight &&
          !isTerminalCascade &&
          stageNorm !== 'queued' &&
          sentAtMs > 0 &&
          stepInfo.inspected &&
          stepInfo.isCleanModelWait &&
          stepInfo.lastStepUpdatedAtMs &&
          stepInfo.lastStepUpdatedAtMs >= sentAtMs
        ) {
          return {
            ok: true,
            state: 'progressing',
            unresponsive: false,
            rpcResponsive: true,
            trajectoryStatus: trajStatus,
            numTotalSteps,
            lastStepType: stepInfo.lastStepType
          };
        }
        if (!rpcInFlight && isTerminalCascade && sentAtMs > 0) {
          let settledRecent = Boolean(
            stepInfo.lastStepUpdatedAtMs && stepInfo.lastStepUpdatedAtMs >= sentAtMs
          );
          if (!settledRecent && !stepInfo.lastStepUpdatedAtMs) {
            const summaryFleet = await fetchFleetSummary(fleetThresholdMs);
            const sInfo = lookupFleetSummary(summaryFleet, cascadeId);
            const sModMs = sInfo?.lastModifiedTime
              ? Date.parse(String(sInfo.lastModifiedTime)) || 0
              : 0;
            if (sModMs >= sentAtMs) settledRecent = true;
          }
          if (settledRecent) {
            return {
              ok: true,
              state: 'healthy',
              settledOnHost: true,
              unresponsive: false,
              rpcResponsive: true,
              trajectoryStatus: trajStatus,
              numTotalSteps,
              lastStepType: stepInfo.lastStepType
            };
          }
        }
      }
      if (!rpcInFlight && hasValidCid && stepInfo.inspected && stepInfo.isCommandExecutionStep) {
        const snap = await getLazySnap();
        const childInfo = resolveEffectiveCommandChildCount(snap, stepInfo, nowMs);
        if (childInfo.effectiveCommandChildCount > 0) {
          return {
            ok: true,
            state: 'active_child_process',
            unresponsive: false,
            rpcResponsive: true,
            childCount: Number(snap?.childCount || 0),
            transientCommandChildCount: childInfo.transientCommandChildCount,
            infraChildCount: childInfo.infraChildCount,
            hookChildCount: childInfo.hookChildCount,
            trajectoryStatus: trajStatus,
            numTotalSteps,
            lastStepType: stepInfo.lastStepType || undefined
          };
        }
      }
      const fleet =
        stalledMs >= sendSlaThresholdMs ? await fetchFleetSummary(fleetThresholdMs) : null;
      const selfSummary = fleet ? lookupFleetSummary(fleet, cascadeId) : null;
      const selfLowerSend = hasValidCid ? cascadeId.toLowerCase() : '';
      if (
        !rpcInFlight &&
        isTrajectorySummaryWaitingOnAsyncChildren(selfSummary, {
          ignoreStickyBackgroundTaskCount: true
        }) &&
        (!fleet || !fleet.deadlockedParentIds?.has(selfLowerSend))
      ) {
        return {
          ok: true,
          state: 'waiting_async_task',
          waitingAsyncTask: true,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          lastStepType: stepInfo.lastStepType || undefined
        };
      }
      const isCleanModelWaitSend = Boolean(
        !rpcInFlight &&
          hasValidCid &&
          stepInfo.inspected &&
          stepInfo.isCleanModelWait &&
          (!trajStatus || /RUNNING|EXECUTING|STREAMING|ACTIVE/i.test(trajStatus)) &&
          (!fleet || fleet.fleetStalledCount < 2)
      );
      const effectiveSendThresholdMs = isCleanModelWaitSend
        ? modelWaitThresholdMs
        : sendSlaThresholdMs;
      if (stalledMs >= sendSlaThresholdMs && stalledMs < effectiveSendThresholdMs) {
        return {
          ok: true,
          state: 'healthy',
          waitingModelTtft: true,
          requiredThresholdMs: effectiveSendThresholdMs,
          unresponsive: false,
          rpcResponsive: true,
          stalledMs,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          lastStepType: stepInfo.lastStepType || undefined
        };
      }
      if (stalledMs >= effectiveSendThresholdMs) {
        const fleetInfo = fleet || (await fetchFleetSummary(fleetThresholdMs));
        const scope = fleetInfo.fleetStalledCount >= 2 ? 'multi_session_fleet' : 'single_session';
        const stageTag = stageNorm === 'queued' ? 'queued follow-up' : 'message send';
        let emittedAlert = null;
        if (options.emitAlert !== false) {
          emittedAlert = emitVerifiedLsHealthAlert(
            options.wc || null,
            {
              kind: 'executor_input_stalled',
              matchedPattern: rpcInFlight ? 'send_rpc_sla_timeout' : 'send_queue_sla_timeout',
              excerpt: `${stageTag} stalled for ${Math.round(stalledMs / 1000)}s without executor progress`,
              cascadeId: hasValidCid ? cascadeId : undefined,
              stalledMs,
              scope,
              stalledCount: fleetInfo.fleetStalledCount || 1,
              stalledCascadeIds: fleetInfo.fleetStalledCascadeIds,
              lastStepType: stepInfo.lastStepType || undefined
            },
            buildAlertOptions()
          );
        }
        return {
          ok: true,
          state: 'executor_input_stalled',
          unresponsive: false,
          stalled: true,
          rpcResponsive: true,
          stalledMs,
          scope,
          ...buildMainEmitMeta(emittedAlert),
          trajectoryStatus: trajStatus,
          numTotalSteps,
          lastStepType: stepInfo.lastStepType || undefined,
          fleetRunningCount: fleetInfo.fleetRunningCount,
          fleetStalledCount: fleetInfo.fleetStalledCount,
          fleetStalledCascadeIds: fleetInfo.fleetStalledCascadeIds
        };
      }
      return {
        ok: true,
        state: 'healthy',
        unresponsive: false,
        rpcResponsive: true,
        stalledMs,
        trajectoryStatus: trajStatus,
        numTotalSteps
      };
    }

    if (!expectedRunning || !hasValidCid) {
      return { ok: true, state: 'healthy', unresponsive: false, rpcResponsive: true };
    }

    let trajStatus = '';
    let numTotalSteps = null;
    let headBgTaskCount = 0;
    let headOk = false;
    let headTimedOut = false;
    try {
      const head = await callRpcFn(
        'GetCascadeTrajectory',
        { cascadeId, trajectoryVerbosity: 0 },
        getBudgetTimeout(probeTimeoutMs)
      );
      headOk = true;
      trajStatus = String(head?.status || '').toUpperCase();
      if (Number.isFinite(Number(head?.numTotalSteps))) numTotalSteps = Number(head.numTotalSteps);
      headBgTaskCount = extractTrajectoryHierarchyMeta(head, cascadeId.toLowerCase()).backgroundTaskCount;
      if (
        isTrajectorySummaryWaitingOnAsyncChildren(head, { ignoreStickyBackgroundTaskCount: true })
      ) {
        if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({ cascadeId });
        }
        return {
          ok: true,
          state: 'waiting_async_task',
          waitingAsyncTask: true,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps
        };
      }
    } catch (err) {
      if (isRpcTimeoutOrTransportError(err)) headTimedOut = true;
    }

    if (!headOk) {
      if (headTimedOut && stalledMs >= silentThresholdMs) {
        return emitTrajectoryTimeoutUnresponsive(
          'GetCascadeTrajectory timed out during silent stall check'
        );
      }
      return {
        ok: true,
        state: 'healthy',
        headUnavailable: true,
        unresponsive: false,
        rpcResponsive: true
      };
    }

    const isStillRunning =
      !trajStatus ||
      trajStatus.includes('RUNNING') ||
      trajStatus.includes('EXECUTING') ||
      trajStatus.includes('STREAMING') ||
      trajStatus.includes('ACTIVE');

    const prevStepCount = Number.isFinite(Number(payload.lastStepCount))
      ? Number(payload.lastStepCount)
      : null;

    if (!isStillRunning) {
      const isCanceledNow = /CANCELED|CANCELLED/i.test(trajStatus);
      const advancedBeforeStop = Boolean(
        prevStepCount !== null && numTotalSteps !== null && numTotalSteps > prevStepCount
      );
      if ((isCanceledNow || advancedBeforeStop) && typeof clearActiveLsHealthAlertForRecovery === 'function') {
        clearActiveLsHealthAlertForRecovery({
          cascadeId,
          reason: isCanceledNow ? 'user_canceled' : 'completed_with_output'
        });
      }
      return {
        ok: true,
        state: 'healthy',
        unresponsive: false,
        rpcResponsive: true,
        trajectoryStatus: trajStatus,
        numTotalSteps
      };
    }

    if (prevStepCount !== null && numTotalSteps !== null && numTotalSteps > prevStepCount) {
      if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
        clearActiveLsHealthAlertForRecovery({ cascadeId });
      }
      return {
        ok: true,
        state: 'progressing',
        unresponsive: false,
        rpcResponsive: true,
        trajectoryStatus: trajStatus,
        numTotalSteps
      };
    }

    const stepInfo = await inspectCascadeTailStepForWatchdog(
      callRpcFn,
      cascadeId,
      numTotalSteps ?? prevStepCount,
      getBudgetTimeout(probeTimeoutMs)
    );
    if (stepInfo.timedOut && stalledMs >= silentThresholdMs) {
      return emitTrajectoryTimeoutUnresponsive(
        stepInfo.error || 'GetCascadeTrajectorySteps timed out during silent stall check'
      );
    }
    let effectiveStalledMs = stalledMs;
    if (stepInfo.isRunningCheckpoint) {
      const cpStartMs = stepInfo.stepStartedAtMs !== null && Number.isFinite(Number(stepInfo.stepStartedAtMs)) && Number(stepInfo.stepStartedAtMs) > 0
        ? Number(stepInfo.stepStartedAtMs)
        : (nowMs - stalledMs);
      const cpElapsedMs = Math.max(0, nowMs - cpStartMs);
      if (cpElapsedMs < checkpointStallThresholdMs) {
        if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({ cascadeId, reason: 'compacting' });
        }
        return {
          ok: true,
          state: 'compacting',
          compacting: true,
          checkpointPhase: 'active_checkpoint',
          requiredThresholdMs: checkpointStallThresholdMs,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature: stepInfo.latestStepSignature || '',
          lastStepType: stepInfo.lastStepType
        };
      }
      effectiveStalledMs = Math.max(effectiveStalledMs, cpElapsedMs);
    }
    if (stepInfo.isCheckpointFailed) {
      effectiveStalledMs = Math.max(effectiveStalledMs, silentThresholdMs);
    }
    if (stepInfo.isCompactUserInput) {
      const uiStartMs = stepInfo.stepStartedAtMs !== null && Number.isFinite(Number(stepInfo.stepStartedAtMs)) && Number(stepInfo.stepStartedAtMs) > 0
        ? Number(stepInfo.stepStartedAtMs)
        : (nowMs - stalledMs);
      const uiElapsedMs = Math.max(0, nowMs - uiStartMs);
      const effectiveUiGraceMs = String(payload.compactingPhase || '') === 'pre_checkpoint'
        ? Math.min(compactUserInputGraceMs, 60000)
        : compactUserInputGraceMs;
      if (uiElapsedMs < effectiveUiGraceMs) {
        if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({ cascadeId, reason: 'compacting' });
        }
        return {
          ok: true,
          state: 'compacting',
          compacting: true,
          checkpointPhase: 'pre_checkpoint',
          requiredThresholdMs: effectiveUiGraceMs,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature: stepInfo.latestStepSignature || '',
          lastStepType: stepInfo.lastStepType
        };
      }
      effectiveStalledMs = Math.max(effectiveStalledMs, uiElapsedMs);
    }
    if (stepInfo.isCompletedCheckpoint && (stepInfo.compactFollowupPending || payload.hasAppendedPrompt === true)) {
      const doneAt = stepInfo.checkpointCompletedAtMs !== null && Number.isFinite(Number(stepInfo.checkpointCompletedAtMs)) && Number(stepInfo.checkpointCompletedAtMs) > 0
        ? Number(stepInfo.checkpointCompletedAtMs)
        : nowMs;
      const postCpElapsed = Math.max(0, nowMs - doneAt);
      if (postCpElapsed < modelWaitThresholdMs) {
        return {
          ok: true,
          state: 'healthy',
          checkpointCompleted: true,
          checkpointCompletedAtMs: doneAt,
          waitingModelTtft: true,
          requiredThresholdMs: modelWaitThresholdMs,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature: stepInfo.latestStepSignature || '',
          lastStepType: stepInfo.lastStepType
        };
      }
    }
    if (stepInfo.isWaitingForUser) {
      if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
        clearActiveLsHealthAlertForRecovery({ cascadeId });
      }
      return {
        ok: true,
        state: 'waiting_for_user',
        unresponsive: false,
        rpcResponsive: true,
        waitingForUser: true,
        trajectoryStatus: trajStatus,
        numTotalSteps,
        lastStepType: stepInfo.lastStepType
      };
    }
    if (stepInfo.isAsyncWaitStep) {
      let selfDeadlockedInFleet = false;
      if (stalledMs >= silentThresholdMs || stepInfo.isInvokeSubagentStep) {
        const asyncFleet = await fetchFleetSummary(fleetThresholdMs);
        const subHit = await detectStalledSubagentStartupInFleet(asyncFleet, {
          parentLower: cascadeId.toLowerCase(),
          parentStepInfo: stepInfo
        });
        if (subHit) {
          return subHit;
        }
        selfDeadlockedInFleet = Boolean(
          asyncFleet?.deadlockedParentIds?.has(cascadeId.toLowerCase())
        );
      }
      if (!selfDeadlockedInFleet) {
        if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({ cascadeId });
        }
        return {
          ok: true,
          state: 'waiting_async_task',
          waitingAsyncTask: true,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          lastStepType: stepInfo.lastStepType
        };
      }
    }
    const prevStepSig =
      typeof payload.lastStepSignature === 'string' ? payload.lastStepSignature : '';
    const observedStepSignature = stepInfo.latestStepSignature || '';
    if (stepInfo.isGeneratingPlanner) {
      const baseRes = checkOrUpdateGeneratingStreamBaseline(
        safeOrigin,
        cascadeId.toLowerCase(),
        stepInfo,
        { lastStepSignature: prevStepSig },
        nowMs,
        streamConfirmGapMs
      );
      if (baseRes.state === 'progressing' || baseRes.state === 'observing_stream') {
        if (baseRes.state === 'progressing' && typeof clearActiveLsHealthAlertForRecovery === 'function') {
          clearActiveLsHealthAlertForRecovery({ cascadeId });
        }
        return {
          ok: true,
          state: baseRes.state === 'progressing' ? 'progressing' : 'healthy',
          observingStream: baseRes.state === 'observing_stream',
          waitingModelTtft: true,
          requiredThresholdMs: Math.max(modelWaitThresholdMs, generatingCeilingMs),
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature: baseRes.observedStepSignature,
          lastStepType: stepInfo.lastStepType
        };
      }
    } else if (prevStepSig && observedStepSignature && observedStepSignature !== prevStepSig) {
      _stepBaselineByCascade.delete(`${safeOrigin}|${cascadeId.toLowerCase()}`);
      if (typeof clearActiveLsHealthAlertForRecovery === 'function') {
        clearActiveLsHealthAlertForRecovery({ cascadeId });
      }
      return {
        ok: true,
        state: 'progressing',
        unresponsive: false,
        rpcResponsive: true,
        trajectoryStatus: trajStatus,
        numTotalSteps,
        observedStepSignature,
        lastStepType: stepInfo.lastStepType
      };
    }

    let childCount = 0;
    let childInfo = {
      effectiveCommandChildCount: 0,
      transientCommandChildCount: 0,
      infraChildCount: 0,
      hookChildCount: 0
    };
    if (
      numTotalSteps !== 0 &&
      !stepInfo.timedOut &&
      !stepInfo.error &&
      (!stepInfo.inspected || stepInfo.isCommandExecutionStep)
    ) {
      const snap = await getLazySnap();
      childCount = Number(snap?.childCount || 0);
      childInfo = resolveEffectiveCommandChildCount(snap, stepInfo, nowMs);
    }
    if (childInfo.effectiveCommandChildCount > 0) {
      return {
        ok: true,
        state: 'active_child_process',
        unresponsive: false,
        rpcResponsive: true,
        childCount,
        transientCommandChildCount: childInfo.transientCommandChildCount,
        infraChildCount: childInfo.infraChildCount,
        hookChildCount: childInfo.hookChildCount,
        trajectoryStatus: trajStatus,
        numTotalSteps,
        lastStepType: stepInfo.lastStepType || undefined
      };
    }

    if (effectiveStalledMs >= silentThresholdMs) {
      const fleet = await fetchFleetSummary(fleetThresholdMs);
      const selfLower = cascadeId.toLowerCase();
      const selfSummary = lookupFleetSummary(fleet, cascadeId);
      const selfMeta =
        fleet.hierarchyByLower?.get(selfLower) ||
        extractTrajectoryHierarchyMeta(selfSummary, selfLower);
      const isSelfAsyncExempt = Boolean(
        Array.isArray(fleet.fleetAsyncWaitingCascadeIds) &&
          fleet.fleetAsyncWaitingCascadeIds.some((id) => String(id || '').toLowerCase() === selfLower)
      );
      if (
        isSelfAsyncExempt ||
        (selfMeta.hasRunningSubagents && !fleet.deadlockedParentIds?.has(selfLower))
      ) {
        const subHitInSelf = await detectStalledSubagentStartupInFleet(fleet, {
          parentLower: selfLower,
          parentStepInfo: stepInfo
        });
        if (subHitInSelf) {
          return subHitInSelf;
        }
        return {
          ok: true,
          state: 'waiting_async_task',
          waitingAsyncTask: true,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature,
          lastStepType: stepInfo.lastStepType || undefined
        };
      }
      const effectiveSelfBgTaskCount = Math.max(selfMeta.backgroundTaskCount, headBgTaskCount);
      if (
        stepInfo.inspected &&
        (stepInfo.isTerminalPlannerDone || stepInfo.isTerminalBackgroundWaitEligible) &&
        (effectiveSelfBgTaskCount > 0 || stepInfo.isScheduledWaitIdle) &&
        !fleet.deadlockedParentIds?.has(selfLower)
      ) {
        return {
          ok: true,
          state: 'waiting_background_task',
          parkedBackgroundTask: true,
          unresponsive: false,
          rpcResponsive: true,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature,
          lastStepType: stepInfo.lastStepType || undefined
        };
      }
      const confirmedOtherStalled = [];
      let otherTimeoutCount = 0;
      if (fleet.fleetStalledCount >= 2) {
        const otherCandidates = [];
        const seenOther = new Set([selfLower]);
        for (const fCid of fleet.fleetStalledCascadeIds) {
          const k = String(fCid || '')
            .trim()
            .toLowerCase();
          if (k && !seenOther.has(k)) {
            seenOther.add(k);
            otherCandidates.push({
              cascadeId: fCid,
              lastStepCount: null,
              lastStepSignature: '',
              stalledMs: null
            });
            if (otherCandidates.length >= 2) break;
          }
        }
        const otherResults = await Promise.all(
          otherCandidates.map((cand) =>
            verifyCandidateState(callRpcFn, cand, {
              safeOrigin,
              nowMs,
              probeTimeoutMs,
              getBudgetTimeout,
              getLazySnap,
              fleet,
              stalledMsFallback: stalledMs,
              streamConfirmGapMs,
              isCustomRpc
            })
          )
        );
        for (const vr of otherResults) {
          if (vr.outcome === 'stalled') {
            const sibReqMs = vr.isGeneratingPlanner
              ? generatingCeilingMs
              : vr.isSubagent
                ? generatingCeilingMs
                : fleetThresholdMs;
            if (vr.stalledMs >= sibReqMs) {
              confirmedOtherStalled.push(vr.cascadeId);
            }
          } else if (vr.outcome === 'rpc_timeout') {
            otherTimeoutCount += 1;
          }
        }
      }
      if (otherTimeoutCount >= 2) {
        return emitTrajectoryTimeoutUnresponsive('Multiple sibling trajectory probes timed out');
      }
      const isFleetScope = confirmedOtherStalled.length >= 1;
      const effFgWaitMs = (!hasExplicitModelWaitOpt && stepInfo.isHeavyStep)
        ? Math.max(modelWaitThresholdMs, LS_WATCHDOG_HEAVY_MODEL_WAIT_MS)
        : modelWaitThresholdMs;
      const requiredStallThresholdMs = stepInfo.isCheckpointFailed
        ? silentThresholdMs
        : stepInfo.isRunningCheckpoint
          ? checkpointStallThresholdMs
          : stepInfo.isGeneratingPlanner
            ? generatingCeilingMs
            : !isFleetScope && stepInfo.isCleanModelWait
              ? effFgWaitMs
              : silentThresholdMs;
      if (effectiveStalledMs < requiredStallThresholdMs) {
        return {
          ok: true,
          state: 'healthy',
          waitingModelTtft: true,
          requiredThresholdMs: requiredStallThresholdMs,
          unresponsive: false,
          rpcResponsive: true,
          childCount,
          transientCommandChildCount: childInfo.transientCommandChildCount,
          infraChildCount: childInfo.infraChildCount,
          hookChildCount: childInfo.hookChildCount,
          stalledMs: effectiveStalledMs,
          trajectoryStatus: trajStatus,
          numTotalSteps,
          observedStepSignature,
          lastStepType: stepInfo.lastStepType || undefined
        };
      }
      const stalledByLower = new Map();
      stalledByLower.set(selfLower, cascadeId);
      for (const fCid of confirmedOtherStalled) {
        const k = String(fCid || '')
          .trim()
          .toLowerCase();
        if (k && !stalledByLower.has(k)) stalledByLower.set(k, fCid);
      }
      const stalledCascadeIds = Array.from(stalledByLower.values());
      const scope = isFleetScope ? 'multi_session_fleet' : 'single_session';
      const stalledCount = scope === 'multi_session_fleet' ? stalledCascadeIds.length : 1;
      const excerptDetail =
        childInfo.hookChildCount > 0
          ? `Turn stalled for ${Math.round(effectiveStalledMs / 1000)}s (${childInfo.hookChildCount} hook proc(s), 0 active commands)`
          : `Turn stalled for ${Math.round(effectiveStalledMs / 1000)}s with 0 active command processes (${childInfo.infraChildCount} infra ignored)`;
      let emittedAlert = null;
      if (options.emitAlert !== false) {
        const emittedKind =
          scope === 'multi_session_fleet' && stalledCount >= 2
            ? 'fleet_sessions_stalled'
            : 'silent_turn_stalled';
        emittedAlert = emitVerifiedLsHealthAlert(
          options.wc || null,
          {
            kind: emittedKind,
            matchedPattern: stepInfo.isRunningCheckpoint || stepInfo.isCheckpointFailed
              ? 'compact_checkpoint_stalled'
              : scope === 'multi_session_fleet'
                ? 'silent_turn_stalled_multi_session_fleet'
                : 'silent_turn_stalled_no_child_no_progress',
            excerpt: excerptDetail,
            cascadeId,
            baselineStepCount: numTotalSteps,
            baselineStepSig: observedStepSignature,
            stalledMs: effectiveStalledMs,
            scope,
            stalledCount,
            stalledCascadeIds,
            lastStepType: stepInfo.lastStepType || undefined,
            hookChildCount: childInfo.hookChildCount
          },
          buildAlertOptions()
        );
      }
      return {
        ok: true,
        state: 'silent_turn_stalled',
        waitingModelTtft: false,
        unresponsive: false,
        stalled: true,
        rpcResponsive: true,
        childCount,
        transientCommandChildCount: childInfo.transientCommandChildCount,
        infraChildCount: childInfo.infraChildCount,
        hookChildCount: childInfo.hookChildCount,
        stalledMs: effectiveStalledMs,
        scope,
        ...buildMainEmitMeta(emittedAlert),
        stalledCount,
        stalledCascadeIds,
        fleetRunningCount: fleet.fleetRunningCount,
        fleetStalledCount: fleet.fleetStalledCount,
        trajectoryStatus: trajStatus,
        numTotalSteps,
        lastStepType: stepInfo.lastStepType || undefined
      };
    }

    return {
      ok: true,
      state: 'healthy',
      unresponsive: false,
      rpcResponsive: true,
      childCount,
      transientCommandChildCount: childInfo.transientCommandChildCount,
      infraChildCount: childInfo.infraChildCount,
      hookChildCount: childInfo.hookChildCount,
      stalledMs,
      trajectoryStatus: trajStatus,
      numTotalSteps,
      observedStepSignature,
      lastStepType: stepInfo.lastStepType || undefined
    };
  }

  async function checkLanguageServerHealthAndSilentHang(origin, payload = {}, options = {}) {
    const safeOrigin = normalizeLoopbackOrigin(origin);
    if (!safeOrigin) {
      return { ok: false, state: 'invalid_origin', unresponsive: false };
    }
    const bypassCoalesce =
      options.bypassProbeCache === true ||
      String(payload?.probeMode || '').toLowerCase() === 'recovery_ping' ||
      ((typeof options._callRpc === 'function' || typeof options._captureSnapshot === 'function') &&
        options.allowProbeCache !== true);
    if (bypassCoalesce) {
      return runCheckInternal(safeOrigin, payload, options);
    }
    const modeKey = String(payload?.probeMode || 'active').toLowerCase();
    let scopeKey = '';
    if (modeKey === 'fleet_stalled') {
      const rawCands = Array.isArray(payload?.candidates) ? payload.candidates.slice(0, 4) : [];
      scopeKey = rawCands
        .map((c) => (typeof c === 'string' ? c.trim() : String(c?.cascadeId || '').trim()).toLowerCase())
        .filter((id) => UUID_RE.test(id))
        .sort()
        .join(',');
    } else {
      const rawCid = String(payload?.cascadeId || '').trim();
      scopeKey = UUID_RE.test(rawCid) ? rawCid.toLowerCase() : '';
    }
    const sfKey = `${safeOrigin}|${modeKey}|${scopeKey}`;
    const cached = _probeResultCache.get(sfKey);
    if (cached && Date.now() - cached.atMs < LS_WATCHDOG_PROBE_CACHE_TTL_MS) {
      return cached.value;
    }
    const inflight = _probeSingleFlight.get(sfKey);
    if (inflight) {
      return inflight;
    }
    const p = runCheckInternal(safeOrigin, payload, options)
      .then((res) => {
        if (res && res.ok !== false) {
          _probeResultCache.set(sfKey, { atMs: Date.now(), value: res });
          if (_probeResultCache.size > 32) {
            const oldest = _probeResultCache.keys().next().value;
            if (oldest !== undefined) _probeResultCache.delete(oldest);
          }
        }
        return res;
      })
      .finally(() => {
        if (_probeSingleFlight.get(sfKey) === p) {
          _probeSingleFlight.delete(sfKey);
        }
      });
    _probeSingleFlight.set(sfKey, p);
    return p;
  }

  return { checkLanguageServerHealthAndSilentHang };
}

module.exports = {
  LS_WATCHDOG_SNAPSHOT_TIMEOUT_MS,
  LS_WATCHDOG_MAX_SNAPSHOT_PROCS,
  LS_WATCHDOG_SILENT_STALL_DEFAULT_MS,
  LS_WATCHDOG_MODEL_WAIT_DEFAULT_MS,
  LS_WATCHDOG_GENERATING_CEILING_DEFAULT_MS,
  LS_WATCHDOG_CHECKPOINT_STALL_DEFAULT_MS,
  LS_WATCHDOG_COMPACT_USER_INPUT_GRACE_MS,
  LS_WATCHDOG_SUBAGENT_START_MIN_MS,
  LS_WATCHDOG_SUBAGENT_START_COLD_MS,
  LS_WATCHDOG_SUBAGENT_START_MAX_AGE_MS,
  LS_WATCHDOG_PRE_SPAWN_MIN_MS,
  LS_WATCHDOG_FLEET_STALL_DEFAULT_MS,
  LS_WATCHDOG_SEND_SLA_DEFAULT_MS,
  LS_WATCHDOG_TRAJECTORY_LOAD_DEFAULT_MS,
  LS_WATCHDOG_PROBE_BUDGET_DEFAULT_MS,
  resetWatchdogProbeCachesForTest,
  isWatchdogAsyncWaitToolName,
  matchLanguageServerFreezeConsoleMessage,
  parsePosixEtimeToSec,
  classifyLanguageServerChildProcess,
  classifyLanguageServerProcessTree,
  captureLanguageServerProcessTreeSnapshotAsync,
  classifyCascadeStepForWatchdog,
  inspectCascadeTailStepForWatchdog,
  extractTrajectoryHierarchyMeta,
  isTrajectorySummaryWaitingOnAsyncChildren,
  summarizeFleetTrajectoriesForWatchdog,
  resolveEffectiveCommandChildCount,
  createWatchdogProbeRunner
};
