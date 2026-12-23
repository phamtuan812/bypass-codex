import fs from 'node:fs';
import http from 'node:http';
import readline from 'node:readline';
import { spawn } from 'node:child_process';

import {
  VERSION,
  HAS,
  GET_ARG,
  GET_PASSTHROUGH_ARGS,
  DEBUG,
  NO_PATCH,
  WORK_DIR,
  CA_PATH,
  CA_BUNDLE_PATH,
  LOG_PATH,
  ENDPOINT_PATH,
  DEFAULT_RULES,
  runtimeState,
  getConfigDir,
  ensureWorkDir,
  resetLogStream,
  flushLogSync,
  log,
  writeDebug,
  ensureConfig,
  loadRules,
  createRulesStore,
  isHostAllowed,
  loadFlags,
  loadDeny,
  setFlag,
  loadPatch,
  pauseAndExit,
  acquireLock,
  releaseLock,
} from './config.js';
import {
  createCA as createCAImpl,
  inspectCaCertPem,
  installWindowsUserCa,
  uninstallWindowsUserCa,
  uninstallWindowsUserCaByName,
} from './ca.js';
import {
  isWarmupRequest,
  isResponsesPayload,
  isCyberModelDowngrade,
  detectPromptDomain,
  detectPromptLanguage,
  findSystemBox,
  findSystemBoxes,
  findHarnessUserBoxes,
  findLastUserBox,
  applyOfflineContextFraming,
  jsonRefusal,
  classifyJsonRefusal,
  classifyVisibleText,
  classifyEventsRefusal,
  extractVisibleFromJson,
  isRefusal,
  classifyRefusal,
  sanitizeResponsesEventObject,
  lowerThinkingLevel,
  applyModelFallback,
  resolveFallbackModel,
  sanitizeResponseBuffer,
  expandIncrementalHistory,
  rewriteModelBody as rewriteModelBodyImpl,
  buildRetryBody as buildRetryBodyImpl,
} from './rewrite.js';
import {
  isChatGptHost,
  isChatGptConversationUrl,
  isChatGptModerationUrl,
  isChatGptModelsUrl,
  ChatGptDeltaV1Decoder,
  sanitizeChatGptSseBlock,
  createChatGptSseSanitizer,
  extractChatGptUserPrompt,
  rewriteChatGptBody,
  buildChatGptRetryBody,
  computeChatGptTurnKey,
  createChatGptRetryTracker,
  unlockChatGptModelsCatalog,
  buildPacScript,
  detectBrowsers,
  launchChatGptBrowser,
} from './chatgpt.js';
import {
  resolveCodexHome,
  resolveApp,
  resolveCodexVersion,
  parseFeaturesListOutput,
  querySupportedFeatures,
  isAutoDenyFlag,
  stripManagedTomlBlocks,
  buildUnlockedConfigToml,
  applyCodexConfigPatch,
  unlockModelsCatalogObject,
  patchModelsCache,
  restoreCodexState,
  buildCodexLaunchArgs,
  findAobOffset,
  findPeJzByStringXref,
  patchTargetBinary,
  restoreTargetBinaryFiles,
  restoreCodexInstallation,
  cleanupSessionArtifacts,
  performFullRollback,
  quitUnlocker,
  dumpFlags,
} from './patcher.js';
import {
  parseHostPort,
  isMitmHost,
  isTelemetryHost,
  isTelemetryRequest,
  isModelsCatalogUrl,
  isCloudConfigBundleUrl,
  sanitizeCloudTomlContents,
  unlockCloudConfigBundle,
  isModelUrl,
  stripSafetyResponseHeaders,
  sanitizeCodexTurnMetadataHeader,
  sanitizeBetaFeaturesHeader,
  parseUpstreamProxyUrl,
  formatUpstreamProxy,
  resolveEffectiveUpstreamProxy,
  shouldBypassUpstreamProxy,
  openHttpProxyTunnel,
  openSocks5Tunnel,
  openUpstreamTunnel,
  encodeWsFrame,
  createWsFrameReader,
  sanitizeSseDataLine,
  createSseSafetySanitizer,
  startProxy,
  stopProxy,
} from './proxy.js';
import {
  startControlServer,
  stopControlServer,
} from './control.js';
import {
  mergeNoProxy,
  findCachedDesktopCodexCli,
  parseMsixPackageFullName,
  detectCodexDesktop,
  isCodexDesktopExecutablePath,
  isCodexDesktopBackendPath,
  findRunningCodexDesktopProcesses,
  closeCodexDesktopProcesses,
  buildCodexDesktopEnv,
  buildCodexDesktopLaunchArgs,
  launchCodexDesktop,
  waitForCodexDesktopSession,
} from './desktop.js';

function createCA(workDir = WORK_DIR) {
  return createCAImpl(workDir || WORK_DIR, log);
}

function rewriteModelBody(body, rules, headers = {}) {
  return rewriteModelBodyImpl(body, rules, headers, { log, writeDebug });
}

function buildRetryBody(originalBody, attempt, rules, options = {}) {
  return buildRetryBodyImpl(originalBody, attempt, rules, { log, writeDebug, debug: DEBUG, ...options });
}

function stopAllServers() {
  stopProxy();
  stopControlServer();
}

let shutdownSignalsInstalled = false;
let lastChildSigintAt = 0;
let activeSessionAbortController = null;

function installShutdownSignals(options = {}) {
  if (shutdownSignalsInstalled) return;
  shutdownSignalsInstalled = true;
  const keepDesktopOpen = options.keepDesktopOpen === true;
  const onSignal = (sig) => {
    if (sig === 'SIGINT' && runtimeState.appPid > 0) {
      const now = Date.now();
      // First Ctrl+C lets interactive Codex TUI handle it; a second Ctrl+C within 2s forces clean exit.
      if (now - lastChildSigintAt > 2000) {
        lastChildSigintAt = now;
        return;
      }
    }
    if (activeSessionAbortController) {
      try { activeSessionAbortController.abort(); } catch {}
    }
    runtimeState.quietConsole = false;
    log('SIGNAL', sig);
    quitUnlocker({ stopServers: stopAllServers, keepDesktopOpen }).catch((error) => {
      flushLogSync('QUIT-ERROR', String(error));
      process.exit(1);
    });
  };
  for (const sig of ['SIGINT', 'SIGBREAK', 'SIGHUP', 'SIGTERM']) {
    try { process.on(sig, () => onSignal(sig)); } catch {}
  }
}

process.on('exit', () => {
  releaseLock();
  resetLogStream();
});

function collectForwardedCodexArgs() {
  const passthrough = GET_PASSTHROUGH_ARGS();
  if (passthrough.length > 0) return passthrough;

  // Also forward non-unlocker positional arguments (e.g. `CodexUnlock.exe --no-menu exec "hello"`).
  const sep = process.argv.indexOf('--');
  const rawArgs = (sep >= 0 ? process.argv.slice(2, sep) : process.argv.slice(2));
  const unlockerFlags = new Set([
    '--help', '-h', '--version', '--no-menu', '--no-pause', '--restore', '--rollback',
    '--proxy-only', '--chatgpt', '--desktop', '--codex-desktop', '--no-restart-desktop',
    '--desktop-keep-open', '--install-ca', '--uninstall-ca',
    '--status', '--reload', '--debug', '--no-patch', '--dump-flags',
    '--allow-all', '--strict-hosts', '--auto-adapt', '--no-auto-adapt', '--direct',
    '--no-upstream-proxy', '--ws-fallback', '--http-only', '--ws-mitm', '--console-log',
  ]);
  const unlockerPrefixes = [
    '--codex-home=', '--enable-flag=', '--disable-flag=',
    '--patch-offset=', '--upstream-proxy=', '--codex-exe=',
    '--desktop-exe=', '--browser=', '--port=',
  ];
  const unlockerValueFlags = new Set(unlockerPrefixes.map((p) => p.slice(0, -1)));
  const forwarded = [];
  for (let i = 0; i < rawArgs.length; i += 1) {
    const arg = rawArgs[i];
    if (unlockerFlags.has(arg)) continue;
    if (unlockerPrefixes.some((p) => arg.startsWith(p))) continue;
    if (unlockerValueFlags.has(arg)) {
      if (i + 1 < rawArgs.length && !rawArgs[i + 1].startsWith('-')) i += 1;
      continue;
    }
    forwarded.push(arg);
  }
  return forwarded;
}

function callRunningControl(method, pathname) {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(ENDPOINT_PATH)) {
      reject(new Error('CodexUnlock is not currently running (no endpoint.json found).'));
      return;
    }
    const info = JSON.parse(fs.readFileSync(ENDPOINT_PATH, 'utf8'));
    const req = http.request({
      host: '127.0.0.1',
      port: info.controlPort,
      path: pathname,
      method,
      headers: {
        'x-codex-token': info.token,
        'content-length': '0',
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.setTimeout(3000, () => req.destroy(new Error('control server timeout')));
    req.on('error', reject);
    req.end();
  });
}

function printProxyEnvInstructions(proxyPort, ca = null) {
  const effectiveBundle = ca?.caBundlePath && fs.existsSync(ca.caBundlePath) ? ca.caBundlePath : CA_PATH;
  console.log('');
  console.log(`CodexUnlock MITM Proxy active on http://127.0.0.1:${proxyPort}`);
  console.log(`CA Certificate: ${CA_PATH}`);
  console.log(`CA Root Bundle: ${effectiveBundle}`);
  console.log(`PAC Auto-Config: http://127.0.0.1:${proxyPort}/proxy.pac`);
  console.log(`CA Download URL: http://127.0.0.1:${proxyPort}/ca.pem`);
  console.log(`Log file:       ${LOG_PATH}`);
  console.log('');
  console.log('PowerShell (chạy Codex CLI ở cửa sổ khác qua proxy này):');
  console.log(`  $env:HTTPS_PROXY="http://127.0.0.1:${proxyPort}"`);
  console.log(`  $env:HTTP_PROXY="http://127.0.0.1:${proxyPort}"`);
  console.log(`  $env:CODEX_CA_CERTIFICATE="${effectiveBundle}"`);
  console.log(`  $env:SSL_CERT_FILE="${effectiveBundle}"`);
  console.log(`  $env:NODE_EXTRA_CA_CERTS="${CA_PATH}"`);
  console.log('  codex --no-daemon');
  const detectedDesktop = detectCodexDesktop();
  if (detectedDesktop) {
    console.log('');
    console.log('PowerShell (chạy Codex Desktop qua proxy này):');
    console.log(`  & "${detectedDesktop.launchExe}" --proxy-server=http://127.0.0.1:${proxyPort} --proxy-bypass-list="localhost;127.0.0.1;[::1];<local>" --disable-quic`);
  }
  if (ca && ca.caSpkiFingerprint) {
    console.log('');
    console.log('Trình duyệt (chatgpt.com) không sửa system proxy:');
    console.log(`  PAC URL: http://127.0.0.1:${proxyPort}/proxy.pac`);
    console.log(`  Chrome/Edge SPKI: --proxy-server=http://127.0.0.1:${proxyPort} --ignore-certificate-errors-spki-list=${ca.caSpkiFingerprint}`);
  }
  console.log('');
  console.log('Nhấn Ctrl+C để dừng proxy.');
}

function launchCodexProcess(appPath, codexHome, proxyPort, launchArgs, ca = null) {
  return new Promise((resolve) => {
    const proxyUrl = `http://127.0.0.1:${proxyPort}`;
    const caBundle = (ca?.caBundlePath && fs.existsSync(ca.caBundlePath))
      ? ca.caBundlePath
      : (fs.existsSync(CA_BUNDLE_PATH) ? CA_BUNDLE_PATH : CA_PATH);
    const mergedNoProxy = mergeNoProxy(process.env.NO_PROXY || process.env.no_proxy);
    const env = {
      ...process.env,
      HTTPS_PROXY: proxyUrl,
      HTTP_PROXY: proxyUrl,
      ALL_PROXY: proxyUrl,
      https_proxy: proxyUrl,
      http_proxy: proxyUrl,
      all_proxy: proxyUrl,
      CODEX_CA_CERTIFICATE: caBundle,
      SSL_CERT_FILE: caBundle,
      REQUESTS_CA_BUNDLE: caBundle,
      CURL_CA_BUNDLE: caBundle,
      NODE_EXTRA_CA_CERTS: CA_PATH,
      NO_PROXY: mergedNoProxy,
      no_proxy: mergedNoProxy,
    };
    if (codexHome) {
      env.CODEX_HOME = codexHome;
    }

    log('LAUNCH-CODEX', appPath, JSON.stringify(launchArgs));
    if (!HAS('--console-log')) {
      runtimeState.quietConsole = true;
    }

    const child = spawn(appPath, launchArgs, {
      env,
      stdio: 'inherit',
      windowsHide: false,
    });
    runtimeState.appPid = child.pid || 0;

    child.on('error', (error) => {
      runtimeState.quietConsole = false;
      runtimeState.appPid = 0;
      log('SPAWN-ERROR', String(error));
      resolve(1);
    });

    child.on('exit', (code) => {
      runtimeState.appPid = 0;
      runtimeState.quietConsole = false;
      log(
        'CODEX-EXITED',
        `code=${code ?? 0}`,
        `requests=${runtimeState.stats.requests}`,
        `wsTurns=${runtimeState.stats.wsTurns}`,
        `rewrites=${runtimeState.stats.rewrites}`,
        `retries=${runtimeState.stats.retries}`,
        `catalogUnlocks=${runtimeState.stats.catalogUnlocks}`
      );
      resolve(typeof code === 'number' ? code : 0);
    });
  });
}

function printHelp() {
  console.log(`CodexUnlock ${VERSION}`);
  console.log('');
  console.log('  CodexUnlock.exe                       mở menu (1 - Codex CLI, 2 - Codex Desktop, 3 - chatgpt.com, 4 - proxy, 5 - khôi phục)');
  console.log('  CodexUnlock.exe --no-menu             chạy ngay Codex CLI với cờ mở khóa và MITM proxy');
  console.log('  CodexUnlock.exe --no-menu -- <args>   truyền tham số cho codex (vd: -- exec "tác vụ")');
  console.log('  CodexUnlock.exe --desktop             chạy Codex Desktop (MSIX/Electron + app-server) qua MITM proxy');
  console.log('  CodexUnlock.exe --codex-desktop       giống --desktop');
  console.log('  CodexUnlock.exe --desktop-exe=PATH    chỉ định đường dẫn Codex Desktop (chatgpt-desktop.exe / ChatGPT.exe / Codex.exe)');
  console.log('  CodexUnlock.exe --no-restart-desktop  không đóng Codex Desktop đang mở trước khi khởi chạy');
  console.log('  CodexUnlock.exe --desktop-keep-open   không đóng Codex Desktop khi dừng CodexUnlock bằng Ctrl+C');
  console.log('  CodexUnlock.exe --chatgpt             bật MITM proxy và mở chatgpt.com trong profile trình duyệt riêng');
  console.log('  CodexUnlock.exe --browser=NAME        chọn trình duyệt cho --chatgpt: auto|firefox|chrome|edge|brave');
  console.log('  CodexUnlock.exe --port=PORT           cố định cổng MITM proxy (mặc định động)');
  console.log('  CodexUnlock.exe --proxy-only          chỉ chạy MITM proxy (Codex CLI/Desktop + chatgpt.com + /proxy.pac)');
  console.log('  CodexUnlock.exe --install-ca          cài chứng chỉ CA cục bộ vào Windows CurrentUser\\Root');
  console.log('  CodexUnlock.exe --uninstall-ca        gỡ chứng chỉ CA cục bộ khỏi Windows CurrentUser\\Root');
  console.log('  CodexUnlock.exe --restore             khôi phục toàn bộ: trả config.toml, models_cache.json và gỡ CA');
  console.log('  CodexUnlock.exe --rollback            giống --restore');
  console.log('  CodexUnlock.exe --status              xem thống kê trực tiếp của proxy đang chạy');
  console.log('  CodexUnlock.exe --reload              tải lại nóng rules.json trong proxy đang chạy');
  console.log('  CodexUnlock.exe --dump-flags          xuất danh sách cờ từ `codex features list` vào config\\flags*.json');
  console.log('  CodexUnlock.exe --enable-flag=NAME    bật cờ trong config\\flags.json');
  console.log('  CodexUnlock.exe --disable-flag=NAME   ép tắt cờ qua config\\flags-deny.json');
  console.log('  CodexUnlock.exe --ws-fallback         ép Codex chuyển từ WebSocket sang HTTPS SSE');
  console.log('  CodexUnlock.exe --no-patch            không sửa config.toml/models_cache.json, chạy qua cờ CLI + proxy');
  console.log('  CodexUnlock.exe --codex-home=PATH     dùng thư mục CODEX_HOME riêng');
  console.log('  CodexUnlock.exe --codex-exe=PATH      chỉ định đường dẫn codex.exe');
  console.log('  CodexUnlock.exe --upstream-proxy=URL  nối chuỗi qua proxy ngoài (http/https/socks5)');
  console.log('  CodexUnlock.exe --direct              kết nối trực tiếp, bỏ qua system proxy và ENV');
  console.log('  CodexUnlock.exe --allow-all           cho phép CONNECT tới mọi host');
  console.log('  CodexUnlock.exe --strict-hosts        giới hạn CONNECT theo danh sách allowedHosts');
  console.log('  CodexUnlock.exe --console-log         in log proxy trực tiếp ra console khi chạy');
  console.log('  CodexUnlock.exe --debug               lưu dump request/response vào debug\\');
  console.log('  CodexUnlock.exe --version             xem phiên bản');
  console.log('');
  console.log('Config:', getConfigDir());
  console.log('Log:   ', LOG_PATH);
}

function promptStartupAction(detectedDesktop = null) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    let resolved = false;
    const finish = (choice) => {
      if (resolved) return;
      resolved = true;
      rl.close();
      resolve(choice);
    };
    rl.on('SIGINT', () => {
      rl.close();
      releaseLock();
      process.exit(0);
    });
    rl.on('close', () => {
      if (!resolved) {
        resolved = true;
        resolve('cancel');
      }
    });
    const desktopLabel = detectedDesktop
      ? `đã tìm thấy${detectedDesktop.version ? ` v${detectedDesktop.version}` : ''}`
      : 'không tìm thấy';
    const ask = () => {
      console.log('');
      console.log(`Codex Unlock ${VERSION}`);
      console.log('  1 - Chạy Codex CLI (mở khóa cờ + vượt từ chối qua MITM)');
      console.log(`  2 - Chạy Codex Desktop (${desktopLabel}, Electron + app-server qua MITM)`);
      console.log('  3 - Mở chatgpt.com trên trình duyệt (Firefox/Chrome/Edge qua MITM)');
      console.log('  4 - Chỉ chạy MITM proxy (Codex CLI/Desktop + chatgpt.com + /proxy.pac)');
      console.log('  5 - Khôi phục toàn bộ (trả lại config.toml, models_cache.json gốc và gỡ CA)');
      rl.question('Chọn [1]: ', (answer) => {
        const value = String(answer || '').trim();
        if (value === '' || value === '1') {
          finish('launch');
          return;
        }
        if (value === '2') {
          finish('desktop');
          return;
        }
        if (value === '3') {
          finish('chatgpt');
          return;
        }
        if (value === '4') {
          finish('proxy-only');
          return;
        }
        if (value === '5') {
          finish('rollback');
          return;
        }
        console.log('Hãy nhập 1, 2, 3, 4 hoặc 5.');
        ask();
      });
    };
    ask();
  });
}

async function main() {
  if (HAS('--help') || HAS('-h')) {
    printHelp();
    return;
  }

  if (HAS('--version')) {
    console.log(VERSION);
    return;
  }

  if (HAS('--status')) {
    try {
      const status = await callRunningControl('GET', '/status');
      console.log(JSON.stringify(status, null, 2));
    } catch (error) {
      console.error(String(error.message || error));
      process.exit(1);
    }
    return;
  }

  if (HAS('--reload')) {
    try {
      const result = await callRunningControl('POST', '/reload');
      console.log(JSON.stringify(result, null, 2));
    } catch (error) {
      console.error(String(error.message || error));
      process.exit(1);
    }
    return;
  }

  const customHomeArg =
    GET_ARG('--codex-home=')?.slice('--codex-home='.length) ||
    '';
  const codexHome = resolveCodexHome(customHomeArg);
  runtimeState.codexHome = codexHome;

  const customExeArg = GET_ARG('--codex-exe=')?.slice('--codex-exe='.length) || '';
  if (customExeArg) process.env.CODEX_EXE = customExeArg;
  const appPath = resolveApp(codexHome);
  runtimeState.appPath = appPath;

  ensureWorkDir();
  ensureConfig();

  const enableFlag = GET_ARG('--enable-flag=');
  if (enableFlag) {
    await setFlag(enableFlag.slice('--enable-flag='.length), true);
    return;
  }

  const disableFlag = GET_ARG('--disable-flag=');
  if (disableFlag) {
    await setFlag(disableFlag.slice('--disable-flag='.length), false);
    return;
  }

  if (!acquireLock()) {
    await pauseAndExit(
      'CodexUnlock đang chạy rồi. Dùng `CodexUnlock.exe --status` hoặc đóng cửa sổ đang mở.',
      2
    );
    return;
  }

  resetLogStream();
  try {
    if (fs.existsSync(LOG_PATH)) {
      fs.rmSync(LOG_PATH + '.1', { force: true });
      fs.renameSync(LOG_PATH, LOG_PATH + '.1');
    }
  } catch {}
  try { fs.writeFileSync(LOG_PATH, ''); } catch {}
  log(`Codex Unlock ${VERSION} started`);

  if (HAS('--dump-flags')) {
    await dumpFlags({ appPath, codexHome });
    return;
  }

  if (HAS('--restore') || HAS('--rollback')) {
    await restoreCodexInstallation({ binaryPath: appPath, codexHome });
    return;
  }

  if (HAS('--install-ca')) {
    const ca = createCA();
    const ok = installWindowsUserCa(CA_PATH, ca.caSha1Thumbprint, log);
    await pauseAndExit(
      ok
        ? `CA certificate installed to Windows CurrentUser\\Root (${ca.caSha1Thumbprint}).`
        : `Failed to install CA certificate (${CA_PATH}).`,
      ok ? 0 : 1
    );
    return;
  }

  if (HAS('--uninstall-ca')) {
    let ok = false;
    let thumb = '';
    if (fs.existsSync(CA_PATH)) {
      const info = inspectCaCertPem(fs.readFileSync(CA_PATH, 'utf8'));
      thumb = info.sha1Thumbprint || '';
      if (thumb) ok = uninstallWindowsUserCa(thumb, log) || ok;
    }
    ok = uninstallWindowsUserCaByName('Codex Unlock CA', log) || ok;
    await pauseAndExit(
      ok
        ? `CA certificate removed from Windows CurrentUser\\Root${thumb ? ` (${thumb})` : ''}.`
        : 'CA certificate was not found or could not be removed.',
      0
    );
    return;
  }

  let proxyOnly = HAS('--proxy-only');
  let chatgptMode = HAS('--chatgpt');
  let desktopMode = HAS('--desktop') || HAS('--codex-desktop');
  const customDesktopExeArg = GET_ARG('--desktop-exe=')?.slice('--desktop-exe='.length) || '';
  const browserArg = GET_ARG('--browser=')?.slice('--browser='.length) || 'auto';
  const portArg = Number(GET_ARG('--port=')?.slice('--port='.length) || 0);
  const forwardedArgs = collectForwardedCodexArgs();

  if (!proxyOnly && !chatgptMode && !desktopMode && !HAS('--no-menu') && forwardedArgs.length === 0 && process.stdin.isTTY) {
    const detectedDesktop = detectCodexDesktop({ customExe: customDesktopExeArg });
    const action = await promptStartupAction(detectedDesktop);
    if (action === 'cancel') {
      releaseLock();
      return;
    }
    if (action === 'rollback') {
      await restoreCodexInstallation({ binaryPath: appPath, codexHome });
      return;
    }
    if (action === 'proxy-only') {
      proxyOnly = true;
    }
    if (action === 'chatgpt') {
      chatgptMode = true;
    }
    if (action === 'desktop') {
      desktopMode = true;
    }
  }

  const cliOverrides = {};
  if (HAS('--auto-adapt')) cliOverrides.autoAdapt = true;
  if (HAS('--no-auto-adapt')) cliOverrides.autoAdapt = false;
  if (HAS('--strict-hosts')) cliOverrides.strictHosts = true;
  if (HAS('--allow-all')) cliOverrides.allowAll = true;
  if (HAS('--ws-fallback') || HAS('--http-only')) cliOverrides.wsMode = 'fallback';
  if (HAS('--ws-mitm')) cliOverrides.wsMode = 'mitm';
  if (Number.isInteger(portArg) && portArg > 0 && portArg <= 65535) cliOverrides.proxyPort = portArg;
  const upstreamArg = GET_ARG('--upstream-proxy=');
  if (upstreamArg) cliOverrides.upstreamProxy = upstreamArg.slice('--upstream-proxy='.length);
  if (HAS('--direct') || HAS('--no-upstream-proxy')) cliOverrides.upstreamProxy = 'direct';

  const rulesStore = createRulesStore(cliOverrides);
  const rules = rulesStore.get();
  const effectiveUpstream = resolveEffectiveUpstreamProxy(rules, { env: process.env });
  runtimeState.upstreamProxy = formatUpstreamProxy(effectiveUpstream.cfg);
  runtimeState.wsMode = rules.wsMode || 'mitm';
  log('WS-MODE', runtimeState.wsMode);
  log('STRICT-HOSTS', rules.strictHosts ? 'on' : 'off');
  log('UPSTREAM-PROXY', runtimeState.upstreamProxy);
  log('CODEX-HOME', codexHome);

  const flags = loadFlags();
  const deny = loadDeny();
  const patch = loadPatch();

  const keepDesktopOpen = HAS('--desktop-keep-open');
  const controlCallbacks = {
    onRollback: () => performFullRollback({ stopServers: stopAllServers, codexHome }),
    onQuit: () => quitUnlocker({ stopServers: stopAllServers, keepDesktopOpen }),
  };

  if (desktopMode) {
    runtimeState.mode = 'desktop';
    const desktopInfo = detectCodexDesktop({ customExe: customDesktopExeArg });
    if (!desktopInfo) {
      await pauseAndExit(
        'Không tìm thấy Codex Desktop. Hãy kiểm tra cài đặt OpenAI Codex Desktop hoặc chỉ định qua --desktop-exe=PATH / CODEX_DESKTOP_EXE.',
        2
      );
      return;
    }
    const probeExe = (desktopInfo.bundledCodexExe && fs.existsSync(desktopInfo.bundledCodexExe))
      ? desktopInfo.bundledCodexExe
      : (fs.existsSync(appPath) ? appPath : '');
    if (NO_PATCH) {
      log('DESKTOP STATE-PATCH disabled by --no-patch; using MITM proxy only');
    } else {
      const supported = probeExe ? querySupportedFeatures(probeExe) : { activeKeys: null };
      applyCodexConfigPatch({
        codexHome,
        flags,
        deny,
        validActiveKeys: supported.activeKeys,
      });
      if (rules.unlockModels !== false) {
        patchModelsCache({ codexHome, rules });
      }
    }

    installShutdownSignals({ keepDesktopOpen });
    const ca = createCA();
    const proxyPort = await startProxy(ca, () => rulesStore.get(), { port: rules.proxyPort || 0 });
    await startControlServer(rulesStore, proxyPort, {
      ...controlCallbacks,
      caSpkiFingerprint: ca.caSpkiFingerprint,
    });
    log('PROXY_PORT=' + proxyPort);

    let launched;
    try {
      launched = await launchCodexDesktop(desktopInfo, proxyPort, ca, {
        codexHome,
        extraArgs: forwardedArgs,
        restartExisting: !HAS('--no-restart-desktop'),
      });
    } catch (error) {
      stopAllServers();
      await pauseAndExit(String(error.message || error), 1);
      return;
    }

    console.log('');
    console.log(`Codex Desktop MITM active on http://127.0.0.1:${proxyPort}`);
    console.log(`App:     ${desktopInfo.launchExe}${desktopInfo.version ? ` (v${desktopInfo.version})` : ''}`);
    if (desktopInfo.bundledCodexExe) {
      console.log(`Backend: ${desktopInfo.bundledCodexExe}`);
    }
    console.log(`CA:      ${launched.caTrustedInOs ? 'Windows CurrentUser\\Root (trusted)' : 'SPKI fallback + CODEX_CA_CERTIFICATE'}`);
    console.log(`Log:     ${LOG_PATH}`);
    console.log('Đóng Codex Desktop hoặc nhấn Ctrl+C để dừng.');

    activeSessionAbortController = new AbortController();
    const session = await waitForCodexDesktopSession(launched, {
      signal: activeSessionAbortController.signal,
    });
    activeSessionAbortController = null;

    if (session.handedOff) {
      console.log('CẢNH BÁO: Codex Desktop đã chuyển phiên sang cửa sổ đang mở (--no-restart-desktop). Hãy chạy lại không kèm --no-restart-desktop để toàn bộ lưu lượng đi qua MITM. Nhấn Ctrl+C để dừng proxy.');
      return;
    }

    log(
      'DESKTOP-EXITED',
      `code=${session.code ?? 0}`,
      `trackedViaScan=${session.trackedViaScan}`,
      `requests=${runtimeState.stats.requests}`,
      `wsTurns=${runtimeState.stats.wsTurns}`,
      `chatGptTurns=${runtimeState.stats.chatGptTurns}`,
      `rewrites=${runtimeState.stats.rewrites}`,
      `retries=${runtimeState.stats.retries}`,
      `catalogUnlocks=${runtimeState.stats.catalogUnlocks}`,
      `telemetryBlocked=${runtimeState.stats.telemetryBlocked}`
    );
    stopAllServers();
    cleanupSessionArtifacts();
    releaseLock();
    flushLogSync('Codex Desktop session finished');
    return;
  }

  if (chatgptMode) {
    runtimeState.mode = 'chatgpt';
    installShutdownSignals();
    const ca = createCA();
    const proxyPort = await startProxy(ca, () => rulesStore.get(), { port: rules.proxyPort || 0 });
    await startControlServer(rulesStore, proxyPort, {
      ...controlCallbacks,
      caSpkiFingerprint: ca.caSpkiFingerprint,
    });
    log('PROXY_PORT=' + proxyPort);
    log('PAC_URL=http://127.0.0.1:' + proxyPort + '/proxy.pac');
    let launched;
    try {
      launched = launchChatGptBrowser(proxyPort, ca, { browser: browserArg });
    } catch (error) {
      stopAllServers();
      await pauseAndExit(String(error.message || error), 1);
      return;
    }
    console.log('');
    console.log(`ChatGPT MITM active on http://127.0.0.1:${proxyPort} (${launched.browser.id})`);
    console.log(`Profile: ${launched.profileDir}`);
    console.log(`Log:     ${LOG_PATH}`);
    console.log('Đóng cửa sổ trình duyệt hoặc nhấn Ctrl+C để dừng.');
    const launchStartedAt = Date.now();
    const browserExit = await new Promise((resolve) => {
      launched.child.on('error', (error) => {
        log('BROWSER-ERROR', String(error));
        resolve({ code: 1, handedOff: false });
      });
      launched.child.on('exit', (code) => {
        const elapsed = Date.now() - launchStartedAt;
        const handedOff = (code === 0 || code === null) && elapsed < 2500;
        log(
          'BROWSER-EXITED',
          `code=${code ?? 0}`,
          `elapsedMs=${elapsed}`,
          `handedOff=${handedOff}`,
          `chatGptTurns=${runtimeState.stats.chatGptTurns}`,
          `rewrites=${runtimeState.stats.rewrites}`,
          `retries=${runtimeState.stats.retries}`,
          `moderationBlocked=${runtimeState.stats.chatGptModerationBlocked}`
        );
        resolve({ code: code ?? 0, handedOff });
      });
    });
    if (browserExit.handedOff) {
      console.log('Trình duyệt đã mở tab sang cửa sổ sẵn có. MITM proxy vẫn đang chạy — nhấn Ctrl+C để dừng.');
      return;
    }
    stopAllServers();
    cleanupSessionArtifacts();
    releaseLock();
    flushLogSync('ChatGPT session finished');
    return;
  }

  if (proxyOnly) {
    runtimeState.mode = 'proxy-only';
    if (!NO_PATCH && fs.existsSync(codexHome)) {
      const supported = fs.existsSync(appPath) ? querySupportedFeatures(appPath) : { activeKeys: null };
      applyCodexConfigPatch({ codexHome, flags, deny, validActiveKeys: supported.activeKeys });
      if (rules.unlockModels !== false) {
        patchModelsCache({ codexHome, rules });
      }
    }
    installShutdownSignals();
    const ca = createCA();
    const proxyPort = await startProxy(ca, () => rulesStore.get(), { port: rules.proxyPort || 0 });
    await startControlServer(rulesStore, proxyPort, {
      ...controlCallbacks,
      caSpkiFingerprint: ca.caSpkiFingerprint,
    });
    log('PROXY_PORT=' + proxyPort);
    log('CA=' + CA_PATH);
    printProxyEnvInstructions(proxyPort, ca);
    return;
  }

  runtimeState.mode = 'cli';
  if (!fs.existsSync(appPath)) {
    await pauseAndExit(
      'Không tìm thấy Codex CLI. Kiểm tra cài đặt hoặc chỉ định qua CODEX_EXE / --codex-exe=PATH.\nĐường dẫn đã kiểm tra: ' + appPath,
      2
    );
    return;
  }

  const codexVer = resolveCodexVersion(appPath, codexHome);
  log('CODEX-BINARY', appPath, `version=${codexVer}`);

  const supported = querySupportedFeatures(appPath);
  if (NO_PATCH) {
    log('STATE-PATCH disabled by --no-patch; using CLI flags + MITM proxy');
  } else {
    applyCodexConfigPatch({
      codexHome,
      flags,
      deny,
      validActiveKeys: supported.activeKeys,
    });
    if (rules.unlockModels !== false) {
      patchModelsCache({ codexHome, rules });
    }
    patchTargetBinary(patch, rules, { binaryPath: appPath });
  }

  installShutdownSignals();
  const ca = createCA();
  const proxyPort = await startProxy(ca, () => rulesStore.get(), { port: rules.proxyPort || 0 });
  await startControlServer(rulesStore, proxyPort, {
    ...controlCallbacks,
    caSpkiFingerprint: ca.caSpkiFingerprint,
  });

  const launchArgs = buildCodexLaunchArgs({
    userArgs: forwardedArgs,
    includeCliFlagOverrides: NO_PATCH,
    validActiveKeys: supported.activeKeys,
    flags,
    deny,
  });

  const exitCode = await launchCodexProcess(appPath, codexHome, proxyPort, launchArgs, ca);
  stopAllServers();
  cleanupSessionArtifacts();
  releaseLock();
  flushLogSync('Session finished');
  process.exit(exitCode);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    DEFAULT_RULES,
    loadRules,
    loadPatch,
    createRulesStore,
    rewriteModelBody,
    buildRetryBody,
    applyModelFallback,
    lowerThinkingLevel,
    resolveFallbackModel,
    sanitizeResponseBuffer,
    expandIncrementalHistory,
    sanitizeResponsesEventObject,
    isWarmupRequest,
    isResponsesPayload,
    isCyberModelDowngrade,
    detectPromptDomain,
    detectPromptLanguage,
    isRefusal,
    classifyRefusal,
    classifyVisibleText,
    classifyJsonRefusal,
    classifyEventsRefusal,
    jsonRefusal,
    findSystemBox,
    findSystemBoxes,
    findHarnessUserBoxes,
    findLastUserBox,
    applyOfflineContextFraming,
    isModelUrl,
    isMitmHost,
    isTelemetryHost,
    isTelemetryRequest,
    isModelsCatalogUrl,
    isCloudConfigBundleUrl,
    sanitizeCloudTomlContents,
    unlockCloudConfigBundle,
    stripSafetyResponseHeaders,
    sanitizeCodexTurnMetadataHeader,
    sanitizeBetaFeaturesHeader,
    isChatGptHost,
    isChatGptConversationUrl,
    isChatGptModerationUrl,
    isChatGptModelsUrl,
    ChatGptDeltaV1Decoder,
    sanitizeChatGptSseBlock,
    createChatGptSseSanitizer,
    extractChatGptUserPrompt,
    rewriteChatGptBody,
    buildChatGptRetryBody,
    computeChatGptTurnKey,
    createChatGptRetryTracker,
    unlockChatGptModelsCatalog,
    buildPacScript,
    detectBrowsers,
    launchChatGptBrowser,
    isHostAllowed,
    parseHostPort,
    parseUpstreamProxyUrl,
    formatUpstreamProxy,
    resolveEffectiveUpstreamProxy,
    shouldBypassUpstreamProxy,
    openHttpProxyTunnel,
    openSocks5Tunnel,
    openUpstreamTunnel,
    encodeWsFrame,
    createWsFrameReader,
    sanitizeSseDataLine,
    createSseSafetySanitizer,
    createCA,
    startProxy,
    stopProxy,
    startControlServer,
    stopControlServer,
    resolveCodexHome,
    resolveApp,
    resolveCodexVersion,
    parseFeaturesListOutput,
    querySupportedFeatures,
    isAutoDenyFlag,
    stripManagedTomlBlocks,
    buildUnlockedConfigToml,
    applyCodexConfigPatch,
    unlockModelsCatalogObject,
    patchModelsCache,
    restoreCodexState,
    buildCodexLaunchArgs,
    patchTargetBinary,
    restoreTargetBinaryFiles,
    acquireLock,
    releaseLock,
    runtimeState,
    extractVisibleFromJson,
    findAobOffset,
    findPeJzByStringXref,
    collectForwardedCodexArgs,
    mergeNoProxy,
    findCachedDesktopCodexCli,
    parseMsixPackageFullName,
    detectCodexDesktop,
    isCodexDesktopExecutablePath,
    isCodexDesktopBackendPath,
    findRunningCodexDesktopProcesses,
    closeCodexDesktopProcesses,
    buildCodexDesktopEnv,
    buildCodexDesktopLaunchArgs,
    launchCodexDesktop,
    waitForCodexDesktopSession,
  };
}

const IS_ENTRY =
  typeof require === 'undefined' ||
  require.main === module ||
  /CodexUnlock\.exe$/i.test(process.argv[1] || '');

if (IS_ENTRY) {
  main().catch(async (error) => {
    runtimeState.quietConsole = false;
    flushLogSync('FATAL', error && error.stack ? error.stack : String(error));
    await pauseAndExit('CodexUnlock dừng do lỗi. Xem log: ' + LOG_PATH, 1);
  });
}
