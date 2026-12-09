// Embedded Web OAuth & SMS login HTTP service for AutoClaw (Desktop + Magpie Web / Docker).
// Serves an interactive Web UI at `/` (relative `./api/*` endpoints so it works both directly on
// http://127.0.0.1:<port>/ and behind Magpie Web's /_magpie/plugin/<tok>/_magpie/service/ reverse proxy),
// plus optional automatic loopback callback capture on localhost:53699 (Zai) / localhost:46952 (Google).

import http from "node:http"
import { AsyncLocalStorage } from "node:async_hooks"
import {
  OAUTH_PROVIDER_GOOGLE,
  OAUTH_PROVIDER_ZAI,
  callbackPortFor,
  defaultNavigateURI,
  exchangeOAuthCode,
  fetchOAuthCaptchaConfig,
  normalizeOAuthProvider,
  parseOAuthCallbackURL,
  requestOAuthURL,
  sendSMSCode,
  verifySMSLogin,
} from "./auth.mjs"
import {
  REGION_CN,
  REGION_GLOBAL,
  randomHex,
  resolveBaseURL,
} from "./constants.mjs"
import {
  displayLabelOf,
  parseImportedCredentials,
  sanitizeSlotSuffix,
  toMagpieAuthSuccess,
  toMagpieStoredAuth,
} from "./credential.mjs"

export const DEFAULT_OAUTH_WEB_PORT = 18492
const SESSION_TTL_MS = 10 * 60 * 1000
const MAX_BODY_BYTES = 2 * 1024 * 1024

function readBodyText(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    req.on("data", (chunk) => {
      total += chunk.length
      if (total > limit) {
        reject(new Error("请求体过大"))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    req.on("error", reject)
  })
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept",
  "Access-Control-Max-Age": "600",
}

function writeJSON(res, status, data) {
  const body = JSON.stringify(data)
  res.writeHead(status, {
    ...CORS_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  })
  res.end(body)
}

function escapeHTML(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
}

function callbackResultHTML(ok, title, detail) {
  const color = ok ? "#10b981" : "#ef4444"
  const badge = ok ? "✓" : "✕"
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHTML(title)} - AutoClaw OAuth</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}
  .card{max-width:480px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px;text-align:center;box-shadow:0 12px 32px rgba(0,0,0,.35)}
  .icon{width:52px;height:52px;border-radius:50%;display:inline-grid;place-items:center;font-size:26px;font-weight:700;color:#fff;background:${color};margin-bottom:14px}
  h1{margin:0 0 8px;font-size:18px}
  p{margin:0;color:#94a3b8;word-break:break-word}
</style></head><body>
<div class="card">
  <div class="icon">${badge}</div>
  <h1>${escapeHTML(title)}</h1>
  <p>${escapeHTML(detail)}</p>
</div>
</body></html>`
}

function buildLoginPageHTML({ defaultProvider = "google", pendingAuthorize = null } = {}) {
  const initialProvider = defaultProvider === "zai" ? "zai" : "google"
  const pendingBanner = pendingAuthorize
    ? `检测到正在进行的 Magpie 授权流程（${escapeHTML(pendingAuthorize.providerLabel)}），完成下方步骤后将自动结束授权弹窗。`
    : ""

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>AutoClaw Web OAuth 登录</title>
<style>
  :root {
    --bg: #0b1020;
    --card: #131a2e;
    --card-2: #19223c;
    --line: #283556;
    --fg: #e5edf9;
    --muted: #93a4c3;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --ok: #10b981;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  html[data-theme="light"] {
    --bg: #f6f8fc;
    --card: #ffffff;
    --card-2: #f1f5fb;
    --line: #dbe3f0;
    --fg: #0f172a;
    --muted: #5b6b84;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --ok: #059669;
    --warn: #d97706;
    --err: #dc2626;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--fg);
    font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    padding: 20px 16px 40px;
  }
  .wrap { max-width: 740px; margin: 0 auto; }
  .header { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo {
    width: 34px; height: 34px; border-radius: 10px;
    background: linear-gradient(135deg, #2563eb, #7c3aed);
    display: grid; place-items: center; color: #fff; font-weight: 700; font-size: 16px;
  }
  h1 { margin: 0; font-size: 18px; font-weight: 650; }
  .sub { margin: 2px 0 0; font-size: 12px; color: var(--muted); }
  .pill {
    font-size: 12px; padding: 4px 10px; border-radius: 999px;
    background: var(--card-2); border: 1px solid var(--line); color: var(--muted);
  }
  .banner {
    background: rgba(59,130,246,.14); border: 1px solid rgba(59,130,246,.35);
    color: var(--fg); border-radius: 10px; padding: 10px 14px; margin-bottom: 14px; font-size: 13px;
  }
  .tabs { display: flex; gap: 6px; margin-bottom: 14px; flex-wrap: wrap; }
  .tab {
    border: 1px solid var(--line); background: var(--card); color: var(--muted);
    padding: 8px 14px; border-radius: 9px; cursor: pointer; font-weight: 500; font-size: 13px;
  }
  .tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .card {
    background: var(--card); border: 1px solid var(--line); border-radius: 12px;
    padding: 18px; margin-bottom: 14px;
  }
  .card h2 { margin: 0 0 6px; font-size: 15px; }
  .desc { margin: 0 0 14px; font-size: 12.5px; color: var(--muted); }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .field { margin-bottom: 12px; }
  .field label { display: block; font-size: 12.5px; color: var(--muted); margin-bottom: 5px; }
  input[type="text"], textarea, select {
    width: 100%; padding: 9px 11px; border-radius: 8px;
    border: 1px solid var(--line); background: var(--card-2); color: var(--fg);
    font: inherit; outline: none;
  }
  input[type="text"]:focus, textarea:focus, select:focus { border-color: var(--accent); }
  textarea { min-height: 110px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
  .btn {
    border: 1px solid var(--line); background: var(--card-2); color: var(--fg);
    padding: 8px 14px; border-radius: 8px; cursor: pointer; font: inherit; font-weight: 500;
    text-decoration: none; display: inline-flex; align-items: center; gap: 6px;
  }
  .btn:hover:not(:disabled) { border-color: var(--accent); }
  .btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn.primary:hover:not(:disabled) { background: var(--accent-hover); }
  .btn:disabled { opacity: .55; cursor: not-allowed; }
  .status {
    margin-top: 10px; padding: 10px 12px; border-radius: 8px; font-size: 13px;
    background: var(--card-2); border: 1px solid var(--line); display: none; word-break: break-word;
  }
  .status.show { display: block; }
  .status.ok { border-color: rgba(16,185,129,.45); color: var(--ok); }
  .status.warn { border-color: rgba(245,158,11,.45); color: var(--warn); }
  .status.err { border-color: rgba(239,68,68,.45); color: var(--err); }
  .box {
    margin-top: 12px; padding: 12px; border-radius: 9px;
    background: var(--card-2); border: 1px solid var(--line);
  }
  details { margin-top: 10px; }
  summary { cursor: pointer; font-size: 12.5px; color: var(--muted); user-select: none; }
  .step-tag {
    display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 7px;
    border-radius: 6px; background: rgba(59,130,246,.18); color: var(--accent); margin-right: 6px;
  }
  .hide { display: none !important; }
  .hint { font-size: 12px; color: var(--muted); margin-top: 6px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="brand">
      <div class="logo">AC</div>
      <div>
        <h1>AutoClaw Web 登录控制台</h1>
        <p class="sub">基于 AutoClawProxyAPI 协议 · 支持国际版 Zai / Google OAuth、国内版短信与 JSON 导入</p>
      </div>
    </div>
    <span class="pill" id="envBadge">检测运行环境…</span>
  </div>

  <div id="pendingBanner" class="banner ${pendingBanner ? "" : "hide"}">${pendingBanner}</div>

  <div class="tabs">
    <button class="tab active" data-tab="oauth" onclick="switchTab('oauth')">国际版 OAuth 登录 (Global)</button>
    <button class="tab" data-tab="sms" onclick="switchTab('sms')">国内版短信登录 (CN)</button>
    <button class="tab" data-tab="import" onclick="switchTab('import')">导入账号 JSON</button>
  </div>

  <!-- Pane 1: Global OAuth -->
  <div id="pane-oauth" class="card">
    <h2><span class="step-tag">步骤 1</span>阿里云人机滑块验证并获取授权链接</h2>
    <p class="desc">点击下方渠道按钮拉起阿里云滑块验证；验证通过后自动获取 Zai 或 Google 授权地址。登录成功后账号将直接写入 Magpie 的 <code>autoclaw-global</code>。</p>
    <div class="row">
      <button class="btn primary" id="btnGoogle" onclick="startOAuthFlow('google')">Google OAuth 网页登录（端口 46952）</button>
      <button class="btn primary" id="btnZai" onclick="startOAuthFlow('zai')">Zai OAuth 网页登录（端口 53699）</button>
    </div>

    <div id="oauthCaptchaHost" style="margin:10px 0"></div>
    <div id="oauthStatus" class="status"></div>

    <details id="manualCaptchaDetails">
      <summary>高级 / 兜底：若当前浏览器环境无法加载滑块组件，可手动粘贴 ali_captcha_verify_param</summary>
      <div class="box">
        <div class="field">
          <label for="manualCaptchaParam">ali_captcha_verify_param</label>
          <input type="text" id="manualCaptchaParam" placeholder="粘贴阿里云滑块验证结果 JSON / 字符串">
        </div>
        <div class="row">
          <button class="btn" onclick="startOAuthWithManualParam('google')">用该参数换取 Google 授权链接</button>
          <button class="btn" onclick="startOAuthWithManualParam('zai')">用该参数换取 Zai 授权链接</button>
        </div>
      </div>
    </details>

    <div id="oauthAuthBox" class="box hide">
      <div style="font-weight:600;margin-bottom:6px"><span class="step-tag">步骤 2</span>在浏览器打开授权链接完成登录</div>
      <div class="row">
        <input type="text" id="oauthAuthUrl" readonly style="flex:1;min-width:220px" onclick="this.select()">
        <button class="btn" onclick="copyAuthUrl()">复制链接</button>
        <a id="oauthOpenLink" class="btn primary" target="_blank" rel="noopener noreferrer">打开授权页</a>
      </div>
      <div class="hint" id="oauthLoopbackHint"></div>
    </div>

    <div class="box" style="margin-top:14px">
      <div style="font-weight:600;margin-bottom:8px"><span class="step-tag">步骤 3</span>粘贴回调链接完成换票（远程 Magpie Web / Docker 或端口被占时使用）</div>
      <div class="field">
        <label for="oauthCallbackInput">浏览器最终跳转的 localhost 回调完整 URL（即使页面提示无法访问也属正常，直接复制地址栏即可）</label>
        <input type="text" id="oauthCallbackInput" placeholder="http://localhost:46952/auth/callback-google?code=...&state=...">
      </div>
      <div class="field">
        <label for="oauthAlias">账号备注名称（可选，留空自动使用上游用户名或 UID）</label>
        <input type="text" id="oauthAlias" placeholder="例如：国际主力号">
      </div>
      <div class="row">
        <button class="btn primary" id="btnSubmitCallback" onclick="submitOAuthCallback()">提交回调链接并保存到 Magpie</button>
      </div>
    </div>
  </div>

  <!-- Pane 2: CN SMS -->
  <div id="pane-sms" class="card hide">
    <h2>国内版手机号短信登录（autoclaw-cn）</h2>
    <p class="desc">向国内版 <code>autoglm-acceleration-api.zhipuai.cn</code> 发送 6 位短信验证码，验证通过后直接写入 Magpie 的 <code>autoclaw-cn</code>。</p>
    <div class="field">
      <label for="smsPhone">中国大陆 11 位手机号</label>
      <div class="row">
        <input type="text" id="smsPhone" placeholder="13800138000" style="flex:1;min-width:200px">
        <button class="btn primary" id="btnSendSms" onclick="sendSms()">发送验证码</button>
      </div>
    </div>
    <div class="field">
      <label for="smsCode">6 位短信验证码</label>
      <input type="text" id="smsCode" placeholder="输入收到的 6 位数字验证码">
    </div>
    <div class="field">
      <label for="smsAlias">账号备注名称（可选）</label>
      <input type="text" id="smsAlias" placeholder="例如：国内主力号">
    </div>
    <button class="btn primary" id="btnVerifySms" onclick="verifySms()">验证并保存到 Magpie</button>
    <div id="smsStatus" class="status"></div>
  </div>

  <!-- Pane 3: Import JSON -->
  <div id="pane-import" class="card hide">
    <h2>导入 AutoClawProxyAPI 账号凭证</h2>
    <p class="desc">兼容单条凭证 JSON、AutoClawProxyAPI v1.2.5 导出的备份包 JSON、凭证数组与 NDJSON，自动识别 <code>cn</code> / <code>global</code> 区域。</p>
    <div class="field">
      <label for="impRegion">默认区域（仅在 JSON 中未注明 region / vendor 时生效）</label>
      <select id="impRegion">
        <option value="global">国际版 (autoclaw-global)</option>
        <option value="cn">国内版 (autoclaw-cn)</option>
      </select>
    </div>
    <div class="field">
      <label for="impRaw">凭证 JSON 内容</label>
      <textarea id="impRaw" placeholder='{"region":"global","accessToken":"...","refreshToken":"..."}'></textarea>
    </div>
    <button class="btn primary" onclick="importAccounts()">导入到 Magpie</button>
    <div id="impStatus" class="status"></div>
  </div>
</div>

<script>
const params = new URLSearchParams(location.search);
if (params.get('theme') === 'light') {
  document.documentElement.dataset.theme = 'light';
}
const urlSession = params.get('session') || '';
const urlProvider = params.get('provider') || '${initialProvider}';
const urlTab = params.get('tab') || '';
const isSandboxed = (() => {
  try { return location.origin === 'null' || window.origin === 'null'; } catch { return true; }
})();

document.getElementById('envBadge').textContent = isSandboxed
  ? 'Magpie Web 代理模式（安全沙箱）'
  : '浏览器直连模式';

let oauthSessionID = '';
let smsDeviceID = '';
let captchaGen = 0;
let aliyunSdkPromise = null;
let statusPollTimer = null;

function switchTab(name) {
  for (const t of ['oauth', 'sms', 'import']) {
    document.getElementById('pane-' + t).classList.toggle('hide', t !== name);
  }
  for (const b of document.querySelectorAll('.tab')) {
    b.classList.toggle('active', b.dataset.tab === name);
  }
}

function setStatus(elId, msg, kind) {
  const el = document.getElementById(elId);
  el.textContent = msg;
  el.className = 'status show ' + (kind || '');
}

async function apiJSON(path, opts) {
  const method = (opts && opts.method) || 'GET';
  const fetchOpts = { method };
  if (opts && opts.body !== undefined) {
    // Use text/plain (CORS-safelisted simple request) so sandboxed Magpie Web iframes
    // (Origin: null) skip OPTIONS preflight while the backend still parses the JSON body.
    fetchOpts.headers = { 'Content-Type': 'text/plain;charset=UTF-8' };
    fetchOpts.body = JSON.stringify(opts.body);
  }
  const resp = await fetch('./' + path.replace(/^\\/+/, ''), fetchOpts);
  const text = await resp.text();
  let data = {};
  try { data = JSON.parse(text); } catch { data = { error: text || ('HTTP ' + resp.status) }; }
  if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
  return data;
}

function loadAliyunSdk() {
  if (typeof window.initAliyunCaptcha === 'function') return Promise.resolve();
  if (aliyunSdkPromise) return aliyunSdkPromise;
  aliyunSdkPromise = new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js';
    s.onload = () => typeof window.initAliyunCaptcha === 'function'
      ? resolve()
      : reject(new Error('阿里云滑块组件初始化异常'));
    s.onerror = () => {
      aliyunSdkPromise = null;
      reject(new Error('加载阿里云滑块脚本失败，请检查网络或在下方手动粘贴 ali_captcha_verify_param'));
    };
    document.head.appendChild(s);
  });
  return aliyunSdkPromise;
}

function extractCaptchaParam(p) {
  if (typeof p === 'string') return p;
  if (p && typeof p.captchaVerifyParam === 'string') return p.captchaVerifyParam;
  if (p && typeof p.verifyParam === 'string') return p.verifyParam;
  return '';
}

async function startOAuthFlow(provider) {
  stopStatusPoll();
  setStatus('oauthStatus', '正在从 AutoClaw 国际版拉取人机验证配置…', 'warn');
  try {
    let confRes;
    try {
      confRes = await apiJSON('api/oauth/captcha');
    } catch (err) {
      throw new Error('[步骤 1/3 拉取滑块配置失败] ' + ((err && err.message) || String(err)));
    }
    const c = confRes.captcha || {};
    if (!c.scene_id) {
      throw new Error('上游未下发滑块参数，请检查网络代理或改用「导入账号 JSON」');
    }
    const gen = ++captchaGen;
    const host = document.getElementById('oauthCaptchaHost');
    host.innerHTML = '';
    const elDiv = document.createElement('div');
    elDiv.id = 'ac-captcha-el-' + gen;
    const trigBtn = document.createElement('button');
    trigBtn.id = 'ac-captcha-btn-' + gen;
    trigBtn.type = 'button';
    trigBtn.style.display = 'none';
    host.appendChild(elDiv);
    host.appendChild(trigBtn);

    window.AliyunCaptchaConfig = { region: c.region || 'ga', prefix: c.prefix };
    try {
      await loadAliyunSdk();
    } catch (err) {
      throw new Error('[步骤 2/3 加载阿里云滑块脚本失败] ' + ((err && err.message) || String(err)));
    }
    setStatus('oauthStatus', '正在拉起阿里云人机滑块验证，请完成滑动…', 'ok');

    await new Promise((resolve, reject) => {
      try {
        window.initAliyunCaptcha({
          SceneId: c.scene_id,
          mode: 'popup',
          language: 'zh-CN',
          element: '#' + elDiv.id,
          button: '#' + trigBtn.id,
          slideStyle: { width: 340, height: 40 },
          getInstance: () => resolve(),
          captchaVerifyCallback: async (param) => {
            const val = extractCaptchaParam(param);
            if (!val) return { captchaResult: false, bizResult: false };
            const ok = await requestOAuthAuthURL(provider, val);
            return { captchaResult: ok, bizResult: ok };
          },
          onError: (err) => reject(new Error((err && err.message) || '滑块验证组件出错'))
        });
      } catch (e) {
        reject(e);
      }
    });
    await new Promise((r) => setTimeout(r, 1400));
    if (gen === captchaGen) trigBtn.click();
  } catch (e) {
    document.getElementById('manualCaptchaDetails').open = true;
    setStatus('oauthStatus', (e && e.message) || String(e), 'err');
  }
}

async function startOAuthWithManualParam(provider) {
  const param = document.getElementById('manualCaptchaParam').value.trim();
  if (!param) {
    setStatus('oauthStatus', '请先粘贴 ali_captcha_verify_param', 'err');
    return;
  }
  await requestOAuthAuthURL(provider, param);
}

async function requestOAuthAuthURL(provider, captchaParam) {
  try {
    const res = await apiJSON('api/oauth/start', {
      method: 'POST',
      body: {
        provider,
        ali_captcha_verify_param: captchaParam,
        authorize_session: urlSession,
      },
    });
    oauthSessionID = res.session_id;
    document.getElementById('oauthAuthUrl').value = res.auth_url;
    document.getElementById('oauthOpenLink').href = res.auth_url;
    document.getElementById('oauthCallbackInput').placeholder = res.callback_hint + '?code=...&state=...';
    document.getElementById('oauthAuthBox').classList.remove('hide');

    if (isSandboxed) {
      document.getElementById('oauthOpenLink').classList.add('hide');
      document.getElementById('oauthLoopbackHint').textContent =
        '当前运行在 Magpie Web 沙箱内：请点击「复制链接」在新标签页打开完成授权，浏览器跳转至 ' +
        res.callback_hint + '?code=... 后（提示无法访问属正常现象），复制完整地址栏粘贴到下方步骤 3 提交即可。';
    } else {
      document.getElementById('oauthOpenLink').classList.remove('hide');
      document.getElementById('oauthLoopbackHint').textContent = res.loopback_active
        ? '已自动监听本机回调端口 ' + res.callback_hint + '：在新标签页完成授权后将自动完成登录；若未自动跳转，也可复制回调链接粘贴到下方步骤 3。'
        : '本机回调端口当前被占用：请在新标签页完成授权后，复制浏览器最终跳转的 ' + res.callback_hint + '?code=... 链接粘贴到下方步骤 3 提交。';
      try { window.open(res.auth_url, '_blank', 'noopener'); } catch {}
    }

    setStatus('oauthStatus', res.message || '已获取授权链接，请在新标签页完成登录', 'ok');
    startStatusPoll(oauthSessionID);
    return true;
  } catch (e) {
    setStatus('oauthStatus', (e && e.message) || String(e), 'err');
    return false;
  }
}

async function copyAuthUrl() {
  const input = document.getElementById('oauthAuthUrl');
  const val = input.value.trim();
  if (!val) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(val);
    } else {
      input.select();
      document.execCommand('copy');
    }
    setStatus('oauthStatus', '已复制授权链接，请在新浏览器标签页中粘贴打开完成授权。', 'ok');
  } catch {
    input.select();
    try { document.execCommand('copy'); } catch {}
    setStatus('oauthStatus', '已选中授权链接，请按 Ctrl+C / Cmd+C 复制并在新标签页打开。', 'warn');
  }
}

function stopStatusPoll() {
  if (statusPollTimer) {
    clearInterval(statusPollTimer);
    statusPollTimer = null;
  }
}

function startStatusPoll(sid) {
  stopStatusPoll();
  statusPollTimer = setInterval(async () => {
    try {
      const res = await apiJSON('api/oauth/status?session_id=' + encodeURIComponent(sid));
      if (res.status === 'done') {
        stopStatusPoll();
        setStatus('oauthStatus', '✅ 登录成功！已保存账号：' + (res.account_label || 'AutoClaw Global') + '。可以返回 Magpie 供应商页面查看。', 'ok');
      } else if (res.status === 'failed') {
        stopStatusPoll();
        setStatus('oauthStatus', '授权失败：' + (res.error || '未知错误'), 'err');
      }
    } catch {
      // ignore transient poll error
    }
  }, 1500);
}

async function submitOAuthCallback() {
  const callback_url = document.getElementById('oauthCallbackInput').value.trim();
  const alias = document.getElementById('oauthAlias').value.trim();
  if (!oauthSessionID) {
    setStatus('oauthStatus', '请先在步骤 1 点击 Google 或 Zai 按钮完成滑块并获取授权链接', 'err');
    return;
  }
  if (!callback_url) {
    setStatus('oauthStatus', '请粘贴浏览器最终跳转的完整 localhost 回调链接', 'err');
    return;
  }
  const btn = document.getElementById('btnSubmitCallback');
  btn.disabled = true;
  setStatus('oauthStatus', '正在向 AutoClaw 上游换取访问令牌并保存…', 'warn');
  try {
    const res = await apiJSON('api/oauth/callback', {
      method: 'POST',
      body: { session_id: oauthSessionID, callback_url, alias },
    });
    stopStatusPoll();
    setStatus('oauthStatus', '✅ ' + (res.message || '国际版账号登录成功并已保存到 Magpie！'), 'ok');
    document.getElementById('oauthCallbackInput').value = '';
  } catch (e) {
    setStatus('oauthStatus', (e && e.message) || String(e), 'err');
  } finally {
    btn.disabled = false;
  }
}

async function sendSms() {
  const phone = document.getElementById('smsPhone').value.trim();
  if (!phone) { setStatus('smsStatus', '请输入 11 位中国大陆手机号', 'err'); return; }
  const btn = document.getElementById('btnSendSms');
  btn.disabled = true;
  setStatus('smsStatus', '正在发送短信验证码…', 'warn');
  try {
    const res = await apiJSON('api/sms/send', { method: 'POST', body: { phone } });
    smsDeviceID = res.device_id;
    setStatus('smsStatus', res.message || '验证码已发送，请查收并输入 6 位数字验证码', 'ok');
  } catch (e) {
    setStatus('smsStatus', (e && e.message) || String(e), 'err');
  } finally {
    btn.disabled = false;
  }
}

async function verifySms() {
  const phone = document.getElementById('smsPhone').value.trim();
  const code = document.getElementById('smsCode').value.trim();
  const alias = document.getElementById('smsAlias').value.trim();
  if (!phone || !code) { setStatus('smsStatus', '请填写手机号与 6 位短信验证码', 'err'); return; }
  const btn = document.getElementById('btnVerifySms');
  btn.disabled = true;
  setStatus('smsStatus', '正在验证短信验证码并保存账号…', 'warn');
  try {
    const res = await apiJSON('api/sms/verify', {
      method: 'POST',
      body: { phone, code, device_id: smsDeviceID, alias },
    });
    setStatus('smsStatus', '✅ ' + (res.message || '国内版账号登录成功并已保存到 Magpie！'), 'ok');
    document.getElementById('smsCode').value = '';
  } catch (e) {
    setStatus('smsStatus', (e && e.message) || String(e), 'err');
  } finally {
    btn.disabled = false;
  }
}

async function importAccounts() {
  const raw = document.getElementById('impRaw').value.trim();
  const region = document.getElementById('impRegion').value;
  if (!raw) { setStatus('impStatus', '请粘贴账号凭证 JSON 内容', 'err'); return; }
  setStatus('impStatus', '正在解析并导入账号…', 'warn');
  try {
    const res = await apiJSON('api/import', { method: 'POST', body: { raw, region } });
    setStatus('impStatus', '✅ ' + (res.message || '导入成功'), 'ok');
    document.getElementById('impRaw').value = '';
  } catch (e) {
    setStatus('impStatus', (e && e.message) || String(e), 'err');
  }
}

// Honor optional ?tab=sms or ?tab=import query param
if (urlTab === 'sms' || urlTab === 'import') {
  switchTab(urlTab);
}

// Check if there is an active Magpie authorize() session waiting when opened via Magpie Web sidebar
apiJSON('api/pending').then((res) => {
  if (res && res.pending && res.pending.providerLabel) {
    const b = document.getElementById('pendingBanner');
    b.textContent = '检测到正在进行的 Magpie 授权流程（' + res.pending.providerLabel + '），完成下方步骤后将自动结束授权弹窗。';
    b.classList.remove('hide');
  }
}).catch(() => {});
</script>
</body>
</html>`
}

/**
 * Shared embedded Web OAuth / SMS / Import HTTP server used by both `autoclaw-global` and `autoclaw-cn`.
 */
export class AutoClawWebAuthServer {
  constructor({
    port = DEFAULT_OAUTH_WEB_PORT,
    host = "127.0.0.1",
    publicURL = "",
    getGlobalBaseURL = () => resolveBaseURL(REGION_GLOBAL),
    getCNBaseURL = () => resolveBaseURL(REGION_CN),
    saveAccountDirect,
    fetchImpl = globalThis.fetch,
  } = {}) {
    this.preferredPort = port === 0 ? 0 : Number(port) > 0 ? Number(port) : DEFAULT_OAUTH_WEB_PORT
    this.listenHost = String(host || "127.0.0.1").trim() || "127.0.0.1"
    this.publicURL = String(publicURL || "").trim().replace(/\/+$/, "")
    this.getGlobalBaseURL = getGlobalBaseURL
    this.getCNBaseURL = getCNBaseURL
    this.saveAccountDirect = saveAccountDirect
    this.fetchImpl = fetchImpl

    this.server = null
    this.actualPort = 0
    this.startPromise = null

    // Pending Magpie authorize() sessions waiting for browser/Web OAuth completion
    this.authorizeSessions = new Map() // authSid -> { provider, providerLabel, resolve, reject, runInContext, createdAt }
    // Active OAuth captcha->url->callback sessions
    this.oauthSessions = new Map() // oauthSid -> { provider, deviceID, navigateURI, authorizeSessionID, status, accountLabel, error, loopbackServer, expiresAt }
    // Active SMS sessions
    this.smsSessions = new Map() // deviceID -> { phone, expiresAt }
  }

  get port() {
    return this.actualPort
  }

  baseURLForBrowser() {
    if (this.publicURL) return this.publicURL
    return `http://127.0.0.1:${this.actualPort || this.preferredPort}`
  }

  pruneExpired() {
    const now = Date.now()
    for (const [id, s] of this.oauthSessions) {
      if (now > s.expiresAt) {
        this.closeLoopback(s)
        this.oauthSessions.delete(id)
      }
    }
    for (const [id, s] of this.smsSessions) {
      if (now > s.expiresAt) this.smsSessions.delete(id)
    }
    for (const [id, s] of this.authorizeSessions) {
      if (now - s.createdAt > SESSION_TTL_MS) {
        this.authorizeSessions.delete(id)
      }
    }
  }

  closeLoopback(sess) {
    if (!sess?.loopbackServer) return
    try {
      sess.loopbackServer.close()
      sess.loopbackServer.closeAllConnections?.()
    } catch {}
    sess.loopbackServer = null
  }

  async ensureStarted({ maxRetries = 20, retryDelayMs = 150 } = {}) {
    if (this.server && this.actualPort > 0) return this.actualPort
    if (this.startPromise) return this.startPromise

    this.startPromise = (async () => {
      const bindOnce = (p) =>
        new Promise((resolve, reject) => {
          const srv = http.createServer((req, res) => {
            void this.handleRequest(req, res)
          })
          const onErr = (err) => {
            srv.removeListener("listening", onOk)
            try {
              srv.close()
            } catch {}
            reject(err)
          }
          const onOk = () => {
            srv.removeListener("error", onErr)
            resolve({ srv, port: srv.address().port })
          }
          srv.once("error", onErr)
          srv.once("listening", onOk)
          srv.listen(p, this.listenHost)
        })

      let bound = null
      if (this.preferredPort > 0) {
        // Retry briefly on preferredPort so recycled Magpie plugin hosts have time to release port 18492.
        for (let attempt = 0; attempt < maxRetries; attempt++) {
          try {
            bound = await bindOnce(this.preferredPort)
            break
          } catch (err) {
            if (err?.code !== "EADDRINUSE" || attempt === maxRetries - 1) {
              break
            }
            await new Promise((r) => setTimeout(r, retryDelayMs))
          }
        }
      }
      if (!bound) {
        bound = await bindOnce(0)
      }
      bound.srv.unref?.()
      this.server = bound.srv
      this.actualPort = bound.port
      return this.actualPort
    })()

    try {
      return await this.startPromise
    } finally {
      this.startPromise = null
    }
  }

  /**
   * Registers a pending Magpie authorize() OAuth session so that completing OAuth in either
   * a direct browser tab or Magpie Web's embedded AutoClaw page resolves callback() cleanly.
   */
  registerAuthorizeSession(provider) {
    this.pruneExpired()
    const p = normalizeOAuthProvider(provider)
    const id = `auth_${randomHex(16)}`
    let resolveFn
    const promise = new Promise((resolve) => {
      resolveFn = resolve
    })
    // Capture AsyncLocalStorage context (e.g. Magpie host's per-provider proxy `via`) so
    // upstream OAuth requests triggered from the Web UI reuse the provider's configured proxy!
    const runInContext = typeof AsyncLocalStorage.snapshot === "function" ? AsyncLocalStorage.snapshot() : (fn) => fn()
    const entry = {
      id,
      provider: p,
      providerLabel: p === OAUTH_PROVIDER_ZAI ? "Zai OAuth" : "Google OAuth",
      resolve: resolveFn,
      runInContext,
      createdAt: Date.now(),
    }
    this.authorizeSessions.set(id, entry)
    return {
      id,
      promise,
      cancel: () => {
        this.authorizeSessions.delete(id)
        resolveFn(null)
      },
    }
  }

  findPendingAuthorize(explicitId = "") {
    this.pruneExpired()
    if (explicitId && this.authorizeSessions.has(explicitId)) {
      return this.authorizeSessions.get(explicitId)
    }
    // Fallback to the most recently registered waiting authorize() session
    let latest = null
    for (const entry of this.authorizeSessions.values()) {
      if (!latest || entry.createdAt >= latest.createdAt) latest = entry
    }
    return latest
  }

  async runInOAuthContext(authorizeSessionID, fn) {
    const pending = this.findPendingAuthorize(authorizeSessionID)
    if (pending?.runInContext) {
      return pending.runInContext(fn)
    }
    return fn()
  }

  async finishOAuthAccount(sess, acc, { deferCloseLoopback = false } = {}) {
    const pending = this.findPendingAuthorize(sess.authorizeSessionID)
    const label = displayLabelOf(acc)
    if (pending) {
      this.authorizeSessions.delete(pending.id)
      pending.resolve(toMagpieAuthSuccess(acc))
    } else if (typeof this.saveAccountDirect === "function") {
      await this.saveAccountDirect(REGION_GLOBAL, acc)
    }
    sess.status = "done"
    sess.accountLabel = label
    if (!deferCloseLoopback) {
      this.closeLoopback(sess)
    }
    return label
  }

  async tryStartCallbackLoopback(sess) {
    // Close any prior loopback server using the same port
    for (const other of this.oauthSessions.values()) {
      if (other !== sess && other.provider === sess.provider && other.loopbackServer) {
        this.closeLoopback(other)
      }
    }
    const port = callbackPortFor(sess.provider)
    const expectedPath = `/auth/callback-${sess.provider}`

    const srv = http.createServer(async (req, res) => {
      try {
        const u = new URL(req.url ?? "/", `http://localhost:${port}`)
        if (u.pathname !== expectedPath) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }).end("Not Found")
          return
        }
        const code = String(u.searchParams.get("code") ?? "").trim()
        const state = String(u.searchParams.get("state") ?? "").trim()
        const errParam = String(u.searchParams.get("error") ?? "").trim()
        const scheduleClose = () => {
          const t = setTimeout(() => this.closeLoopback(sess), 150)
          t.unref?.()
        }
        if (errParam) {
          sess.status = "failed"
          sess.error = `上游拒绝授权: ${errParam}`
          res.once("finish", scheduleClose)
          res.writeHead(400, { "Content-Type": "text/html; charset=utf-8", Connection: "close" }).end(
            callbackResultHTML(false, "授权未完成", sess.error),
          )
          return
        }
        if (!code) {
          res.writeHead(400, { "Content-Type": "text/html; charset=utf-8", Connection: "close" }).end(
            callbackResultHTML(false, "回调参数缺失", "回调链接缺少 code 参数，请重新发起授权。"),
          )
          return
        }
        if (sess.status === "done") {
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", Connection: "close" }).end(
            callbackResultHTML(true, "登录已完成", "该授权已成功保存到 Magpie，您可以关闭此标签页。"),
          )
          return
        }

        const acc = await this.runInOAuthContext(sess.authorizeSessionID, () =>
          exchangeOAuthCode({
            baseURL: this.getGlobalBaseURL(),
            provider: sess.provider,
            code,
            state,
            navigateURI: sess.navigateURI,
            deviceID: sess.deviceID,
            fetchImpl: this.fetchImpl,
          }),
        )
        const label = await this.finishOAuthAccount(sess, acc, { deferCloseLoopback: true })
        res.once("finish", scheduleClose)
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", Connection: "close" }).end(
          callbackResultHTML(true, "AutoClaw 登录成功", `已将账号「${label}」保存到 Magpie，您可以关闭此标签页。`),
        )
      } catch (err) {
        sess.status = "failed"
        sess.error = err?.message ?? String(err)
        res.once("finish", () => {
          const t = setTimeout(() => this.closeLoopback(sess), 150)
          t.unref?.()
        })
        res.writeHead(500, { "Content-Type": "text/html; charset=utf-8", Connection: "close" }).end(
          callbackResultHTML(false, "OAuth 换票失败", sess.error),
        )
      }
    })

    const bound = await new Promise((resolve) => {
      srv.once("error", () => resolve(false))
      srv.listen(port, "127.0.0.1", () => resolve(true))
    })
    if (!bound) {
      try {
        srv.close()
      } catch {}
      return false
    }
    srv.unref?.()
    sess.loopbackServer = srv
    return true
  }

  async handleRequest(req, res) {
    try {
      this.pruneExpired()
      const method = String(req.method ?? "GET").toUpperCase()
      const u = new URL(req.url ?? "/", `http://127.0.0.1:${this.actualPort || this.preferredPort}`)
      const p = u.pathname

      if (method === "OPTIONS") {
        res.writeHead(204, CORS_HEADERS)
        res.end()
        return
      }

      if (method === "GET" && (p === "/" || p === "/oauth" || p === "/index.html")) {
        const defaultProvider = u.searchParams.get("provider") || "google"
        const sid = u.searchParams.get("session") || ""
        const pending = this.findPendingAuthorize(sid)
        const html = buildLoginPageHTML({ defaultProvider, pendingAuthorize: pending })
        res.writeHead(200, {
          ...CORS_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        })
        res.end(html)
        return
      }

      if (method === "GET" && p === "/api/pending") {
        const pending = this.findPendingAuthorize(u.searchParams.get("session") || "")
        writeJSON(res, 200, {
          pending: pending ? { id: pending.id, provider: pending.provider, providerLabel: pending.providerLabel } : null,
        })
        return
      }

      if ((method === "GET" || method === "POST") && p === "/api/oauth/captcha") {
        const sid = u.searchParams.get("session") || ""
        const captcha = await this.runInOAuthContext(sid, () =>
          fetchOAuthCaptchaConfig({
            baseURL: this.getGlobalBaseURL(),
            fetchImpl: this.fetchImpl,
          }),
        )
        writeJSON(res, 200, {
          captcha,
          variants: [
            { id: OAUTH_PROVIDER_ZAI, label: "Zai 登录", callback_hint: defaultNavigateURI(OAUTH_PROVIDER_ZAI) },
            { id: OAUTH_PROVIDER_GOOGLE, label: "Google 登录", callback_hint: defaultNavigateURI(OAUTH_PROVIDER_GOOGLE) },
          ],
        })
        return
      }

      if (method === "POST" && p === "/api/oauth/start") {
        const body = JSON.parse((await readBodyText(req)) || "{}")
        const provider = normalizeOAuthProvider(body.provider)
        const captchaParam = String(body.ali_captcha_verify_param ?? "").trim()
        const authorizeSessionID = String(body.authorize_session ?? "").trim()
        const deviceID = randomHex(32)
        const navigateURI = defaultNavigateURI(provider)

        const { oauthURL } = await this.runInOAuthContext(authorizeSessionID, () =>
          requestOAuthURL({
            baseURL: this.getGlobalBaseURL(),
            provider,
            navigateURI,
            captchaParam,
            deviceID,
            fetchImpl: this.fetchImpl,
          }),
        )

        const sessionID = `oauth_${randomHex(16)}`
        const sess = {
          id: sessionID,
          provider,
          deviceID,
          navigateURI,
          authorizeSessionID,
          status: "waiting",
          accountLabel: "",
          error: "",
          loopbackServer: null,
          expiresAt: Date.now() + SESSION_TTL_MS,
        }
        this.oauthSessions.set(sessionID, sess)
        const loopbackActive = await this.tryStartCallbackLoopback(sess)

        writeJSON(res, 200, {
          session_id: sessionID,
          provider,
          auth_url: oauthURL,
          callback_hint: navigateURI,
          loopback_active: loopbackActive,
          message: `已获取 ${provider.toUpperCase()} 授权链接，请在新标签页完成登录。`,
        })
        return
      }

      if (method === "GET" && p === "/api/oauth/status") {
        const sid = String(u.searchParams.get("session_id") ?? "").trim()
        const sess = this.oauthSessions.get(sid)
        if (!sess) {
          writeJSON(res, 404, { status: "expired", error: "会话不存在或已过期" })
          return
        }
        writeJSON(res, 200, {
          status: sess.status,
          account_label: sess.accountLabel,
          error: sess.error,
        })
        return
      }

      if (method === "POST" && p === "/api/oauth/callback") {
        const body = JSON.parse((await readBodyText(req)) || "{}")
        const sid = String(body.session_id ?? "").trim()
        const callbackURL = String(body.callback_url ?? "").trim()
        const alias = String(body.alias ?? "").trim()
        const sess = this.oauthSessions.get(sid)
        if (!sess || Date.now() > sess.expiresAt) {
          writeJSON(res, 400, { error: "OAuth 登录会话不存在或已过期，请重新完成滑块获取授权链接" })
          return
        }
        const parsed = parseOAuthCallbackURL(callbackURL, sess.provider)
        if (!parsed) {
          writeJSON(res, 400, { error: "回调链接格式有误，请粘贴完整的 localhost 回调地址（需包含 code 参数）" })
          return
        }
        if (parsed.provider !== sess.provider) {
          writeJSON(res, 400, { error: `回调链接渠道（${parsed.provider}）与当前发起的登录方式（${sess.provider}）不一致` })
          return
        }
        const acc = await this.runInOAuthContext(sess.authorizeSessionID, () =>
          exchangeOAuthCode({
            baseURL: this.getGlobalBaseURL(),
            provider: sess.provider,
            code: parsed.code,
            state: parsed.state,
            navigateURI: sess.navigateURI,
            deviceID: sess.deviceID,
            fetchImpl: this.fetchImpl,
          }),
        )
        if (alias) acc.alias = alias
        const label = await this.finishOAuthAccount(sess, acc)
        this.oauthSessions.delete(sid)
        writeJSON(res, 200, {
          message: `国际版 ${sess.provider.toUpperCase()} 账号「${label}」登录成功并已保存到 Magpie！`,
          account_label: label,
        })
        return
      }

      if (method === "POST" && p === "/api/sms/send") {
        const body = JSON.parse((await readBodyText(req)) || "{}")
        const { phone, deviceID } = await sendSMSCode({
          baseURL: this.getCNBaseURL(),
          phone: body.phone,
          fetchImpl: this.fetchImpl,
        })
        this.smsSessions.set(deviceID, { phone, expiresAt: Date.now() + SESSION_TTL_MS })
        writeJSON(res, 200, {
          device_id: deviceID,
          message: "短信验证码已发送，请查收并输入 6 位数字验证码",
        })
        return
      }

      if (method === "POST" && p === "/api/sms/verify") {
        const body = JSON.parse((await readBodyText(req)) || "{}")
        const dev = String(body.device_id ?? "").trim()
        const acc = await verifySMSLogin({
          baseURL: this.getCNBaseURL(),
          phone: body.phone,
          code: body.code,
          deviceID: dev,
          fetchImpl: this.fetchImpl,
        })
        if (String(body.alias ?? "").trim()) acc.alias = String(body.alias).trim()
        this.smsSessions.delete(dev)
        if (typeof this.saveAccountDirect === "function") {
          await this.saveAccountDirect(REGION_CN, acc)
        }
        const label = displayLabelOf(acc)
        writeJSON(res, 200, {
          message: `国内版账号「${label}」登录成功并已保存到 Magpie！`,
          account_label: label,
        })
        return
      }

      if (method === "POST" && p === "/api/import") {
        const body = JSON.parse((await readBodyText(req)) || "{}")
        const creds = parseImportedCredentials(body.raw, { defaultRegion: body.region || REGION_GLOBAL })
        if (creds.length === 0) {
          writeJSON(res, 400, { error: "未在输入内容中解析到有效的 AutoClaw 凭证（需包含 accessToken 或 refreshToken）" })
          return
        }
        let saved = 0
        for (const cred of creds) {
          if (typeof this.saveAccountDirect === "function") {
            await this.saveAccountDirect(cred.region, cred)
            saved++
          }
        }
        writeJSON(res, 200, {
          count: saved,
          message: `成功导入 ${saved} 个 AutoClaw 账号到 Magpie！`,
        })
        return
      }

      writeJSON(res, 404, { error: "Not Found" })
    } catch (err) {
      writeJSON(res, 400, { error: err?.message ?? String(err) })
    }
  }

  close() {
    for (const s of this.oauthSessions.values()) {
      this.closeLoopback(s)
    }
    this.oauthSessions.clear()
    this.smsSessions.clear()
    for (const entry of this.authorizeSessions.values()) {
      entry.resolve(null)
    }
    this.authorizeSessions.clear()
    if (this.server) {
      try {
        this.server.close()
        this.server.closeAllConnections?.()
      } catch {}
      this.server = null
      this.actualPort = 0
    }
  }
}

/**
 * Helper to pick a collision-free slot key when saving directly from the Web UI via client.auth.set().
 */
export function buildDirectSlotKey(providerID, acc) {
  const suffix = sanitizeSlotSuffix(acc.userID || acc.phone || randomHex(8))
  return suffix ? `${providerID}#${suffix}` : providerID
}

export async function saveDirectViaClient(client, providerID, acc) {
  const slotKey = buildDirectSlotKey(providerID, acc)
  await client?.auth?.set?.({
    path: { id: slotKey },
    body: toMagpieStoredAuth(acc),
  })
  return slotKey
}
