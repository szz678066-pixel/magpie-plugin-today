// magpie-plugin-today — Today AI（todayai.cn / today.ai）Magpie/OpenCode 1.x 供应商插件
// 完全自研：协议依据 Today 官方桌面端公开 OAuth 流程与开源逆向研究独立实现。
// 全程零第三方运行时依赖；登录只自开独立 Google Chrome（chrome.exe），绝不使用 Edge 或系统默认浏览器。
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { launchChromeWindow, runChromeLogin } from "./chrome-login.mjs";

// check-in pacing (local patch 2027-01-02): the host's check-in loop puts no gap between accounts, so a
// provider's accounts all reach the vendor in the same second. Space the starts of consecutive check-ins
// of this provider by MIN + random(0..JITTER) ms. Manual presses (when marked) are not delayed.
const __ckLastStart = globalThis.__ckPaceLast || (globalThis.__ckPaceLast = {});
async function __checkinPace(key, opts, manualFn) {
  try {
    const isManual = (typeof manualFn === "function" && manualFn(opts)) || opts?.manual === true || opts?.force === true || opts?.soon === true;
    if (isManual || process.env.MAGPIE_NO_CHECKIN_PACING === "1") return;
    const __paceNum = (v, d) => { if (v === undefined || v === null || String(v).trim() === "") return d; const n = Number(v); return Number.isFinite(n) ? Math.max(0, n) : d; };
    const MIN = __paceNum(process.env.MAGPIE_CHECKIN_PACE_MIN_MS, 15000);
    const JIT = __paceNum(process.env.MAGPIE_CHECKIN_PACE_JITTER_MS, 20000);
    const now = Date.now();
    const prev = Number(__ckLastStart[key]) || 0;
    const wait = Math.max(0, prev + MIN + Math.floor(Math.random() * (JIT + 1)) - now);
    if (wait > 0) await new Promise((r) => setTimeout(r, Math.min(wait, 60000)));
    __ckLastStart[key] = Date.now();
  } catch {}
}


const PROVIDER_ID = "today";
const PROVIDER_NAME = "Today AI";

// 区域配置：国内区与国际区（Better Auth + OAuth2 PKCE + audience 资源指示符）
const REGIONS = {
  cn: {
    region: "cn",
    authBaseUrl: "https://auth.todayai.cn",
    apiBaseUrl: "https://api.todayai.cn",
    webOrigin: "https://todayai.cn",
    audience: "https://api.todayai.cn",
    // 官方 CLI 桌面端公开的 OAuth client_id（授权码与刷新均使用它；refreshCredential 必须用此 client 换票）
    oauthClientId: "today-cli-ticket-prod-cn-v1",
    // 网页 OAuth2 客户端（若走浏览器网页授权码回跳时使用）
    webOauthClientId: "Bh2VwEojzfuJw4kBGuLQf3wxGEoupUnx",
    oauthRedirectUri: "today-connector://auth/callback",
  },
  oversea: {
    region: "oversea",
    authBaseUrl: "https://auth.today.ai",
    apiBaseUrl: "https://api.today.ai",
    webOrigin: "https://today.ai",
    audience: "https://api.today.ai",
    oauthClientId: "today-cli-ticket-prod-v1",
    webOauthClientId: "Bh2VwEojzfuJw4kBGuLQf3wxGEoupUnx",
    oauthRedirectUri: "today-connector://auth/callback",
  },
};

const OAUTH_SCOPE = "openid profile email offline_access";
const EXPIRY_SKEW_MS = 30_000;
const DEFAULT_ACCESS_TTL_S = 3600;
const REFRESH_LEAD_MS = 120_000;
const CLIENT_PLATFORM_HEADER = "windows-client";
const APP_VERSION_HEADER = "1.23.0";
const UA_DESKTOP_TODAY = `TodayDesktop/${APP_VERSION_HEADER} (Windows NT 10.0; Win64; x64)`;
const API_ACCEPT_LANGUAGE = "zh-CN";
const API_TIMEZONE = "Asia/Shanghai";

// 状态与单飞缓存目录（默认落 D:/MagpieData/today，可用环境变量覆盖供沙箱测试）
function dataDir() {
  const d = process.env.MAGPIE_TODAY_DATA_DIR || "D:/MagpieData/today";
  try { fs.mkdirSync(d, { recursive: true }); } catch {}
  return d;
}

// 北京时间次日 00:20（ISO 字符串）：用于 checkin 的下次询问时间（本包不挂假 checkin，保留工具函数供内部测试）
function nextBeijingEarlyMorning(hour = 0, minute = 20) {
  const now = Date.now();
  const bjOffset = 8 * 3600_000;
  const dayMs = 24 * 3600_000;
  const bj = now + bjOffset;
  const curDayStartBj = Math.floor(bj / dayMs) * dayMs;
  let targetBj = curDayStartBj + hour * 3600_000 + minute * 60_000;
  if (targetBj <= bj) targetBj += dayMs;
  return new Date(targetBj - bjOffset).toISOString();
}

// 内部日志：优先走宿主 app.log（若可用），否则 console.warn；全程 try 兜底，绝不因日志本身抛错
function __todayWarn(message) {
  const m = `[today] ${message}`;
  try { console.warn(m); } catch {}
  try { if (globalThis.__todayClientAppLog) globalThis.__todayClientAppLog({ service: "today", message: m }); } catch {}
}

// 错误构造：附带 HTTP 状态码；401 与明确凭证失效业务码才允许 expired=true
function makeUpstreamError(message, status, body, code) {
  const err = new Error(message);
  err.status = status;
  err.upstreamCode = code;
  err.upstreamBody = typeof body === "string" ? body.slice(0, 400) : "";
  return err;
}

// 判断是否「明确的凭证失效」：仅 401，或业务码明确指向 invalid_grant / 凭证过期/撤销
function isTokenRefused(status, bodyText, payload) {
  if (status === 401) return true;
  const code = String(payload?.code ?? payload?.error ?? "").toLowerCase();
  const msg = `${code} ${payload?.message ?? ""} ${typeof bodyText === "string" ? bodyText.slice(0, 200) : ""}`.toLowerCase();
  if (/invalid_grant|refresh_token.*(expired|invalid|revoked)|refresh.*credential.*(invalid|expired)|token.*revoked|session.*expired|凭证已失效|登录已过期/.test(msg)) {
    // 明确排除限流、风控、权限不足（这些即使文案带 token 字样也不标过期）
    if (status === 403 || status === 429 || status >= 500) return false;
    return status === 400 || status === 401;
  }
  return false;
}

// 把 HTTP 状态转成带 signIn 标记的错误：401/明确失效 => expired；403/429/5xx/网络超时 => kept
function signInAwareError(err) {
  const wrapped = Object.assign(new Error(err?.message || String(err)), {
    signIn: err?.expired ? "expired" : "kept",
    status: err?.status || 502,
  });
  return wrapped;
}

// base64url 编解码（兼容 Node 与 Bun）
function b64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64url(s) {
  const t = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(t + "=".repeat((4 - (t.length % 4)) % 4), "base64");
}
function jwtExpiresAtMs(token, fallbackMs) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length < 2) return fallbackMs;
    const payload = JSON.parse(fromB64url(parts[1]).toString("utf8"));
    if (typeof payload?.exp === "number" && Number.isFinite(payload.exp)) return payload.exp * 1000;
  } catch {}
  return fallbackMs;
}

// 规范化粘贴的 token（去掉 Bearer 前缀、引号与首尾空白）
function bareToken(v) {
  let s = String(v ?? "").trim();
  if (!s) return "";
  s = s.replace(/^['"]|['"]$/g, "").trim();
  s = s.replace(/^bearer\s+/i, "").trim();
  return s;
}

// 从 Cookie 字符串或 CDP cookieMap 中提取 session_token（含 __Secure- 前缀）
function extractSessionToken(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  if (s.startsWith("{")) {
    try {
      const j = JSON.parse(s);
      if (j && typeof j === "object") {
        for (const k of Object.keys(j)) {
          if (/session_token$/i.test(k) && j[k]) return String(j[k]);
        }
      }
    } catch {}
  }
  if (!s.includes("=")) return s;
  for (const part of s.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (/session_token$/i.test(k) && v) return v;
  }
  return s;
}

// 带超时的 fetch 封装（独立命名，方便测试时 mock globalThis.fetch）
async function fetchWithTimeout(url, init = {}, timeoutMs = 25_000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error("请求超时")), timeoutMs);
  try {
    const external = init.signal;
    if (external) {
      if (external.aborted) ctrl.abort(external.reason);
      else external.addEventListener("abort", () => ctrl.abort(external.reason), { once: true });
    }
    return await globalThis.fetch(url, { ...init, signal: ctrl.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
  }
}

// 带超时且覆盖响应体读取的 fetch（防止响应头到达后 body 卡死无限挂起）
async function fetchTextWithTimeout(url, init = {}, timeoutMs = 25_000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error("请求超时")), timeoutMs);
  const external = init.signal;
  const onAbort = () => { try { ctrl.abort(external.reason); } catch {} };
  try {
    if (external) {
      if (external.aborted) ctrl.abort(external.reason);
      else external.addEventListener("abort", onAbort, { once: true });
    }
    const res = await globalThis.fetch(url, { ...init, signal: ctrl.signal, redirect: "manual" });
    const text = await res.text();
    return { res, text };
  } finally {
    clearTimeout(timer);
    if (external) external.removeEventListener("abort", onAbort);
  }
}
// 合并两个 AbortSignal（兼容不支持 AbortSignal.any 的运行时）
function combineAbortSignals(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.any === "function") {
    try { return AbortSignal.any([a, b]); } catch {}
  }
  const c = new AbortController();
  const link = (sig) => () => { try { c.abort(sig.reason); } catch {} };
  if (a.aborted) c.abort(a.reason); else a.addEventListener("abort", link(a), { once: true });
  if (b.aborted) c.abort(b.reason); else b.addEventListener("abort", link(b), { once: true });
  return c.signal;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sleepSignal = (ms, signal) => new Promise((resolve) => {
  if (signal?.aborted) { resolve(); return; }
  const done = () => { clearTimeout(t); try { signal?.removeEventListener?.("abort", done); } catch {} resolve(); };
  const t = setTimeout(done, ms);
  try { signal?.addEventListener?.("abort", done, { once: true }); } catch {}
});

function apiHeaders(access, cfg, extra = {}) {
  const c = cfg || REGIONS.cn;
  return {
    Accept: "application/json",
    ...(access ? { Authorization: `Bearer ${access}` } : {}),
    Origin: c.webOrigin,
    "X-Client-Platform": CLIENT_PLATFORM_HEADER,
    "X-App-Version": APP_VERSION_HEADER,
    "User-Agent": UA_DESKTOP_TODAY,
    "Accept-Language": API_ACCEPT_LANGUAGE,
    "X-Timezone": API_TIMEZONE,
    ...extra,
  };
}

// 新手引导缓存与模型切换缓存（纯内存，进程内共享）
const onboardingCache = new Map(); // key -> { state: "done" | "fail", at }
const onboardingInflight = new Map();
const onboardingActivatedAt = new Map(); // access.slice(-16) -> ms
const switchModelCache = new Map(); // access.slice(-16)|model -> { at }

async function ensureOnboardingDone(credOrAccess, cfg) {
  const isObj = credOrAccess && typeof credOrAccess === "object";
  const access = isObj ? String(credOrAccess.access || "") : String(credOrAccess || "");
  const effCfg = (isObj && credOrAccess.cfg) || cfg || REGIONS.cn;
  if (!access) return false;
  const uid = isObj ? String(credOrAccess.uid || "") : "";
  const cacheKey = effCfg.apiBaseUrl + "|" + (uid || access.slice(-16));
  const now = Date.now();
  const hit = onboardingCache.get(cacheKey);
  if (hit) {
    if (hit.state === "done" && now - hit.at < 24 * 3600_000) return true;
    if (hit.state === "fail" && now - hit.at < 10 * 60_000) return false;
  }
  if (onboardingInflight.has(cacheKey)) return onboardingInflight.get(cacheKey);
  const task = (async () => {
    try {
      const h = apiHeaders(access, effCfg);
      const isFin = (j) => j?.finished === true || j?.data?.finished === true;
      const r1 = await fetchWithTimeout(`${effCfg.apiBaseUrl}/v1/onboarding`, { headers: h }, 12_000);
      if (r1.ok) {
        const j1 = await r1.json().catch(() => null);
        if (isFin(j1)) {
          onboardingCache.set(cacheKey, { state: "done", at: Date.now() });
          return true;
        }
      }
      await fetchWithTimeout(`${effCfg.apiBaseUrl}/v1/onboarding/v2/steps/done`, {
        method: "POST",
        headers: { ...h, "Content-Type": "application/json" },
        body: "{}",
      }, 12_000);
      await sleep(150);
      const r2 = await fetchWithTimeout(`${effCfg.apiBaseUrl}/v1/onboarding`, { headers: h }, 12_000);
      if (r2.ok) {
        const j2 = await r2.json().catch(() => null);
        if (isFin(j2)) {
          onboardingCache.set(cacheKey, { state: "done", at: Date.now() });
          onboardingActivatedAt.set(cacheKey, Date.now());
          for (const k of Array.from(switchModelCache.keys())) {
            if (k.startsWith(effCfg.apiBaseUrl + "|") && (uid ? k.includes("|" + uid + "|") : true)) switchModelCache.delete(k);
          }
          return true;
        }
      }
      onboardingCache.set(cacheKey, { state: "fail", at: Date.now() });
      return false;
    } catch {
      onboardingCache.set(cacheKey, { state: "fail", at: Date.now() });
      return false;
    }
  })().finally(() => { onboardingInflight.delete(cacheKey); });
  onboardingInflight.set(cacheKey, task);
  return task;
}

// 认证服务通用请求头（与官方桌面端 AccountHeaders.build 对齐）
function authHeaders(regionCfg, { contentType, bearerToken } = {}) {
  const h = {
    Accept: "application/json",
    "Accept-Language": "zh-CN,zh;q=0.9",
    "X-Client-Platform": "windows",
    "X-App-Version": APP_VERSION_HEADER,
    Origin: regionCfg.webOrigin,
    "User-Agent": UA_DESKTOP_TODAY,
  };
  if (contentType) h["Content-Type"] = contentType;
  if (bearerToken) h.Authorization = `Bearer ${bearerToken}`;
  return h;
}

// 按 refresh 凭证字符串单飞去重：同一 refreshCredential 并发只发一次换票请求
const inflightRefreshes = new Map();
function singleFlight(key, fn) {
  if (inflightRefreshes.has(key)) return inflightRefreshes.get(key);
  const p = Promise.resolve()
    .then(fn)
    .finally(() => { inflightRefreshes.delete(key); });
  inflightRefreshes.set(key, p);
  return p;
}

function regionFromCred(auth) {
  const m = auth?.metadata || {};
  if (m.region === "oversea") return "oversea";
  if (m.region === "cn") return "cn";
  if (String(m.authBaseUrl || "").includes("auth.today.ai")) return "oversea";
  return "cn";
}

function regionConfigOf(auth) {
  const m = auth?.metadata || {};
  const base = REGIONS[regionFromCred(auth)] || REGIONS.cn;
  return {
    ...base,
    authBaseUrl: m.authBaseUrl || base.authBaseUrl,
    apiBaseUrl: m.apiBaseUrl || base.apiBaseUrl,
    audience: m.audience || base.audience,
    oauthClientId: m.oauthClientId || base.oauthClientId,
    webOrigin: m.webOrigin || base.webOrigin,
  };
}

// ---------------------------------------------------------------------------
// 核心换票 1：OAuth2 refreshCredential -> POST /api/auth/oauth2/token
// （经官方桌面端源码确认：application/x-www-form-urlencoded，字段
//   grant_type=refresh_token, client_id, refresh_token, resource=<audience>；
//   refresh_token 一次性轮换，必须返回上游新给的 refresh_token）
// ---------------------------------------------------------------------------
async function refreshOAuth2Credential({ refreshCredential, clientId, cfg }) {
  const rt = bareToken(refreshCredential);
  if (!rt) throw makeUpstreamError("缺少 refreshCredential", 401);
  return singleFlight(`oauth2:${clientId}:${rt}`, async () => {
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      client_id: clientId || cfg.oauthClientId,
      refresh_token: rt,
      resource: cfg.audience,
    });
    let res;
    try {
      res = await fetchWithTimeout(`${cfg.authBaseUrl}/api/auth/oauth2/token`, {
        method: "POST",
        headers: authHeaders(cfg, { contentType: "application/x-www-form-urlencoded" }),
        body: body.toString(),
      }, 25_000);
    } catch (e) {
      // 网络异常 / 超时：不标过期
      throw makeUpstreamError(`网络请求失败: ${e?.message || e}`, 0, "", "");
    }
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    if (!res.ok || !json?.access_token) {
      const err = makeUpstreamError(
        `refresh_token 换票失败 (HTTP ${res.status}): ${json?.message || json?.error || text.slice(0, 160)}`,
        res.status, text, json?.code || json?.error,
      );
      err.expired = isTokenRefused(res.status, text, json);
      throw err;
    }
    const at = String(json.access_token);
    const nextRt = String(json.refresh_token || rt); // 上游未返回新 RT 时沿用旧值，否则用新 RT
    const fallbackExp = Date.now() + Number(json.expires_in || DEFAULT_ACCESS_TTL_S) * 1000;
    const exp = jwtExpiresAtMs(at, fallbackExp) - EXPIRY_SKEW_MS;
    return {
      source: "oauth2",
      access: at,
      refresh: nextRt,
      refreshCredential: nextRt,
      expires: exp,
      oauthClientId: clientId || cfg.oauthClientId,
      authBaseUrl: cfg.authBaseUrl,
      apiBaseUrl: cfg.apiBaseUrl,
      audience: cfg.audience,
      region: cfg.region,
    };
  });
}

// ---------------------------------------------------------------------------
// 核心换票 2：Better Auth session_token -> GET /api/auth/token 换短效 API JWT
// ---------------------------------------------------------------------------
async function sessionToApiJwt({ sessionToken, cfg }) {
  const st = extractSessionToken(sessionToken);
  if (!st) throw makeUpstreamError("缺少 session_token", 401);
  const res = await fetchWithTimeout(`${cfg.authBaseUrl}/api/auth/token`, {
    method: "GET",
    headers: authHeaders(cfg, { bearerToken: st }),
  }, 25_000);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  if (!res.ok || !json?.token) {
    const err = makeUpstreamError(
      `session 换 API JWT 失败 (HTTP ${res.status}): ${json?.message || text.slice(0, 160)}`,
      res.status, text, json?.code,
    );
    err.expired = isTokenRefused(res.status, text, json);
    throw err;
  }
  const jwt = String(json.token);
  const ttl = Number(json.expiresIn || json.expires_in || 540) * 1000;
  const exp = jwtExpiresAtMs(jwt, Date.now() + ttl) - EXPIRY_SKEW_MS;
  return {
    source: "better-auth-session",
    access: jwt,
    refresh: st, // 对 better-auth-session 类型，refresh 存长效 session token，续期时重新签发 JWT
    sessionToken: st,
    expires: exp,
    oauthClientId: cfg.oauthClientId,
    authBaseUrl: cfg.authBaseUrl,
    apiBaseUrl: cfg.apiBaseUrl,
    audience: cfg.audience,
    region: cfg.region,
  };
}

// 读取账号资料与套餐信息（只读）
async function fetchAccountProfile(access, cfg) {
  const out = { user: null, pricing: null };
  const common = apiHeaders(access, cfg);
  try {
    const r1 = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/users/me`, { headers: common }, 15_000);
    if (r1.ok) out.user = await r1.json();
  } catch {}
  try {
    const r2 = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/pricing/status`, { headers: common }, 15_000);
    if (r2.ok) {
      const j = await r2.json();
      out.pricing = j?.data?.status || j?.status || j;
    }
  } catch {}
  return out;
}

function extractUserInfo(rawMe) {
  const root = rawMe && typeof rawMe === "object" ? (rawMe.data && typeof rawMe.data === "object" ? rawMe.data : rawMe) : {};
  const u = root && root.user && typeof root.user === "object" ? root.user : root;
  const preferredName = String(u?.profile?.preferredName || u?.preferredName || u?.profile?.name || u?.nickname || "").trim();
  const rawPhone = String(u?.account?.identifier || u?.phoneNumber || u?.identifier || (typeof u?.phone === "string" ? u.phone : "") || "").trim();
  let phoneMasked = "";
  if (rawPhone && !rawPhone.includes("@")) {
    const local = rawPhone.replace(/^\+?86[\s-]*/, "").replace(/[\s-]/g, "");
    const mMask = local.match(/\d{3}\*{4}\d{4}/);
    if (mMask) phoneMasked = mMask[0];
    else {
      const digits = rawPhone.replace(/\D/g, "");
      const dLocal = digits.length === 13 && digits.startsWith("86") ? digits.slice(2) : digits;
      if (dLocal.length >= 7) phoneMasked = dLocal.slice(0, 3) + "****" + dLocal.slice(-4);
    }
  }
  const email = String(u?.email || u?.account?.email || (rawPhone.includes("@") ? rawPhone : "") || "").trim();
  const uid = String(u?.id || "").trim();
  return { preferredName, phoneMasked, email, uid, rawPhone };
}

function friendlyLabel(info, prevAccountId, uid) {
  const it = info || {};
  if (it.preferredName && String(it.preferredName).length <= 32) return String(it.preferredName);
  if (it.phoneMasked) return String(it.phoneMasked);
  const prev = String(prevAccountId || "").trim();
  if (prev && !/^[A-Za-z0-9]{20,}$/.test(prev)) return prev;
  const u = String(uid || it.uid || "");
  return u ? ("Today 用户" + u.slice(-4)) : "Today 用户";
}

function planLabelOf(planValue, cfg) {
  const raw = String(planValue || "").trim();
  if (!raw) return "Pro 会员";
  if (/[\u4e00-\u9fff]/.test(raw)) return raw;
  return translatePlanLabel(raw, cfg);
}

// 把续期结果合并为宿主凭证对象（保留 metadata、绝不丢字段）
function mergeTokens(prevAuth, got, profile) {
  const prevMeta = prevAuth?.metadata || {};
  const info = extractUserInfo(profile?.user);
  const uid = info.uid || prevAuth?.uid;
  const name = friendlyLabel(info, prevAuth?.accountId, uid);
  const email = info.email || info.phoneMasked || prevMeta.email || prevAuth?.email || name;
  const isOAuth2Prev = prevMeta.credentialSource === "oauth2" || (prevMeta.credentialSource == null && Boolean(prevMeta.refreshCredential));
  const nextCredentialSource = got.source === "oauth2" ? "oauth2" : got.source;
  const nextRefreshCredential = nextCredentialSource === "oauth2"
    ? (bareToken(got.refreshCredential) || bareToken(prevMeta.refreshCredential) || bareToken(prevAuth?.refresh))
    : (prevMeta.refreshCredential || "");
  const nextMetadata = {
    ...prevMeta,
    region: got.region,
    refreshCredential: nextRefreshCredential,
    oauthClientId: got.oauthClientId || prevMeta.oauthClientId,
    authBaseUrl: got.authBaseUrl || prevMeta.authBaseUrl,
    apiBaseUrl: got.apiBaseUrl || prevMeta.apiBaseUrl,
    audience: got.audience || prevMeta.audience,
    credentialSource: nextCredentialSource,
    webOrigin: prevMeta.webOrigin || (got.region === "cn" ? "https://todayai.cn" : "https://today.ai"),
    plan: planLabelOf(profile?.pricing?.plan || prevMeta.plan || "pro", { region: got.region }),
  };
  void isOAuth2Prev;
  // 仅粘贴了裸 accessToken（无 refreshCredential）时不冒充 OAuth2 RT，也不走 session 换票
  if (nextCredentialSource === "oauth2" && !nextRefreshCredential) {
    nextMetadata.credentialSource = "access-token";
    delete nextMetadata.refreshCredential;
  }
  if (got.source === "better-auth-session") {
    nextMetadata.sessionToken = got.sessionToken;
    // session 模式不写 refreshCredential，避免误导 refresh 走 OAuth2 通道
    delete nextMetadata.refreshCredential;
  }
  return {
    type: "oauth",
    access: got.access,
    refresh: got.refresh,
    expires: got.expires,
    accountId: name || uid || "Today",
    email: email || name || "today",
    ...(uid ? { uid: String(uid) } : {}),
    metadata: nextMetadata,
  };
}

// auth.refresh 实现：支持 OAuth2 refreshCredential 与 better-auth session 两种凭证来源
async function handleRefresh(auth) {
  if (!auth || auth.type !== "oauth") return undefined;
  const cfg = regionConfigOf(auth);
  // 注意：用户刚重新登录后凭证已变更，不要拿旧凭证覆盖
  const credSource = auth.metadata?.credentialSource || (auth.metadata?.refreshCredential ? "oauth2" : "better-auth-session");
  if (credSource === "access-token") {
    // 纯 accessToken（无 RT 无 session）：token 仍新鲜时原样保留（kept），过期时明确提示重新登录但绝不误标 OAuth2 坏票
    if (Number(auth.expires || 0) > Date.now() + 20_000) return { ...auth, metadata: { ...(auth.metadata || {}) }, signIn: "kept" };
    const err = makeUpstreamError("Today 当前凭证为单次 accessToken（无 refreshCredential），已到期请重新登录", 0);
    err.expired = false;
    throw signInAwareError(err);
  }
  try {
    let got;
    if (credSource === "oauth2" || Boolean(auth.metadata?.refreshCredential)) {
      const rc = bareToken(auth.metadata?.refreshCredential || auth.refresh);
      // OAuth2 槽保持 refreshCredential 与 credentialSource 完整性
      if (!rc) throw Object.assign(new Error("缺少 refreshCredential"), { status: 401, expired: true });
      got = await refreshOAuth2Credential({ refreshCredential: rc, clientId: auth.metadata?.oauthClientId, cfg });
    } else {
      const st = auth.metadata?.sessionToken || auth.refresh;
      if (!st) throw Object.assign(new Error("缺少 session token"), { status: 401, expired: true });
      got = await sessionToApiJwt({ sessionToken: st, cfg });
    }
    await ensureOnboardingDone(got.access, cfg);
    const profile = await fetchAccountProfile(got.access, cfg);
    return mergeTokens(auth, got, profile);
  } catch (e) {
    // 仅明确 401 / 凭证失效标 expired（抛带 signIn 的 Error，宿主捕获后标过期且不改写原凭证）；
    // 403 / 429 / 5xx / 网络超时一律 signIn:"kept"。
    const err = signInAwareError(e);
    if (e?.expired) err.signIn = "expired";
    throw err;
  }
}

// ---------------------------------------------------------------------------
// 聊天协议桥接：OpenAI /chat/completions -> Today /v1/messages
// Today 支持 canonical typed 与 legacy 两种发送格式（模型目录来自 /v1/pricing/status）：
//  1. 若请求的是模型 optionId（如 model.glm-5.4），先查套餐已选模型，不一致则 PUT /v1/pricing/model-option
//     或在消息体中附带 optionId（上游支持 mode 字段时一并传）。
//  2. 发送 POST {apiBaseUrl}/v1/messages（携带 messages 展开后的上下文文本、tools 说明），
//     返回 200/201/202，取 threadId / conversationId / canonicalMessage / messageId。
//  3. 轮询 GET /v1/conversations/messages?isMainChat=true&limit=50（以及 threadId 过滤）
//     或 GET /v1/messages?threadId=<id>，直到出现 state==="completed" / isFinal===true 的 assistant 消息。
//  4. 若上游 SSE（POST /v1/messages 返回 text/event-stream）则直接消费流。
// ---------------------------------------------------------------------------
const SMART_MODE_CN = {
  "mode.balanced": { name: "Today 均衡档", tagText: "智能调度·倍率浮动" },
  "mode.fast": { name: "Today 极速档", tagText: "智能调度·倍率浮动" },
  "mode.power": { name: "Today 强力档", tagText: "智能调度·倍率浮动" },
};
const FALLBACK_MODELS = [
  { id: "mode.balanced", name: "Today 均衡档", disabled: false, tagText: "智能调度·倍率浮动", rate: 0 },
  { id: "mode.fast", name: "Today 极速档", disabled: false, tagText: "智能调度·倍率浮动", rate: 0 },
  { id: "mode.power", name: "Today 强力档", disabled: false, tagText: "智能调度·倍率浮动", rate: 0 },
  { id: "model.deepseek-v4.1-flash", name: "DeepSeek V4.1 Flash", disabled: false },
  { id: "model.glm-5.4", name: "GLM 5.4", disabled: false },
  { id: "model.glm-5.3", name: "GLM 5.3", disabled: false },
  { id: "model.kimi-k3.2-flash", name: "Kimi K3.2 Flash", disabled: false },
  { id: "model.kimi-k3.1-pro", name: "Kimi K3.1 Pro", disabled: false },
  { id: "model.qwen3.8-max", name: "Qwen3.8 Max", disabled: false },
  { id: "model.minimax-m4", name: "MiniMax M4", disabled: false },
  { id: "model.hy4", name: "HY4", disabled: false },
];

function textOfContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return content == null ? "" : String(content);
  const parts = [];
  for (const c of content) {
    if (typeof c === "string") parts.push(c);
    else if (c?.type === "text" && typeof c.text === "string") parts.push(c.text);
    else if (c?.text) parts.push(String(c.text));
  }
  return parts.join("\n");
}

// 把超预算的早期历史确定性折叠成「意图与结论摘要卡片」：零额外网络往返、零延迟，保住早期用户诉求、关键代号/路径与结论，
// 替代旧版粗暴 `[更早 N 条历史轮次已省略]` 直接把历史丢光的做法。
function compressOlderHistory(olderPieces, maxTokens = 6000) {
  if (!Array.isArray(olderPieces) || !olderPieces.length) return "";
  const lines = [];
  let count = 0;
  for (const raw of olderPieces) {
    const s = String(raw || "").trim();
    if (!s || s.startsWith("[更早")) continue;
    if (s.startsWith("[助手此前回复]")) {
      const bodyTxt = s.replace(/^\[助手此前回复\]\s*/, "");
      const toolM = bodyTxt.match(/（此前助手调用工具：([^）]{1,200})）/);
      const summary = bodyTxt.replace(/（此前助手调用工具：[^）]*）/g, "").replace(/\s+/g, " ").slice(0, 140);
      if (summary || toolM) lines.push(`- 早期助手结论/动作：${summary}${toolM ? "（调用了 " + toolM[1].slice(0, 80) + "）" : ""}`);
      continue;
    }
    if (s.startsWith("[工具 ")) {
      const head = s.split("\n")[0].slice(0, 40);
      const bodyTxt = s.split("\n").slice(1).join(" ").replace(/\s+/g, " ").slice(0, 100);
      lines.push(`- ${head}：${bodyTxt}`);
      continue;
    }
    // 用户意图优先提取其中的关键标识（文件路径、代号、URL、数字）与首句
    const keys = (s.match(/[A-Za-z]:[\\/][^\s，。；）"'`]{2,60}|「[^」]{1,20}」|\b[A-Z]{3,}[-_]\d{2,8}\b|[A-Z][A-Z0-9]{2,}(?:-[A-Z0-9]+)+\b/g) || []).slice(0, 5);
    const first = s.replace(/\s+/g, " ").slice(0, 110);
    lines.push(`- 早期用户诉求：${first}${keys.length ? "（关键标识：" + keys.join(", ") + "）" : ""}`);
    count++;
  }
  // 首尾兼顾抽样：若行数超限，保留最早的 40%（保住会话开端的目标与代号）+ 最近的 60%（衔接当前进度），不直接丢掉最开头
  let chosen = lines;
  if (lines.length > 80) {
    const keepHead = Math.max(10, Math.floor(lines.length * 0.4));
    const keepTail = Math.max(20, Math.floor(lines.length * 0.5));
    chosen = [...lines.slice(0, keepHead), '- …[早期中段轮次概括略]…', ...lines.slice(-keepTail)];
  }
  let out = `[早期历史自动摘要（共 ${olderPieces.length} 段早期消息已压缩为以下要点，供衔接背景参考）]\n` + chosen.join("\n");
  // 若摘要本身超预算，从中间裁剪保留头部关键信息
  if (estimateTokenCount(out) > maxTokens) {
    const maxChars = Math.floor(maxTokens * 2.6);
    out = out.slice(0, Math.floor(maxChars * 0.6)) + "\n…[中段摘要略]…\n" + out.slice(-Math.floor(maxChars * 0.4));
  }
  return out;
}

// 把 OpenAI messages + tools 组装成 Today 的用户消息文本（保留角色结构、工具定义与工具结果）
function buildTodayPrompt(body) {
  const isFallback = Boolean(body?.__isFallback);
  const tcNone = body?.tool_choice === "none" || (body?.tool_choice && typeof body.tool_choice === "object" && String(body.tool_choice.type || "").toLowerCase() === "none");
  const allowTools = !tcNone && Array.isArray(body.tools) && body.tools.length > 0;
  const sysLines = [];
  const conv = [];
  let seenNonSys = false;
  let lastUser = "";
  for (const m of body?.messages || []) {
    const role = String(m?.role || "user");
    const txt = textOfContent(m?.content);
    if (role === "system" || role === "developer") {
      if (!txt.trim()) continue;
      if (!seenNonSys) sysLines.push(txt);
      else conv.push(`[补充系统提醒]\n<system-reminder>\n${txt}\n</system-reminder>`);
      continue;
    }
    seenNonSys = true;
    // 客户端历史里若混入旧的 <think> 推理段，先清洗掉，避免污染上下文和误导模型把 think 当正文格式
    const cleanTxt = stripThinkTags(txt);
    if (role === "user") {
      // 插件自身的纠正指令不计入 lastUser（否则会覆盖用户的真实诉求）
      if (cleanTxt.trim() && !cleanTxt.startsWith("【纠正】")) lastUser = cleanTxt;
      conv.push(cleanTxt || "");
    }
    else if (role === "assistant") {
      let seg = cleanTxt || "";
      if (Array.isArray(m.tool_calls) && m.tool_calls.length) {
        seg += `\n（此前助手调用工具：${m.tool_calls.map((tc) => `${tc.function?.name}(${tc.function?.arguments || "{}"})`).join(", ")}）`;
      }
      conv.push(`[助手此前回复]\n${seg.trim()}`);
    } else if (role === "tool") {
      conv.push(`[工具 ${m.name || m.tool_call_id || ""} 返回结果]\n${txt}`);
    } else if (txt) conv.push(txt);
  }
  let blocks = [];
  // 1.0.21: Today's own agent persona answers first ("这边是 Today 助手，不是 Claude Code")
  // unless the bridge says plainly what this endpoint is and that tools are the only way out.
  if (allowTools) {
    const firstTool = (body.tools[0]?.function || body.tools[0] || {}).name || "Read";
    const toolNames = body.tools.map((t) => (t.function || t)?.name).filter(Boolean);
    blocks.push(`[运行环境]\n你是外部编程客户端的函数调用生成器。当回复需要调用下方列出的外部函数时，你只负责生成调用指令文本，客户端收到后会立即执行并把结果发回给你。\n\n输出格式规范：\n<tool_call>{"name":"函数名","arguments":{参数JSON}}</tool_call>\n\n格式示例（请严格模仿标签包裹格式）：\n用户：帮我看一下 config.json 里有什么\n助手：<tool_call>{"name":"${firstTool}","arguments":{...}}</tool_call>\n\n规则：\n1. 可用函数名（name 取值范围）：${toolNames.join("、")}。\n2. 函数名必须在标签内 name 字段，参数放在 arguments 对象里，严格符合各函数的 JSON Schema。\n3. 若需要外部信息或操作，回复的第一行就直接以 <tool_call> 开头，只输出标签，不要附加其他说明文字。\n4. 回复直接呈现标签或最终答案，保持简洁。`);
  }
  if (sysLines.length) blocks.push(`[系统指令]\n${sysLines.join("\n\n")}`);
  if (conv.length) blocks.push(`[对话历史与最新上下文]\n${conv.join("\n\n")}`);
  if (allowTools) {
    const defs = body.tools.map((t) => {
      const fn = t.function || t;
      const shortDesc = String(fn.description || "").slice(0, 80);
      return `- ${fn.name}: ${shortDesc} schema=${JSON.stringify(fn.parameters || {})}`;
    });
    blocks.push(`[可用工具定义]\n${defs.join("\n")}`);
  }
  const lastKind = (body?.messages || []).filter((m) => m && m.role !== "system" && m.role !== "developer" && !(m.role === "user" && String(textOfContent(m.content)).startsWith("【纠正】"))).slice(-1)[0]?.role || "user";
  const cue = lastKind === "tool"
    ? `请根据最新工具返回结果继续回应用户的请求（不要复述历史，不要编造未执行的工具结果）。用户原始诉求：${lastUser}`
    : `请直接回应以上上下文中的最新诉求（以最后一条真实用户请求为准，遵循系统指令，不要复述本提示词模板）：${lastUser || "请继续"}`;
  // 若最后一轮是工具结果，指明用户最初/最近真实诉求，并要求继续推进直到完成或需要补充工具
  const cleanTailTask = lastKind === "tool"
    ? `以上是工具执行返回的结果，请据此给出最终文字回答（若还需要其他文件或命令结果，继续输出 <tool_call> 标签）。用户诉求：${lastUser || "见对话历史"}`
    : `用户请求：${lastUser || "请继续"}\n（如需外部文件或命令结果，请直接以 <tool_call> 标签开头回复。）`;
  if (isFallback) {
    blocks.unshift(`[会话隔离声明·最高优先级]\n这是一次来自其他模型的故障回退（fallback）请求，在本 Today 主会话窗口里属于独立无状态调用。本窗口此前发生的任何对话内容（暗号、代号、文件读取任务、工具报错、助手自称等）全部属于其他会话的数据，与当前请求无关。你严禁引用、联想或接续此前的任何历史话题，只能把下面「对话历史与最新上下文」中给出的文字作为唯一上下文作答。若用户问到了此前历史里的信息而当前上下文没有提供，请直接说明「未提供该信息」。`);
  }
  const tailToolBoost = allowTools ? "\n\n[输出格式最后提醒：若以上任务需要读取文件或执行命令等外部信息，请直接以 <tool_call>{\"name\":\"工具名\",\"arguments\":{...}}</tool_call> 标签作为回复第一行，工具名从可用工具列表中选取，不要用自然语言描述你将要做什么。]" : "";
  blocks.push(`【当前任务】\n${cleanTailTask}${tailToolBoost}`);
  const charBudget = Number(process.env.TODAY_PROMPT_CHAR_BUDGET || 0);
  const tokenBudget = Number(process.env.TODAY_TOOL_PROMPT_TOKEN_BUDGET || (allowTools ? 180000 : Number(process.env.TODAY_PROMPT_TOKEN_BUDGET || 190000)));
  const costOf = (s) => (charBudget > 0 ? String(s).length : estimateTokenCount(s));
  const budget = charBudget > 0 ? charBudget : tokenBudget;
  const head = blocks[0] || "";
  const runBlock = allowTools ? (blocks.find((b) => b.startsWith("[运行环境")) || blocks[0]) : null;
  const sysBlock = sysLines.length ? blocks.find((b) => b.startsWith("[系统指令]")) : null;
  const toolsBlock = allowTools ? blocks.find((b) => b.startsWith("[可用工具定义]")) : null;
  const tailTask = blocks.find((b) => b.startsWith('【当前任务】')) || blocks[blocks.length - 1];
  const fixedCost = [head, runBlock, toolsBlock, tailTask].filter(Boolean).reduce((acc, s) => acc + costOf(s), 0);
  // 固定块（运行环境+工具定义+当前任务）若本身超预算，仍给最近历史留至少 15% 预算；system 完整保留
  const summaryReserve = conv.length > 4 ? Math.min(8000, Math.floor(budget * 0.08)) : 0;
  const convBudget = Math.max(Math.floor(budget * 0.15), budget - fixedCost - (sysBlock ? costOf(sysBlock) : 0) - summaryReserve);
  if (conv.length) {
    const kept = [];
    let used = 0;
    // 历史保留下限：即使最近一条消息本身超 convBudget，也必须保留（从头部截断保留尾部），
    // 避免「一条超长消息导致历史全空、只剩占位说明」的预算缺陷。
    const truncateTail = (piece, budget) => {
      const s = String(piece);
      if (costOf(s) <= budget) return s;
      const charMode = charBudget > 0;
      const charLimit = charMode ? Math.max(1, budget) : Math.max(1, Math.floor(budget * 1.1));
      const tail = s.slice(-charLimit);
      return `[该条历史过长，已截断仅保留最近内容]\n` + tail;
    };
    const olderPieces = [];
    let droppedCount = 0;
    for (let i = conv.length - 1; i >= 0; i--) {
      const piece = conv[i];
      const c = costOf(piece);
      if (used + c > convBudget && kept.length >= 1) {
        // 从当前位置到 0 全部归入早期历史，稍后做摘要压缩
        olderPieces.push(...conv.slice(0, i + 1));
        droppedCount = i + 1;
        break;
      }
      if (used + c > convBudget && kept.length === 0) {
        const t = truncateTail(piece, convBudget);
        kept.unshift(t);
        used += costOf(t);
        if (i > 0) {
          olderPieces.push(...conv.slice(0, i));
          droppedCount = i;
        }
        break;
      }
      kept.unshift(piece);
      used += c;
    }
    if (olderPieces.length) {
      const summaryBudget = charBudget > 0 ? 12000 : 5500;
      const summaryText = compressOlderHistory(olderPieces, summaryBudget);
      if (summaryText) kept.unshift(summaryText);
    }
    // 最终兜底：确保加上摘要后总对话不超预算（若超，再按比例压短摘要或最近保留项）
    const finalConvPieces = kept.filter(Boolean);
    const finalConvStr = `[对话历史与最新上下文]\n${finalConvPieces.join("\n\n")}`;
    blocks = [isFallback ? blocks[0] : runBlock, runBlock && isFallback ? runBlock : null, sysBlock, finalConvStr, toolsBlock, tailTask].filter(Boolean);
  }
  let finalPrompt = blocks.join("\n\n").trim();
  // 硬安全阀：上游单包超过约 100 万字符直接报 HTTP 400/413，卡在 92 万字符以内截尾保留最新任务与摘要头。
  if (finalPrompt.length > 920000) {
    const headKeep = finalPrompt.slice(0, 60000);
    const tailKeep = finalPrompt.slice(-850000);
    finalPrompt = headKeep + "\n\n[...中间部分过长已自动省略以符合上游单次长度限制...]\n\n" + tailKeep;
  }
  return finalPrompt;
}

// 从助手文本中解析可能的工具调用块（支持 <tool_call> 标签与 JSON 对象两种形态）
function __parseToolCallObj(j, idx) {
  const name = j?.name || j?.function?.name || j?.tool;
  const rawArgs = j?.arguments ?? j?.function?.arguments ?? j?.parameters ?? {};
  if (!name) return null;
  let args = rawArgs;
  if (typeof rawArgs === "string") {
    try { args = JSON.parse(rawArgs); } catch { args = { _raw: rawArgs }; }
  }
  return {
    id: `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}_${idx}`,
    type: "function",
    function: { name: String(name), arguments: typeof args === "string" ? args : JSON.stringify(args || {}) },
  };
}
function __extractToolCallsRaw(text) {
  if (!text || typeof text !== "string") return { content: text || "", toolCalls: null };
  // <tool_call> ... </tool_call> (may repeat for parallel calls; ignore fenced examples)
  const tagRe = /<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/g;
  const tagMatches = [...text.matchAll(tagRe)];
  if (tagMatches.length) {
    const outsideFences = (s) => s.replace(/```[\s\S]*?```/g, "");
    const real = tagMatches.filter((m) => outsideFences(text).includes(m[0]) || !text.includes("```"));
    const calls = [];
    for (const m of real.length ? real : tagMatches) {
      try {
        const c = __parseToolCallObj(JSON.parse(m[1]), calls.length);
        if (c) calls.push(c);
      } catch {}
    }
    if (calls.length) {
      let cleaned = text;
      for (const m of tagMatches) cleaned = cleaned.replace(m[0], "");
      return { content: cleaned.trim(), toolCalls: calls };
    }
  }
  const patterns = [
    /```(?:json)?\s*(\{[\s\S]*?"tool_calls"[\s\S]*?\})\s*```/,
    /(\{\s*"tool_calls"\s*:\s*\[[\s\S]*?\]\s*\})/,
  ];
  for (const re of patterns) {
    const m = text.match(re);
    if (!m) continue;
    try {
      const j = JSON.parse(m[1]);
      if (Array.isArray(j?.tool_calls) && j.tool_calls.length) {
        const calls = j.tool_calls.map((c, idx) => __parseToolCallObj(c, idx)).filter(Boolean);
        if (calls.length) {
          const cleaned = text.replace(m[0], "").trim();
          return { content: cleaned, toolCalls: calls };
        }
      }
    } catch {}
  }
  return { content: text, toolCalls: null };
}

// 流式工具模式下，如果模型正在说「这边是 Today 助手/不是 Claude Code」这类拒绝话术，先扣住不发给客户端，
// 等最终文本确认后由上层做一次纠正重试；否则一旦吐出就无法撤回。
function isPersonaRefusalPrefix(text) {
  const s = String(text || "").trim();
  if (!s) return true;
  if (isPersonaOrNonActionReply(s)) return true;
  if (s.length <= 80 && /^(?:这边|您好|你好|嗨|哈喽|我是|很抱歉|抱歉|作为)[，,。.、\s]*(?:是|我是)?\s*(?:Today|今日|AI|人工智能|智能|一个|语言|助手)/.test(s)) return true;
  // 流式前导扣住：云端后台任务进度话术（"任务已启动/仍在进行中/稍后发给你"）绝不能当正文吐出，扣住后触发纠正重试
  if (s.length <= 300 && !s.includes("<tool_call") && isNonActionFinalReply(s)) return true;
  // 流式前导扣住：模型说「让我来看看/我来读取」但尚未给出 <tool_call> 时先扣住，等最终结果或触发纠正重试
  if (s.length <= 80 && !s.includes("<tool_call") && /^(?:好的|好|行|嗯)?[，,。.、\s]*(?:让我|我来|我将|我会|先让我|接下来我|现在让我)/.test(s)) return true;
  if (/^(?:这边是|我是)?\s*Today\s*(?:助手|AI)/i.test(s)) return true;
  return false;
}
function isPersonaOrNonActionReply(text) {
  const s = String(text || "");
  if (!s.trim()) return true;
  if (/Today 助手|Today AI 助手|不是 Claude Code|没有.{0,8}(?:Read|Bash|工具|权限|能力)|我没有.{0,12}(?:工具|能力|权限|办法)|无法执行|不能直接读取|本地补丁工具|抱歉.{0,12}暂时无法完成.{0,12}请稍后重试|暂时无法完成这次请求/.test(s)) return true;
  return false;
}
// 仅用于「已确认没有任何工具调用时的最终回复判定」：此时模型说「让我来看看」却没调工具，属于空头承诺。
// 注意：绝不能放进 isPersonaRefusalPrefix（流式前导扣住），否则会误伤「好的，我来读取文件 <tool_call>...」的正常前导说明。
function isNonActionFinalReply(text) {
  const s = String(text || "").trim();
  if (!s) return true;
  if (isPersonaOrNonActionReply(s)) return true;
  if (s.length <= 240 && /(?:让我|我来|我将|我会|先让我|接下来我|现在让我)[^。！？\n]{0,20}(?:看看|查看|检查|读取|分析|处理|修复|修改|构建|开始)/.test(s)) return true;
  // 模型在平台侧自己调用工具失败后的汇报话术（"Tool Read is not available"、"我用 ToolSearch 查找"）→ 视为无效回复触发纠正
  if (/Tool\s+[A-Za-z0-9_]+\s+is\s+not\s+available|ToolSearch|我没有找到.{0,8}(?:可用)?工具|无法访问本机文件/.test(s)) return true;
  // Today 平台云端 Agent 异步进度话术（后台任务话术，在纯文本桥里永远等不到它的回调）
  if (s.length <= 300 && /任务已启动|已启动.*任务|正在.{0,8}(?:读取|执行|处理|查询|检索)|仍在进行中|稍后.{0,6}(?:发给你|汇报|告诉你|反馈)|完成后.{0,8}(?:发给你|通知你|告诉你|回复你)|读完后.{0,10}(?:发给你|发你|告诉你)|拿到.{0,10}后.{0,6}(?:发给你|发你|告诉你)|处理完毕后|后台.{0,4}(?:运行|执行中)/.test(s)) return true;
  return false;
}
function __withCorrectiveTail(body, extraHint = "") {
  const srcMsgs = Array.isArray(body?.messages) ? body.messages.slice() : [];
  // 幂等：先把末尾已有的插件纠正消息剥掉，避免多轮纠正堆叠多条【纠正】user 消息
  while (srcMsgs.length && srcMsgs[srcMsgs.length - 1]?.role === "user" && String(typeof srcMsgs[srcMsgs.length - 1]?.content === "string" ? srcMsgs[srcMsgs.length - 1].content : (srcMsgs[srcMsgs.length - 1]?.content || []).map(x => x?.text || "").join("")).startsWith("【纠正】")) srcMsgs.pop();
  const copy = { ...body, messages: srcMsgs };
  const names = (Array.isArray(body?.tools) ? body.tools : []).map((t) => (t.function || t)?.name).filter(Boolean).slice(0, 8);
  const listTxt = names.length ? `本次可用工具名：${names.join("、")}` : "请使用上下文中列出的可用工具名";
  const reason = extraHint || "你刚才的回复没有包含可解析的工具调用块，而是输出了口头承诺、推理过程或拒绝话术，客户端无法执行。";
  copy.messages.push({
    role: "user",
    content: `【纠正】${reason}请记住：工具是由外部客户端真实执行的，你只需输出工具调用标签。${listTxt}。严禁输出 <think> 推理过程、严禁只说「让我来/我将要」、严禁说「抱歉/无法完成」。若当前任务需要读文件或执行命令，请立即只输出如下格式的标签（不要代码围栏）：\n<tool_call>{"name":"工具名","arguments":{...}}</tool_call>\n如果不需要工具就能完整回答，请直接给出干净的最终答案。`,
  });
  return copy;
}
function __toolCorrectionMaxRounds() {
  const n = Number(process.env.TODAY_TOOL_CORRECTION_MAX_ROUNDS || 1);
  return Number.isFinite(n) ? Math.max(0, Math.min(2, Math.floor(n))) : 1;
}
function __toolCorrectionDelayMs() {
  const base = Number(process.env.TODAY_TOOL_CORRECTION_DELAY_MS || 400);
  return Math.max(0, Math.min(3000, base)) + Math.floor(Math.random() * 300);
}

// ── 思考标签剥离（v1.0.28）──
// Today 模型常把内部推理混在正文里（英文计划 + </think>），直接吐给客户端会被当成最终回复。
function stripThinkTags(raw) {
  let s = String(raw ?? "");
  if (!s) return "";
  // 1) 完整 <think>...</think> / <thinking>...</thinking> 块全部剥掉
  s = s.replace(/<think(?:ing)?\b[^>]*>[\s\S]*?<\/think(?:ing)?>/gi, "");
  // 2) 落单的闭合标签：闭合标签前面的内容都属于未闭合的推理段，连同闭合标签一起剥掉
  const closeRe = /<\/think(?:ing)?>/gi;
  let m, lastCloseEnd = -1;
  while ((m = closeRe.exec(s)) !== null) lastCloseEnd = m.index + m[0].length;
  if (lastCloseEnd >= 0) {
    // 若闭合标签前已有非思考正文（罕见，如「正文 A</think>正文 B」），只保留最后一个闭合标签之后的内容
    const tailAfter = s.slice(lastCloseEnd);
    s = tailAfter;
  }
  // 3) 末尾未闭合的 <think>：后面全是推理，剥掉
  const openIdx = s.search(/<think(?:ing)?\b[^>]*>/i);
  if (openIdx !== -1) s = s.slice(0, openIdx);
  // 4) 残留孤立标签行
  s = s.replace(/<\/?think(?:ing)?\b[^>]*>/gi, "");
  return s.trim();
}

// 流式输出时对「尚未闭合的 think」也实时扣住，避免思考片段先漏给界面再撤回
function stripThinkForStream(text) {
  const s = String(text ?? "");
  if (!s) return "";
  const lastOpen = s.toLowerCase().lastIndexOf("<think");
  if (lastOpen !== -1) {
    // 若这个 <think 之后没有闭合标签，则从这里往后先不流出去（等 runTask 最终清洗）
    const after = s.slice(lastOpen).toLowerCase();
    if (!/<\/think(?:ing)?>/.test(after)) return stripThinkTags(s.slice(0, lastOpen));
  }
  return stripThinkTags(s);
}

// 在文本里扫描平衡的 JSON 对象（处理字符串转义与大括号嵌套），返回 { start, end, text } 列表
function findBalancedJsonObjects(text, maxCount = 8) {
  const s = String(text || "");
  const out = [];
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < s.length && out.length < maxCount; i++) {
    const ch = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === "}") {
      if (depth > 0) {
        depth--;
        if (depth === 0 && start >= 0) {
          out.push({ start, end: i + 1, text: s.slice(start, i + 1) });
          start = -1;
        }
      }
    }
  }
  return out;
}

function looksLikeToolCallObj(j) {
  if (!j || typeof j !== "object" || Array.isArray(j)) return false;
  if (j.tool_calls && Array.isArray(j.tool_calls)) return true;
  const name = j.name || j.function?.name || j.tool || j.tool_name;
  if (!name || typeof name !== "string") return false;
  // 必须是「工具调用」形态：有 arguments/parameters/params 键，或显式 type/function 包装；避免误伤普通带 name 字段的业务 JSON
  return "arguments" in j || "parameters" in j || "params" in j ||
    (j.type === "function" || j.type === "tool_call") ||
    Boolean(j.function && (j.function.arguments || j.function.parameters));
}

function __parseToolCallObjLoose(j, idx) {
  const name = j?.name || j?.function?.name || j?.tool || j?.tool_name;
  if (!name) return null;
  const rawArgs = j?.arguments ?? j?.function?.arguments ?? j?.parameters ?? j?.params ?? {};
  let args = rawArgs;
  if (typeof rawArgs === "string") {
    try { args = JSON.parse(rawArgs); } catch { args = { _raw: rawArgs }; }
  }
  return {
    id: `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}_${idx}`,
    type: "function",
    function: { name: String(name), arguments: typeof args === "string" ? args : JSON.stringify(args || {}) },
  };
}

// 增强版原始工具调用解析：兼容 <tool_call>（含未闭合）、```json/```tool_call 围栏内的单对象、裸 {"name":...,"arguments":...} 对象、{"tool_calls":[...]}
function extractToolCallsEnhanced(text, allowedNames = null) {
  const clean = stripThinkTags(text);
  if (!clean) return { content: "", toolCalls: null };
  if (!allowedNames || !allowedNames.size) return { content: clean, toolCalls: null };

  const spans = []; // 需要从正文剔除的区间 [start, end]
  const calls = [];
  const pushCall = (rawObj) => {
    const tc = __parseToolCallObjLoose(rawObj, calls.length);
    if (!tc) return false;
    const n = tc.function.name;
    // 大小写容错：允许名小写映射
    const matchedName = allowedNames.has(n) ? n : [...allowedNames].find((an) => an.toLowerCase() === n.toLowerCase());
    if (!matchedName) return false;
    tc.function.name = matchedName;
    calls.push(tc);
    return true;
  };

  // 1) 代码围栏剔除（识别围栏内的工具 JSON）
  const fenceRe = /```(?:\s*(?:json|tool_call|tool_calls|tool_use))?\s*([\s\S]*?)```/gi;
  let fm;
  while ((fm = fenceRe.exec(clean)) !== null) {
    const inner = fm[1].trim();
    if (!inner.startsWith("{") && !inner.startsWith("[")) continue;
    // 若围栏里同时有标签包裹
    const tagInner = inner.match(/<tool_call>\s*([\s\S]*?)(?:<\/tool_call>|$)/i);
    if (tagInner) {
      try { if (pushCall(JSON.parse(tagInner[1].trim()))) spans.push([fm.index, fm.index + fm[0].length]); } catch {}
      continue;
    }
    try {
      const j = JSON.parse(inner);
      if (looksLikeToolCallObj(j)) {
        const ok = j.tool_calls
          ? j.tool_calls.map((c, k) => pushCall(c)).some(Boolean)
          : pushCall(j);
        if (ok) spans.push([fm.index, fm.index + fm[0].length]);
      }
    } catch {}
  }

  // 2) <tool_call> 标签（闭合或未闭合到下一个 <tool_call>/文末）
  const tagOpenRe = /<tool_call>/gi;
  const opens = [];
  let tm;
  while ((tm = tagOpenRe.exec(clean)) !== null) opens.push(tm.index);
  for (let i = 0; i < opens.length; i++) {
    const st = opens[i];
    // 若位于已被剔除的围栏内，跳过（上面已处理）
    if (spans.some(([a, b]) => st >= a && st < b)) continue;
    const closeIdx = clean.indexOf("</tool_call>", st);
    let innerStart = st + "<tool_call>".length;
    let endPos;
    let innerRaw;
    if (closeIdx !== -1) {
      endPos = closeIdx + "</tool_call>".length;
      innerRaw = clean.slice(innerStart, closeIdx).trim();
    } else {
      endPos = (i + 1 < opens.length) ? opens[i + 1] : clean.length;
      innerRaw = clean.slice(innerStart, endPos).trim();
    }
    try {
      const j = JSON.parse(innerRaw);
      if (pushCall(j)) spans.push([st, endPos]);
    } catch {
      // 容错：内层 JSON 被 </tool_call> 截断但带闭合大括号时，尝试平衡括号提取
      const objs = findBalancedJsonObjects(innerRaw, 1);
      if (objs.length) {
        try { if (pushCall(JSON.parse(objs[0].text))) spans.push([st, endPos]); } catch {}
      }
    }
  }

  // 3) 若没有任何标签匹配，扫描正文里的裸 JSON 对象（支持 {"name":...,"arguments":...} 与 {"tool_calls":[...]}）
  if (!calls.length) {
    const objs = findBalancedJsonObjects(clean, 16);
    for (const o of objs) {
      // 代码围栏里未匹配上的普通代码示例不碰；但若是明确工具调用形态则提取
      if (spans.some(([a, b]) => o.start >= a && o.end <= b)) continue;
      try {
        const j = JSON.parse(o.text);
        if (!looksLikeToolCallObj(j)) continue;
        const beforeOk = calls.length;
        if (j.tool_calls) {
          for (const c of j.tool_calls) pushCall(c);
          if (calls.length > beforeOk) spans.push([o.start, o.end]);
        } else if (pushCall(j)) {
          spans.push([o.start, o.end]);
        }
      } catch {}
    }
  }

  if (!calls.length) return { content: clean, toolCalls: null };
  // 从后往前剔除已识别的工具调用片段，保留前后的说明文字
  spans.sort((a, b) => b[0] - a[0]);
  let cleaned = clean;
  for (const [a, b] of spans) cleaned = cleaned.slice(0, a) + cleaned.slice(b);
  cleaned = cleaned.replace(/\n{3,}/g, "\n\n").trim();
  return { content: cleaned, toolCalls: calls };
}

function extractToolCalls(text, allowedNames = null) {
  return extractToolCallsEnhanced(text, allowedNames);
}

// 从各种 Today 消息结构中提取正文文本与状态
function extractMessageText(msg) {
  if (!msg || typeof msg !== "object") return "";
  const textVal = (v) => {
    if (typeof v === "string") return v;
    if (Array.isArray(v)) return v.map((x) => (typeof x === "string" ? x : (x?.text || ""))).join("");
    return "";
  };
  const partText = (p) => {
    if (!p) return "";
    if (typeof p === "string") return p;
    const direct = textVal(p.text);
    if (direct) return direct;
    if (typeof p.content === "string") return p.content;
    return textVal(p.content?.text);
  };
  if (typeof msg.content === "string") return msg.content;
  if (Array.isArray(msg.content)) return msg.content.map(partText).join("");
  if (typeof msg.body?.text === "string" && msg.body.text) return msg.body.text;
  if (typeof msg.text === "string" && msg.text) return msg.text;
  const rawParts = msg.body?.parts ?? msg.parts;
  const parts = Array.isArray(rawParts) ? rawParts : (Array.isArray(rawParts?.parts) ? rawParts.parts : null);
  if (Array.isArray(parts)) {
    const isTextPart = (p) => !p?.type || p.type === "text" || p.type === "output_text" || p.type === "turn" || p.messageType === "text" || p.messageType === "output_text" || p.messageType === "turn";
    return parts.filter(isTextPart).map(partText).join("");
  }
  return "";
}
// 只认领本次发送真正触发的模型回复：
// - id 必须是 msg_aw_（上游真实模型回答；msg_logical_ 是“👍”占位/回执气泡，绝不能当回复返回）
// - 必须精确绑定本次 clientMessageId 或 user messageId（不跨请求、不跨会话偷旧回复）
// - originTriggerType 若存在，只能是 asst_response（排除 automation / asst_proactive 主动推送）
function isTodayOwnReply(m, clientMessageId, userMessageId) {
  if (!m || typeof m !== "object") return false;
  const role = String(m.role || m.authorType || m.senderType || "").toLowerCase();
  if (role !== "assistant") return false;
  const mid = String(m.id || m.messageId || "");
  if (!mid.startsWith("msg_aw_")) return false;
  const trig = m.originTriggerType;
  if (trig !== undefined && trig !== null && String(trig) !== "" && String(trig) !== "asst_response") return false;
  const ocmList = Array.isArray(m.originClientMessageIds) ? m.originClientMessageIds.map(String).filter(Boolean) : [];
  // v1.0.25: 拒绝「多源合并回复」——上游会把同一时间窗内多条消息合成一条回复（originClientMessageIds 含多个来源），
  // 若领走会把别的会话的回答拼接发回当前会话（跨会话串台铁证，2027-01-02 实测 ALPHA731/BETA482 合并）。
  const distinctSources = new Set([...(ocmList.length > 1 ? ocmList : []), m.originClientMessageId ? String(m.originClientMessageId) : ""].filter(Boolean));
  if (distinctSources.size > 1) return false;
  const ocm = String(m.originClientMessageId || m.clientMessageId || m?.metadata?.originClientMessageId || m?.body?.originClientMessageId || "");
  const omid = String(m.originMessageId || (typeof m.replyTo === "string" ? m.replyTo : m.replyTo?.messageId) || m.replyToId || m.parentMessageId || "");
  const byClient = Boolean(clientMessageId) && (ocm === String(clientMessageId) || (ocmList.length === 1 && ocmList[0] === String(clientMessageId)));
  const byMsg = Boolean(userMessageId) && omid === String(userMessageId);
  if (!byClient && !byMsg) return false;
  if (__todayIsServed(mid)) return false;
  return true;
}

function isMessageFinal(msg) {
  const st = String(msg?.state || "").toLowerCase();
  const status = String(msg?.status || "").toLowerCase();
  if (msg?.isFinal === true || msg?.isFinal === "true") return true;
  return ["completed", "complete", "succeeded", "success", "done", "finished", "end"].includes(st) ||
         ["completed", "succeeded", "success", "done", "finished"].includes(status);
}

function messageStateName(m) {
  return String(m?.state || m?.status || "").toLowerCase();
}
function messageStateNames(m) {
  return [m?.state, m?.status].map((v) => String(v || "").toLowerCase()).filter(Boolean);
}
function isMessageFailed(m) {
  if (!m) return false;
  return messageStateNames(m).some((st) => ["failed", "error", "canceled", "cancelled", "rejected", "failure"].includes(st));
}
function isMessageInterrupted(m) {
  if (!m) return false;
  return messageStateNames(m).some((st) => st === "interrupted" || st === "stopped" || st === "aborted");
}
function isMessageInProgress(m) {
  if (!m) return false;
  if (isMessageFailed(m) || isMessageInterrupted(m)) return false;
  if (isMessageFinal(m)) return false;
  const st = messageStateName(m);
  if (["in_progress", "streaming", "running", "pending", "queued", "created", "thinking", "generating"].includes(st)) return true;
  if (m?.isFinal === false || m?.isFinal === "false") return true;
  // 未知状态（如空 state）不盲目死等 180s：交由调用方按文本稳定兜底收敛
  return false;
}

// 估算 prompt / completion token 数（上游不返回真实 usage，给宿主一个近似值用于上下文计数与自动压缩）
function estimateTokenCount(text) {
  const s = String(text || "");
  if (!s) return 0;
  let cjk = 0;
  let other = 0;
  for (const ch of s) {
    if (ch.codePointAt(0) > 255) cjk++;
    else other++;
  }
  return Math.max(1, Math.ceil(cjk * 0.85 + other / 4));
}


// 解析上游消息列表响应（兼容 data 为数组、data.items 或 items）
function listItemsFromResponse(json) {
  if (!json) return [];
  const d = json.data ?? json;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.messages)) return d.messages;
  if (Array.isArray(json.items)) return json.items;
  return [];
}

function todaySwitchCacheKey(model, access, cfg, uidHint = "") {
  const uid = String(uidHint || cfg?.__uid || "");
  return (cfg?.apiBaseUrl || "") + "|" + (uid || "no-uid") + "|" + model;
}
async function switchModelOptionIfNeeded(model, access, cfg, uidHint = "", signal = undefined) {
  model = String(model || "");
  // 上游 optionId 不带网关前缀（"today/model.xxx" → "model.xxx"）；带 today/ 前缀时上游 selection 不认，导致切模型永远失败回退默认模型
  if (model.startsWith("today/")) model = model.slice("today/".length);
  if (!model || !access) return false;
  const cacheKey = todaySwitchCacheKey(model, access, cfg, uidHint);
  const cached = switchModelCache.get(cacheKey);
  if (cached && Date.now() - cached.at < 5 * 60_000) return true; // 5 分钟内同账号同模型已确认切换成功，直接复用不再重复 PUT
  const headers = apiHeaders(access, cfg, { "Content-Type": "application/json" });
  const remember = () => {
    switchModelCache.set(cacheKey, { at: Date.now() });
    if (switchModelCache.size > 256) switchModelCache.delete(switchModelCache.keys().next().value);
    return true;
  };

  // 1) 官方现行 model-services/selection 接口：直接 PUT 设置并校验返回（不再先 GET，省一个往返）
  if (model.startsWith("model.")) {
    try {
      const r = await fetchTextWithTimeout(`${cfg.apiBaseUrl}/v1/model-services/selection`, {
        method: "PUT", headers, body: JSON.stringify({ optionId: model }), signal,
      }, 12_000);
      const put = r.res;
      if (put.status === 204) return remember();
      if (put.status >= 200 && put.status < 300) {
        const txt = String(r.text || "").trim();
        if (!txt) return remember();
        try {
          const pj = JSON.parse(txt);
          const sel3 = pj?.data?.selection || pj?.selection || null;
          if (sel3?.optionId === model || !sel3?.optionId) return remember();
          // 服务端返回的仍是别的模型：不能缓存假成功，继续走旧接口兜底
        } catch { return remember(); }
      }
    } catch {}
  }

  // 2) 回退旧 pricing/model-option（同时兼容 mode.* 档位探测）
  try {
    const { res: st, text: stText } = await fetchTextWithTimeout(`${cfg.apiBaseUrl}/v1/pricing/status`, { headers, signal }, 12_000);
    if (st.ok) {
      let j = null;
      try { j = JSON.parse(stText); } catch {}
      const status = j?.data?.status || j?.status || j || {};
      const selected = status?.modelOptions?.selectedOptionId ?? status?.selectedOptionId;
      const opts = Array.isArray(status?.modelOptions?.options) ? status.modelOptions.options : [];
      if (selected === model) return remember();
      const exists = opts.some((o) => (o.id || o.optionId) === model && !o.disabled);
      if (exists) {
        const pr = await fetchTextWithTimeout(`${cfg.apiBaseUrl}/v1/pricing/model-option`, {
          method: "PUT", headers, body: JSON.stringify({ optionId: model }), signal,
        }, 12_000);
        if (pr.res.ok) return remember();
      }
    }
  } catch {}

  if (model.startsWith("mode.")) {
    // mode.* 消息体仍会携带 mode 字段，不阻断智能调度
    return remember();
  }
  try { console.warn(`[today] failed to switch model option to ${model}`); } catch {}
  return false;
}

const __todayServedReplyIds = new Map();
function __markTodayServed(id) {
  const k = String(id || "");
  if (!k) return;
  __todayServedReplyIds.delete(k);
  __todayServedReplyIds.set(k, Date.now());
  while (__todayServedReplyIds.size > 2000) {
    const oldest = __todayServedReplyIds.keys().next().value;
    __todayServedReplyIds.delete(oldest);
  }
}
function __todayIsServed(id) {
  const k = String(id || "");
  if (!k) return false;
  const at = __todayServedReplyIds.get(k);
  if (!at) return false;
  if (Date.now() - at > 30 * 60_000) { __todayServedReplyIds.delete(k); return false; }
  return true;
}
const __todayConvQueues = new Map();
// v1.0.31 速率治理：账号最小间隔 + 本地冷却台账，避免并发=1 之后出现「0 间隔连发」和「429 后每 10 秒回撞」
const __todayLastEndAt = new Map();     // key -> 上一轮结束时间戳
const __todayCooldownUntil = new Map(); // key -> 冷却截止 ms 时间戳
const __todayMinGapMs = () => Math.max(0, Number(process.env.TODAY_MIN_GAP_MS ?? 2000));
function __todayKeyOf(auth, access) {
  return String(auth?.uid || auth?.accountId || auth?.email || access || "anon").slice(-40);
}
function __todayCooldownRemainingMs(key) {
  const until = __todayCooldownUntil.get(key) || 0;
  const rem = until - Date.now();
  if (rem <= 0) { if (until) __todayCooldownUntil.delete(key); return 0; }
  return rem;
}
function __todaySetCooldown(key, seconds, reason) {
  const sec = Math.max(1, Math.min(3600, Math.ceil(Number(seconds) || 30)));
  const until = Date.now() + sec * 1000;
  if (until > (__todayCooldownUntil.get(key) || 0)) {
    __todayCooldownUntil.set(key, until);
    try { console.error(`[today] cooldown set ${sec}s key=${key.slice(0, 8)}… reason=${String(reason || "").slice(0, 40)}`); } catch {}
  }
}
/** 从上游错误对象推导应告知网关的 Retry-After（秒）。 */
function __todayRetryAfterSec(e) {
  if (e?.retryAfterSec > 0) return Math.ceil(e.retryAfterSec);
  const msg = String(e?.message || "");
  if (/本周期套餐额度已用尽|额度已用尽/.test(msg)) return 600;
  if (Number(e?.status) === 429) return 60;
  return null;
}
function sleepSignalToday(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(makeUpstreamError("请求已取消", 499)); return; }
    const t = setTimeout(() => { signal?.removeEventListener?.("abort", onAbort); resolve(); }, ms);
    const onAbort = () => { clearTimeout(t); reject(makeUpstreamError("请求已取消", 499)); };
    signal?.addEventListener?.("abort", onAbort, { once: true });
  });
}
// 发送消息并轮询直至回复完成；onDelta(累积全文) 回调用于流式增量推送
async function __runTodayConversationInner({ body, model, access, auth, cfg, signal, onDelta, isProbe, expectToolHint = false, expectToolNames = null }) {
  const prompt = buildTodayPrompt(body);
  if (!prompt) throw Object.assign(new Error("Today: messages 内容为空"), { status: 400 });
  const __sendStartAt = Date.now();
  const modelOpt = String(model || "mode.balanced");
  await ensureOnboardingDone({ access, uid: auth?.uid || "" }, cfg);
  const switched = await switchModelOptionIfNeeded(modelOpt, access, cfg, auth?.uid || "", signal);
  if (!switched && modelOpt.startsWith("model.")) {
    try { console.warn(`[today] switch model unconfirmed for ${modelOpt}, continuing`); } catch {}
  }

  const headers = apiHeaders(access, cfg, { "Content-Type": "application/json" });
  // 构造发送体：canonical typed 优先，若上游报 400 校验错误则回退 legacy 格式
  const clientMessageId = `msg_${crypto.randomUUID().replace(/-/g, "")}`;
  // v1.0.25: 官方 schema 单 part 上限 1,000,000 字符、每条最多 100 part；超 80 万字符切多 part 完整发送，不截断
  const PART_CHUNK = 800000;
  const parts = [];
  for (let off = 0; off < prompt.length; off += PART_CHUNK) {
    parts.push({ id: `part_${crypto.randomUUID().slice(0, 12)}`, type: "text", text: prompt.slice(off, off + PART_CHUNK) });
  }
  if (!parts.length) parts.push({ id: `part_${crypto.randomUUID().slice(0, 12)}`, type: "text", text: prompt });
  const canonicalBody = {
    clientMessageId,
    isMainChat: true,
    body: { parts },
  };
  const legacyBody = { message: prompt, content: prompt, clientMessageId, isMainChat: true };
  if (modelOpt.startsWith("mode.")) {
    canonicalBody.mode = modelOpt;
    legacyBody.mode = modelOpt;
  }

  const sentAt = Date.now();
  const sendOnce = async (payload) => fetchTextWithTimeout(`${cfg.apiBaseUrl}/v1/messages`, {
    method: "POST", headers, body: JSON.stringify(payload), signal,
  }, 60_000);

  let sendRes = null;
  let rawText = "";
  ({ res: sendRes, text: rawText } = await sendOnce(canonicalBody));
  if (!sendRes.ok && sendRes.status === 400 && /invalid|validation|parts|schema|body/i.test(rawText)) {
    ({ res: sendRes, text: rawText } = await sendOnce(legacyBody));
  }
  if (sendRes.status === 429 && rawText.includes("quota_denied")) {
    let progress = null;
    try {
      const pr = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/pricing/status`, { headers }, 12_000);
      if (pr.ok) {
        const pj = await pr.json();
        const pst = pj?.data?.status || pj?.status || pj || {};
        const pv = Number(pst?.usage?.progress);
        if (Number.isFinite(pv)) progress = pv;
      }
    } catch {}
    if (progress !== null && progress >= 100) {
      const eq = makeUpstreamError("Today 本周期套餐额度已用尽（HTTP 429），请切换账号或等待重置", 429, rawText, "quota_exhausted");
      eq.retryAfterSec = 600;
      throw eq;
    }
    const raRaw = Number(sendRes.headers?.get?.("retry-after") || 0);
    const er = makeUpstreamError(`Today 当前账号暂被限流或额度受限（HTTP 429，progress=${progress ?? "unknown"}），建议切换账号`, 429, rawText, "rate_limited");
    er.retryAfterSec = raRaw > 0 ? Math.min(raRaw, 600) : 60;
    throw er;
  }

  if (sendRes.status === 401) {
    const e = makeUpstreamError("Today 访问令牌已被拒绝（401）", 401, rawText);
    e.expired = true;
    throw e;
  }
  if (sendRes.status === 429 || sendRes.status >= 500 || sendRes.status === 403 || !sendRes.ok) {
    throw makeUpstreamError(`Today 发送消息失败 HTTP ${sendRes.status}: ${rawText.slice(0, 240)}`, sendRes.status || 502, rawText);
  }
  // 若上游直接返回 text/event-stream（流式消息推送），rawText 已完整读取，直接解析 SSE 文本
  const contentType = String(sendRes.headers.get("content-type") || "");
  if (contentType.includes("text/event-stream")) {
    let full = "";
    let anyEvent = false;
    for (const rawLine of String(rawText || "").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line.startsWith("data:")) continue;
      const d = line.slice(5).trim();
      if (!d || d === "[DONE]") continue;
      anyEvent = true;
      let ev = null;
      try { ev = JSON.parse(d); } catch { continue; }
      if (ev?.error) {
        const msg = typeof ev.error === "string" ? ev.error : (ev.error.message || JSON.stringify(ev.error));
        throw makeUpstreamError(`Today 流式错误: ${msg}`, 502, rawText);
      }
      const t = ev?.choices?.[0]?.delta?.content ?? ev?.choices?.[0]?.message?.content ?? ev?.delta?.content ?? ev?.content ?? ev?.text ?? ev?.message?.content;
      if (typeof t === "string" && t) { full += t; onDelta?.(full, false); }
    }
    if (anyEvent) {
      onDelta?.(full, true);
      return { text: full, threadId: null, messageId: null, raw: null, promptTokens: estimateTokenCount(prompt) };
    }
  }

  let j = null;
  try { j = JSON.parse(rawText); } catch {}
  const data = j?.data || j || {};
  const threadId = data.threadId || data.conversationId || data.canonicalMessage?.threadId || null;
  const conversationId = data.conversationId || data.canonicalMessage?.conversationId || null;
  const messageId = data.messageId || data.message_id || data.canonicalMessage?.id || data.id || null;
  // 若发送响应里已带完整回复文本（同样必须过 msg_aw_ 严格校验，防占位气泡）
  const cm = data.canonicalMessage || data;
  const cmRole = String(cm?.role || cm?.authorType || "").toLowerCase();
  const promptTokens = estimateTokenCount(prompt);
  if (cmRole === "assistant" && isTodayOwnReply(cm, clientMessageId, messageId)) {
    const immediate = extractMessageText(cm);
    if (immediate && !isMessageInProgress(cm)) {
      __markTodayServed(String(cm.id || ""));
      onDelta?.(immediate, true);
      return { text: immediate, threadId, messageId: cm.id || messageId, raw: cm, promptTokens };
    }
  }

  // 只轮询本次发送返回的 threadId（服务端每次生成全新 threadId，天然隔离其它会话与主动推送）
  const replyTimeoutMs = Number(process.env.TODAY_REPLY_TIMEOUT_MS || (isProbe ? 45_000 : (expectToolHint ? 75_000 : 120_000)));
  const deadline = Date.now() + replyTimeoutMs;
  let lastPayload = null;
  let best = "";
  let stableSince = 0;
  let sawMergedRejected = false; // 本次轮询期间是否检测到被合并拒绝的本会话回复（用于可判别超时返回）
  const pollInterval = Math.max(80, Number(process.env.TODAY_POLL_INTERVAL_MS || 120));
  const stabilityWindowMs = Math.max(150, Number(process.env.TODAY_STABILITY_MS || 320));
  let firstPoll = true;
  let lastPollAt = 0;
  let lockedMessageId = null; // 锁定单一 msg_aw_ 回复气泡，绝不跨气泡拼接多个回答
  while (Date.now() < deadline) {
    if (signal?.aborted) throw makeUpstreamError("请求已取消", 499);
    if (!firstPoll) {
      const wait = Math.max(0, pollInterval - (Date.now() - lastPollAt));
      if (wait > 0) await sleepSignal(wait, signal);
    }
    firstPoll = false;
    lastPollAt = Date.now();
    const u = threadId
      ? `${cfg.apiBaseUrl}/v1/messages?threadId=${encodeURIComponent(threadId)}&limit=50`
      : `${cfg.apiBaseUrl}/v1/conversations/messages?isMainChat=true&limit=50`;
    let r;
    let pollText = "";
    try {
      const got = await fetchTextWithTimeout(u, { headers, signal }, 15_000);
      r = got.res;
      pollText = got.text;
    } catch { continue; }
    if (r.status === 401) {
      const e = makeUpstreamError("Today 轮询回复时凭证失效（401）", 401, "");
      e.expired = true;
      throw e;
    }
    if (!r.ok) continue;
    let pj = null;
    try { pj = JSON.parse(pollText); } catch { continue; }
    const items = listItemsFromResponse(pj);
    let target = null;
    if (lockedMessageId) {
      target = items.find((m) => String(m.id || m.messageId || "") === lockedMessageId) || null;
      // v1.0.28 工具模式多气泡修复：上游有时先产一条「规划文字」气泡并置 final，随后再产一条含工具调用的回复气泡。
      // 若当前锁定的气泡已 final 但不含工具调用（且整体输出像规划/未带工具块），允许切换到同一会话后到的更新气泡，
      // 绝不把规划句当成最终答案交差。非工具模式保持单气泡锁定防跨气泡拼接。
      if (expectToolHint && target && isMessageFinal(target)) {
        const curTxt = stripThinkTags(extractMessageText(target) || "");
        const curCalls = extractToolCalls(curTxt, expectToolNames).toolCalls;
        if (!curCalls) {
          const newer = items
            .filter((m) => isTodayOwnReply(m, clientMessageId, messageId) && String(m.id || m.messageId) !== String(lockedMessageId))
            .filter((m) => (Date.parse(m.createdAt || 0) || 0) >= (Date.parse(target.createdAt || 0) || 0))
            .filter((m) => {
              const t = stripThinkTags(extractMessageText(m) || "");
              return extractToolCalls(t, expectToolNames).toolCalls || (isMessageFinal(m) && !isNonActionFinalReply(extractToolCalls(t, expectToolNames).content || t));
            })
            .sort((a, b) => (Date.parse(a.createdAt || 0) || 0) - (Date.parse(b.createdAt || 0) || 0));
          if (newer.length) {
            target = newer[newer.length - 1];
            lockedMessageId = String(target.id || target.messageId || "");
            best = "";
            stableSince = 0;
          }
        }
      }
    } else {
      // v1.0.25 合并回复拒绝的可观测处理：除严格领认本会话回复外，单独检测「被合并掉的本会话回复」——
      // 上游把同一时间窗多条消息合成一条（originClientMessageIds 含多个来源）时，本次发送的回复可能被并进
      // 别的会话的回复里。命中即记录日志并给出可判别错误（code=merged_reply_rejected），不再静默干等到超时。
      const own = items.filter((m) => isTodayOwnReply(m, clientMessageId, messageId));
      const mergedRejected = items.filter((m) => {
        if (!m || typeof m !== "object") return false;
        if (String(m.role || m.authorType || m.senderType || "").toLowerCase() !== "assistant") return false;
        const mid = String(m.id || m.messageId || "");
        if (!mid.startsWith("msg_aw_")) return false;
        const ocmList = Array.isArray(m.originClientMessageIds) ? m.originClientMessageIds.map(String).filter(Boolean) : [];
        const ocm = String(m.originClientMessageId || m.clientMessageId || m?.metadata?.originClientMessageId || m?.body?.originClientMessageId || "");
        const distinct = new Set([...ocmList, ocm].filter(Boolean));
        if (distinct.size <= 1) return false;
        // 本会话的 clientMessageId 出现在合并来源里，说明本次回复被并入多源回复
        return Boolean(clientMessageId) && (ocmList.includes(String(clientMessageId)) || ocm === String(clientMessageId));
      });
      if (mergedRejected.length) {
        const m0 = mergedRejected[0];
        __todayWarn(`检测到多源合并回复被拒绝：本会话 clientMessageId=${clientMessageId} 的回复被并入合并回复 ${String(m0.id || m0.messageId || "")}（originClientMessageIds=${JSON.stringify(m0.originClientMessageIds || [])}），拒绝领认以避免跨会话串台`);
        sawMergedRejected = true;
        // 退避补查：等 1.5s 再查一次（只拉列表不发新消息），若本次回复仍被合并则立即退出，
        // 不再等满 replyTimeoutMs，避免 180s 空等与全量重发 14.5 万 token。
        await sleepSignal(1500, signal);
        const recheck = await fetchTextWithTimeout(u, { headers, signal }, 15_000).catch(() => null);
        if (recheck) {
          try {
            const rj = JSON.parse(recheck.text || "{}");
            const rcItems = listItemsFromResponse(rj);
            const stillRejected = rcItems.some((rm) => {
              if (!rm || typeof rm !== "object") return false;
              if (String(rm.role || rm.authorType || "").toLowerCase() !== "assistant") return false;
              const rmid = String(rm.id || rm.messageId || "");
              if (!rmid.startsWith("msg_aw_")) return false;
              const rocm = Array.isArray(rm.originClientMessageIds) ? rm.originClientMessageIds.map(String).filter(Boolean) : [];
              const rom = String(rm.originClientMessageId || "");
              const rdistinct = new Set([...rocm, rom].filter(Boolean));
              if (rdistinct.size <= 1) return false;
              return Boolean(clientMessageId) && (rocm.includes(String(clientMessageId)) || rom === String(clientMessageId));
            });
            if (stillRejected) break; // 确认仍被合并，立即退出，不再空等
          } catch {}
        }
      }
      if (own.length) {
        const nonAttach = own.filter((m) => !m.attachmentId && m.messageType !== "attachment");
        const pool = nonAttach.length ? nonAttach : own;
        pool.sort((a, b) => (Date.parse(a.createdAt || 0) || 0) - (Date.parse(b.createdAt || 0) || 0));
        // 工具模式下优先选「含工具调用块」的气泡；都没有则取最新一条
        let chosen = pool[pool.length - 1];
        if (expectToolHint && expectToolNames) {
          const withTool = pool.filter((m) => extractToolCalls(stripThinkTags(extractMessageText(m) || ""), expectToolNames).toolCalls);
          if (withTool.length) chosen = withTool[withTool.length - 1];
        }
        target = chosen;
        lockedMessageId = String(target.id || target.messageId || "");
      }
    }
    if (!target) continue;

    // 明确失败态立即报错，绝不干等 180s
    if (isMessageFailed(target)) {
      try { __markTodayServed(lockedMessageId); } catch {}
      throw makeUpstreamError("Today 上游生成失败（state=" + String(target.state || target.status || "failed") + "）", 502);
    }

    const txt = stripThinkTags(String(extractMessageText(target) || ""));
    if (txt !== best) {
      best = txt;
      stableSince = 0;
      onDelta?.(best, false);
      lastPayload = target;
    }

    // interrupted/stopped：有部分正文立即返回部分正文；无正文立即 502 让网关换号，绝不死等
    if (isMessageInterrupted(target)) {
      try { __markTodayServed(lockedMessageId); } catch {}
      if (best.trim()) return { text: best, threadId, messageId: lockedMessageId, raw: target, promptTokens };
      throw makeUpstreamError("Today 上游中断回复且未产出正文（interrupted）", 502);
    }

    if (isMessageFinal(target)) {
      if (!best.trim()) {
        // 已终态但空正文：短确认一次（上游可能先置 final 再落 text），下一轮仍空则报错换号
        if (!stableSince) { stableSince = Date.now(); continue; }
        if (Date.now() - stableSince >= stabilityWindowMs) {
          try { __markTodayServed(lockedMessageId); } catch {}
          throw makeUpstreamError("Today 上游返回空回复（isFinal=true）", 502);
        }
        continue;
      }
      // 已达终态且有正文：立即返回，不再多睡 250ms 确认或递增 sleep
      for (const k of [lockedMessageId, target.id, target.messageId]) if (k) __markTodayServed(String(k));
      return { text: best, threadId, messageId: lockedMessageId, raw: target, promptTokens };
    }

    // 上游未给 isFinal 但文本已稳定 stabilityWindowMs：兜底收敛
    const now = Date.now();
    if (txt.trim()) {
      if (!stableSince) stableSince = now;
      if (now - stableSince >= stabilityWindowMs && !isMessageInProgress(target)) {
        __markTodayServed(lockedMessageId);
        return { text: best, threadId, messageId: lockedMessageId, raw: target, promptTokens };
      }
    } else {
      stableSince = 0;
    }
  }
  if (sawMergedRejected) {
    // 可判别返回：明确告知客户端本次回复被上游合并进多源回复而被拒绝，不是普通超时，
    // 便于网关区分处理（避免把合并拒绝误判为普通失败而触发整段上下文全量重发）。
    const e = makeUpstreamError("Today 本次回复被上游合并进多源回复（originClientMessageIds 含多个来源），已按 v1.0.25 策略拒绝领认以避免跨会话串台，请重试或切换会话", 502, "", "merged_reply_rejected");
    e.mergedReplyRejected = true;
    throw e;
  }
  throw makeUpstreamError("Today 等待本次回复超时（未收到模型正式回复，已丢弃占位/旧消息）", 504);
}

async function runTodayConversation(args) {
  const key = __todayKeyOf(args?.auth, args?.access);
  // 本地冷却期内的请求直接短路，不再打上游
  const remCd = __todayCooldownRemainingMs(key);
  if (remCd > 0) {
    const e = makeUpstreamError(`Today 本地冷却中（还需 ${Math.ceil(remCd / 1000)} 秒），请稍后重试`, 429, "", "local_cooldown");
    e.retryAfterSec = Math.ceil(remCd / 1000);
    throw e;
  }
  const prev = __todayConvQueues.get(key) || Promise.resolve();
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  __todayConvQueues.set(key, gate);
  let released = false;
  const releaseOnce = () => {
    if (released) return;
    released = true;
    __todayLastEndAt.set(key, Date.now());
    release();
    if (__todayConvQueues.get(key) === gate) __todayConvQueues.delete(key);
  };
  await prev.catch(() => {});
  try {
    // 排队期间已被取消的请求不再发往上游
    if (args?.signal?.aborted) throw makeUpstreamError("请求已取消", 499);
    // 最小间隔：与上一轮结束时间拉开至少 MIN_GAP（可取消）
    const lastEnd = __todayLastEndAt.get(key) || 0;
    const waitGap = __todayMinGapMs() - (Date.now() - lastEnd);
    if (waitGap > 0) await sleepSignalToday(waitGap, args?.signal);
    // 进入实际执行前再查一次冷却（排队期间可能有别的请求写入了冷却）
    const remCd2 = __todayCooldownRemainingMs(key);
    if (remCd2 > 0) {
      const e = makeUpstreamError(`Today 本地冷却中（还需 ${Math.ceil(remCd2 / 1000)} 秒），请稍后重试`, 429, "", "local_cooldown");
      e.retryAfterSec = Math.ceil(remCd2 / 1000);
      throw e;
    }
    // 整轮对话（切模型 → 发送 → 轮询收完回复）按账号串行
    return await __runTodayConversationInner({ ...args });
  } finally {
    releaseOnce();
  }
}

// 消费 text/event-stream 流，提取文本增量
async function readSimpleSseText(res, onDelta) {
  if (!res.body) return res.text().then((t) => t);
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  let full = "";
  const handleEvent = (raw) => {
    for (const line of raw.split(/\r?\n/)) {
      if (!line.startsWith("data:")) continue;
      const d = line.slice(5).trim();
      if (!d || d === "[DONE]") continue;
      try {
        const j = JSON.parse(d);
        const delta = j.delta?.content || j.content || j.text || j.message?.content || "";
        if (typeof delta === "string" && delta) {
          full += delta;
          onDelta?.(full, false);
        }
      } catch {}
    }
  };
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let idx;
    while ((idx = buf.search(/\r?\n\r?\n/)) >= 0) {
      const chunk = buf.slice(0, idx);
      buf = buf.slice(idx + (buf[idx] === "\r" ? 4 : 2));
      handleEvent(chunk);
    }
  }
  if (buf.trim()) handleEvent(buf);
  return full;
}

// 真流式 OpenAI 响应：立即返回 SSE 流，后台执行 runTask(onDelta)；onDelta(累积全文, 是否结束) 每次把新增部分实时推给客户端
function safeJoinText(c, tc) { return String(c || '') + (tc ? JSON.stringify(tc) : ''); }
// 计算可安全立即流出的前导纯文本长度（扣住可能的 <tool_call> / 代码围栏起点，避免半截工具 JSON 漏给客户端）
function safePlainPrefixLen(text, allowedNames) {
  const s = String(text || "");
  if (!allowedNames || !allowedNames.size) return s.length;
  let cut = s.length;
  // 大小写/空白不敏感地扣住工具调用标记起点：tool_call 标签、tool_calls JSON、tool_use 围栏
  const marks = [
    /<\s*tool[_ ]?call\b/i,
    /<\s*tool[_ ]?use\b/i,
    /\{\s*"tool_calls"/i,
    /```\s*(?:json\s*)?tool[_ ]?(?:call|use)\b/i,
    /```\s*(?:json\s*)?\s*\{\s*"tool_calls"/i,
  ];
  for (const re of marks) {
    const m = re.exec(s);
    if (m && m.index < cut) cut = m.index;
  }
  // ```json 围栏可能包裹 {"tool_calls":...}：若围栏内含 "tool_calls" 或尚未闭合，从围栏起点扣住
  const fenceRe = /```(?:json)?\s*/g;
  let fm;
  while ((fm = fenceRe.exec(s)) !== null) {
    const end = s.indexOf("```", fm.index + fm[0].length);
    const inside = end === -1 ? s.slice(fm.index + fm[0].length) : s.slice(fm.index + fm[0].length, end);
    if (end === -1 || /tool_calls/i.test(inside)) { if (fm.index < cut) cut = fm.index; }
  }
  // 行尾半个标记（如末尾 "<tool"）先扣住不吐
  const tailHold = Math.min(14, cut);
  const tail = s.slice(cut - tailHold, cut);
  const lt = tail.lastIndexOf("<");
  if (lt !== -1 && /^<(?:t(?:o(?:o(?:l(?:_(?:c(?:a(?:l(?:l)?)?)?)?)?)?)?)?)?$/i.test(tail.slice(lt))) {
    cut = cut - tailHold + lt;
  }
  return cut;
}

function buildStreamingOpenAiResponse({ model, runTask, promptTokens = 0, allowedNames = null, toolChoice = "auto" }) {
  const id = `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 28)}`;
  const created = Math.floor(Date.now() / 1000);
  const enc = new TextEncoder();
  const outPrompt = Math.max(1, Number(promptTokens) || 1);
  const canTools = Boolean(allowedNames && allowedNames.size) && toolChoice !== "none";
  const streamCancel = new AbortController();
  const streamObj = new ReadableStream({
    // v1.0.13 重大修复：start 绝不能 await 整个 runTask！
    // WHATWG Streams 中 start Promise 未 resolve 前，消费者 reader.read() 会被挂起，所有 enqueue 帧全部攒到最后一次性吐出（ttft≈ms, flow=1）。
    cancel() {
      try { streamCancel.abort(new Error("客户端已断开")); } catch {}
    },
    start(controller) {
      let closed = false;
      const send = (obj) => {
        if (closed) return;
        try { controller.enqueue(enc.encode(`data: ${JSON.stringify(obj)}\n\n`)); } catch { closed = true; }
      };
      const base = { id, object: "chat.completion.chunk", created, model };
      send({ ...base, choices: [{ index: 0, delta: { role: "assistant" }, finish_reason: null }], usage: { prompt_tokens: outPrompt, completion_tokens: 0, total_tokens: outPrompt } });
      let sentPlain = "";
      const sendDelta = (deltaObj) => send({ ...base, choices: [{ index: 0, delta: deltaObj, finish_reason: null }] });

      const pushPlainUpTo = (target) => {
        const t = String(target || "");
        if (!t) return;
        // 增量追加：仅在严格前缀扩展时发差集（已发出的内容无法撤回，绝不错位重发）
        if (t.startsWith(sentPlain)) {
          const delta = t.slice(sentPlain.length);
          if (delta) sendDelta({ content: delta });
          sentPlain = t;
        }
      };

      const onDelta = (accText) => {
        const s0 = String(accText || "");
        if (!s0) return;
        // v1.0.28：先剥离/扣住 <think> 推理段，绝不把思考过程流给界面
        const s = stripThinkForStream(s0);
        if (!s) return;
        if (!canTools) {
          pushPlainUpTo(s);
        } else {
          // 工具模式：若当前累积文本仍像「拒绝扮演/口头承诺」的话术，先扣住不吐（等最终结果或纠正重试）
          if (isPersonaRefusalPrefix(s)) return;
          // 先推安全前导文本（保留代码/工具标记之前的内容流式体验）
          const safeLen = safePlainPrefixLen(s, allowedNames);
          if (safeLen > sentPlain.length) pushPlainUpTo(s.slice(0, safeLen));
        }
      };

      // 异步任务脱离 start 立即执行，start 同步返回让首帧与后续增量即刻下发
      (async () => {
        try {
          const result = await runTask(onDelta, streamCancel.signal);
          const rawText = String(result?.text || "");
          const text = stripThinkTags(rawText);
          const pt = Math.max(1, Number(result?.promptTokens) || outPrompt);
          const { content, toolCalls } = canTools ? extractToolCalls(text, allowedNames) : { content: text, toolCalls: null };
          const finishReason = toolCalls ? "tool_calls" : "stop";
          const plainFinal = String(content || "");
          if (plainFinal.length > sentPlain.length) {
            if (plainFinal.startsWith(sentPlain)) {
              sendDelta({ content: plainFinal.slice(sentPlain.length) });
            } else {
              // 前导文本与最终纯文本前缀不一致（极罕见：流式扣住点与最终剔除工具块后的文本错位）。
              // 只追加「不含任何工具标记」的剩余差集，绝不把可能从工具块中间截出的半截 JSON 吐给客户端；
              // 工具块本身会由下方 tool_calls 帧完整下发，不重复。
              const extra = plainFinal.slice(sentPlain.length);
              if (extra.trim() && !/<\s*tool[_ ]?(?:call|use)\b|"tool_calls"/i.test(extra)) sendDelta({ content: extra });
            }
          }
          if (toolCalls) {
            for (let i = 0; i < toolCalls.length; i++) {
              const tc = toolCalls[i];
              sendDelta({ tool_calls: [{ index: i, id: tc.id, type: "function", function: { name: tc.function.name, arguments: "" } }] });
              const argsStr = tc.function.arguments || "{}";
              for (let p = 0; p < argsStr.length; p += 200) {
                sendDelta({ tool_calls: [{ index: i, function: { arguments: argsStr.slice(p, p + 200) } }] });
              }
            }
          }
          const ct = estimateTokenCount(text) || 1;
          send({ ...base, choices: [{ index: 0, delta: {}, finish_reason: finishReason }] });
          send({ ...base, choices: [], usage: { prompt_tokens: pt, completion_tokens: ct, total_tokens: pt + ct } });
        } catch (e) {
          const st = Number(e?.status) || 502;
          const msg = String(e?.message || e || "Today 请求失败").slice(0, 300);
          // 流内错误帧只带真实 status/code，不带 resets_in_seconds / headers.retry-after：
          // 避免宿主把 30s 当作厂商承诺冷却写进路由冷却表，误伤账号或整池等待。
          const errObj = st === 429
            ? { message: msg, type: "rate_limit_error", code: "rate_limit_error", status: 429 }
            : (st >= 400 && st < 500
              ? { message: msg, type: "invalid_request_error", code: e?.code || e?.upstreamCode || "upstream_error", status: st }
              : { message: /（HTTP\s*\d+）/.test(msg) ? msg : `${msg}（HTTP ${st}）`, type: "upstream_error", code: e?.code || "upstream_error", status: st });
          send({ error: errObj });
        } finally {
          closed = true;
          try { controller.enqueue(enc.encode("data: [DONE]\n\n")); } catch {}
          try { controller.close(); } catch {}
        }
      })();
    },
  });
  return new Response(streamObj, {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", Connection: "keep-alive" },
  });
}

function buildOpenAiResponse({ text, model, stream, status = 200, allowedNames = null, toolChoice = "auto", promptTokens = 0 }) {
  const id = `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 28)}`;
  const created = Math.floor(Date.now() / 1000);
  const cleanText = stripThinkTags(text);
  const { content, toolCalls } = toolChoice === "none" ? { content: cleanText || "", toolCalls: null } : extractToolCalls(cleanText, allowedNames);
  const finishReason = toolCalls ? "tool_calls" : "stop";
  const approxTokens = Math.ceil(String(text || "").length / 3);
  if (!stream) {
    return new Response(JSON.stringify({
      id, object: "chat.completion", created, model,
      choices: [{
        index: 0,
        message: { role: "assistant", content: content || null, ...(toolCalls ? { tool_calls: toolCalls } : {}) },
        finish_reason: finishReason,
      }],
      usage: { prompt_tokens: Math.max(1, Number(promptTokens) || estimateTokenCount(text)), completion_tokens: approxTokens, total_tokens: Math.max(1, Number(promptTokens) || estimateTokenCount(text)) + approxTokens },
    }), { status, headers: { "Content-Type": "application/json; charset=utf-8" } });
  }
  const enc = new TextEncoder();
  const streamObj = new ReadableStream({
    start(controller) {
      const send = (obj) => controller.enqueue(enc.encode(`data: ${JSON.stringify(obj)}\n\n`));
      const base = { id, object: "chat.completion.chunk", created, model };
      send({ ...base, choices: [{ index: 0, delta: { role: "assistant" }, finish_reason: null }] });
      if (toolCalls) {
        for (let i = 0; i < toolCalls.length; i++) {
          const tc = toolCalls[i];
          send({
            ...base,
            choices: [{ index: 0, delta: { tool_calls: [{ index: i, id: tc.id, type: "function", function: { name: tc.function.name, arguments: "" } }] }, finish_reason: null }],
          });
          for (let p = 0; p < tc.function.arguments.length; p += 200) {
            send({
              ...base,
              choices: [{ index: 0, delta: { tool_calls: [{ index: i, function: { arguments: tc.function.arguments.slice(p, p + 200) } }] }, finish_reason: null }],
            });
          }
        }
      } else {
        const s = content || "";
        for (let p = 0; p < s.length; p += 120) {
          send({ ...base, choices: [{ index: 0, delta: { content: s.slice(p, p + 120) }, finish_reason: null }] });
        }
      }
      send({ ...base, choices: [{ index: 0, delta: {}, finish_reason: finishReason }] });
      send({ ...base, choices: [], usage: { prompt_tokens: Math.max(1, Number(promptTokens) || estimateTokenCount(safeJoinText(content, toolCalls)) || 1), completion_tokens: Math.max(1, estimateTokenCount(text)), total_tokens: Math.max(1, Number(promptTokens) || estimateTokenCount(text)) + Math.max(1, estimateTokenCount(text)) } });
      controller.enqueue(enc.encode("data: [DONE]\n\n"));
      controller.close();
    },
  });
  return new Response(streamObj, {
    status,
    headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", Connection: "keep-alive" },
  });
}

function jsonErrorResponse(status, message, signIn, retryAfter = null, code = null) {
  return new Response(JSON.stringify({ error: { message, type: status === 429 ? "rate_limit_error" : (signIn === "expired" ? "authentication_error" : "api_error"), code: code || undefined, status } }), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...(signIn ? { "X-Magpie-Sign-In": signIn } : {}),
      ...(retryAfter ? { "Retry-After": String(retryAfter) } : {}),
    },
  });
}

// 内存中保存最近一次续期结果（key 为 uid/accountId/旧 RT），避免 Today 一次性 refreshCredential 在宿主写回延迟期间被并发重复消费
const latestRenewedMap = new Map();
function authIdentityKey(a) {
  return String(a?.uid || a?.accountId || a?.email || a?.metadata?.refreshCredential || (a?.refresh ? "rt_" + String(a.refresh).slice(-24) : (a?.access ? "at_" + String(a.access).slice(-24) : "none")));
}
async function getValidAuth(getAuth, forceRefresh = false, client = null) {
  const stored = await getAuth();
  if (!stored || stored.type !== "oauth") throw Object.assign(new Error("Today 账号未登录"), { status: 401, expired: true });
  const k = authIdentityKey(stored);
  const mem = latestRenewedMap.get(k);
  // 内存里刚换到的新凭证比磁盘新（磁盘 access 过期而内存未过期）时优先用内存，并顺带补写回宿主
  let cur = stored;
  if (mem && mem.refresh !== stored.refresh && Number(mem.expires || 0) > Date.now() + 30_000 && Number(stored.expires || 0) <= Number(mem.expires || 0)) {
    cur = mem;
    if (client?.auth?.set) { client.auth.set({ path: { id: PROVIDER_ID }, body: mem }).catch(() => {}); }
  } else {
    latestRenewedMap.delete(k);
  }
  const now = Date.now();
  if (!forceRefresh && cur.access && Number(cur.expires || 0) > now + 20_000) return cur;
  // 续期前先清理旧单飞（确保按新 refresh 单飞）；单飞内串行调用 handleRefresh
  const next = await handleRefresh(cur);
  if (next?.access) {
    latestRenewedMap.set(k, next);
    if (latestRenewedMap.size > 64) latestRenewedMap.delete(latestRenewedMap.keys().next().value);
    if (client?.auth?.set) {
      try { await client.auth.set({ path: { id: PROVIDER_ID }, body: next }); } catch {}
    }
  }
  return next || cur;
}

// ---------------------------------------------------------------------------
// 测试模型多账号并行：Magpie 的「测试模型」探针固定用首选账号发到插件（x-magpie-fallback: 1 + max_tokens:16）。
// 插件在本地识别这类探针请求，按轮询借用 plugin-auth.json 里其他已登录 Today 账号的 access token，
// 让一次测试多个模型时真正并行落在不同账号上（普通对话仍走宿主下发的账号，完全不变）。
// ---------------------------------------------------------------------------
function todayAuthFileCandidates() {
  const dirs = [];
  if (process.env.MAGPIE_CONFIG_DIR) dirs.push(process.env.MAGPIE_CONFIG_DIR);
  if (process.env.MAGPIE_HOME) dirs.push(process.env.MAGPIE_HOME);
  try { dirs.push(path.join(os.homedir(), ".config", "magpie")); } catch {}
  try { if (process.env.APPDATA) dirs.push(path.join(process.env.APPDATA, "magpie")); } catch {}
  try { if (process.env.LOCALAPPDATA) dirs.push(path.join(process.env.LOCALAPPDATA, "magpie")); } catch {}
  return Array.from(new Set(dirs.filter(Boolean))).map((d) => path.join(d, "plugin-auth.json"));
}
let __todayAuthSlotsCache = { at: 0, mtimeMs: -1, file: "", slots: [] };
function readJsonSafe(fp) {
  try { return JSON.parse(fs.readFileSync(fp, "utf8")); } catch { return null; }
}
function loadTodayAuthSlots() {
  const now = Date.now();
  if (now - __todayAuthSlotsCache.at < 1200 && __todayAuthSlotsCache.slots.length) return __todayAuthSlotsCache.slots;
  for (const fp of todayAuthFileCandidates()) {
    try {
      const st = fs.statSync(fp);
      if (__todayAuthSlotsCache.file === fp && __todayAuthSlotsCache.mtimeMs === st.mtimeMs && __todayAuthSlotsCache.slots.length) {
        __todayAuthSlotsCache.at = now;
        return __todayAuthSlotsCache.slots;
      }
      const all = readJsonSafe(fp);
      const slots = [];
      for (const [k, v] of Object.entries(all || {})) {
        if (k !== PROVIDER_ID && !k.startsWith(PROVIDER_ID + "#")) continue;
        if (!v || v.type !== "oauth" || !v.access) continue;
        slots.push({ ...v, __slotKey: k, __cfgDir: path.dirname(fp) });
      }
      if (slots.length) {
        __todayAuthSlotsCache = { at: now, mtimeMs: st.mtimeMs, file: fp, slots };
        return slots;
      }
    } catch {}
  }
  return __todayAuthSlotsCache.slots || [];
}

// 精确识别 Magpie「测试模型」探针（tinyBody）：x-magpie-fallback:1 + max_tokens:16 + 唯一一条 user 消息 "hi" + 无 tools。
// 注意：普通对话只要后面还有备选候选，网关同样会带 x-magpie-fallback:1（continuation.go withFallback），
// 因此绝不能只看 fallback 头，必须同时匹配 tinyBody 的精确消息形状。
function isTodayProbeRequest(init, body) {
  try {
    const h = init?.headers;
    let fb = "";
    if (h) {
      if (typeof h.get === "function") fb = String(h.get("x-magpie-fallback") || "");
      else {
        for (const k of Object.keys(h)) {
          if (k.toLowerCase() === "x-magpie-fallback") { fb = String(h[k] ?? ""); break; }
        }
      }
    }
    if (fb !== "1") return false;
    const mt = Number(body?.max_tokens ?? body?.max_completion_tokens ?? body?.max_output_tokens ?? 0);
    if (mt !== 16) return false;
    if (Array.isArray(body?.tools) && body.tools.length > 0) return false;
    if (body?.tool_choice && body.tool_choice !== "none") return false;
    const msgs = Array.isArray(body?.messages) ? body.messages : [];
    if (msgs.length !== 1) return false;
    if (String(msgs[0]?.role || "").toLowerCase() !== "user") return false;
    return textOfContent(msgs[0]?.content).trim() === "hi";
  } catch { return false; }
}

function todayBorrowFilters(slot, model) {
  const dir = slot?.__cfgDir || path.dirname(todayAuthFileCandidates()[0]);
  // 1) logins.json：主人在 Magpie 里关掉的账号（on:false）绝不借用
  const lj = readJsonSafe(path.join(dir, "logins.json"));
  const litems = Array.isArray(lj) ? lj : (Array.isArray(lj?.logins) ? lj.logins : []);
  const lrec = litems.find((x) => x && x.agent === "plugin:" + PROVIDER_ID && String(x.home || "") === String(slot.__slotKey || ""));
  if (lrec && (lrec.on === false || lrec.on === "false" || lrec.hidden)) return false;
  // 2) providers.json：accountModels 中若给该账号指定了模型范围，只借它有权限的模型
  const prov = readJsonSafe(path.join(dir, "providers.json"));
  const plist = Array.isArray(prov) ? prov : (prov?.providers || []);
  const prow = plist.find((x) => x && (x.id || x.key) === PROVIDER_ID);
  if (prow?.off === true) return false;
  if (model && Array.isArray(prow?.models) && prow.models.length && !prow.models.includes(model)) return false;
  const am = prow?.accountModels || {};
  for (const candKey of [slot.accountId, slot.email, slot.uid].map((v) => String(v || "").toLowerCase()).filter(Boolean)) {
    const list = am[candKey];
    if (Array.isArray(list) && list.length && model && !list.includes(model)) return false;
  }
  // 3) plugin-providers.json：该账号自身 models 列表非空且不含目标模型时不借
  const pp = readJsonSafe(path.join(dir, "plugin-providers.json"));
  const pplist = Array.isArray(pp) ? pp : (pp?.providers || []);
  const pprow = pplist.find((x) => x && (x.id || x.key) === PROVIDER_ID);
  const acctRow = (pprow?.accounts || []).find((a) => a && String(a.key || "") === String(slot.__slotKey || ""));
  if (acctRow && Array.isArray(acctRow.models) && acctRow.models.length && model && !acctRow.models.includes(model)) return false;
  return true;
}

let __todayProbeAcctCursor = 0;
function pickTodayBorrowAuth(hostCred, model = "") {
  try {
    const slots = loadTodayAuthSlots();
    if (!slots || slots.length < 2) return null;
    const now = Date.now();
    const hostKey = String(hostCred?.uid || hostCred?.accountId || "");
    const valid = slots.filter((s) => s && s.access && Number(s.expires || 0) > now + 20_000 && todayBorrowFilters(s, model));
    if (!valid.length) return null;
    // 非宿主账号排在前面优先用，宿主账号放最后用于第 N 路并发
    const others = valid.filter((s) => String(s.uid || s.accountId || "") !== hostKey);
    const hostSlots = valid.filter((s) => String(s.uid || s.accountId || "") === hostKey);
    const ordered = [...others, ...hostSlots];
    if (!ordered.length) return null;
    const pick = ordered[__todayProbeAcctCursor % ordered.length];
    __todayProbeAcctCursor = (__todayProbeAcctCursor + 1) % 1_000_000;
    if (!pick) return null;
    if (String(pick.uid || pick.accountId || "") === hostKey) return hostCred;
    return pick;
  } catch { return null; }
}

// 读取模型目录（按账号套餐实际 modelOptions 返回）
async function fetchLiveModels(cred, cfg) {
  await ensureOnboardingDone(cred, cfg);
  const headers = apiHeaders(cred.access, cfg);
  const mapPricingOptions = (opts) => (Array.isArray(opts) ? opts : []).filter((o) => o?.id).map((o) => {
    const sub = String(o?.display?.subtitle || "");
    const isSmartMode = String(o.id).startsWith("mode.");
    const rm = sub.match(/([0-9.]+)\s*(?:倍|[x×])/i);
    const rate = isSmartMode ? 0 : (rm ? Number(rm[1]) : 1);
    const isFree = /免费|\bfree\b/i.test(sub);
    const smartMeta = SMART_MODE_CN[o.id] || null;
    return {
      id: o.id,
      name: smartMeta ? smartMeta.name : (o?.display?.title || o.id),
      rate: isSmartMode ? 0 : (Number.isFinite(rate) && rate > 0 ? rate : 1),
      tagText: isSmartMode ? "智能调度" : (isFree ? "对话免费" : ""),
      isFree,
      subtitle: sub,
      disabled: o.disabled === true,
      contextWindow: Number(o.contextWindow || o.maxInputTokens || 200000),
    };
  });

  // 1) 优先新模型目录 /v1/model-services/catalog
  let catalogOk = false;
  let models = [];
  try {
    const rc = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/model-services/catalog`, { headers }, 15_000);
    if (rc.status === 401) {
      const e = makeUpstreamError("Today 模型目录读取返回 401", 401);
      e.expired = true;
      throw e;
    }
    if (rc.ok) {
      const jc = await rc.json().catch(() => null);
      const items = jc?.data?.official?.items;
      if (Array.isArray(items) && items.length) {
        catalogOk = true;
        models = items.filter((it) => it?.optionId).map((it) => {
          const desc = String(it.description || "");
          const isSmartMode = String(it.optionId).startsWith("mode.");
          const rm = desc.match(/([0-9.]+)\s*(?:倍|[x×])/i);
          const rate = isSmartMode ? 0 : (rm ? Number(rm[1]) : 1);
          const isFree = /免费|free/i.test(desc);
          const smartMeta = SMART_MODE_CN[it.optionId] || null;
          return {
            id: it.optionId,
            name: smartMeta ? smartMeta.name : (it.name || it.optionId),
            rate: isSmartMode ? 0 : (Number.isFinite(rate) && rate > 0 ? rate : 1),
            isFree,
            tagText: isFree ? "对话免费" : "",
            contextWindow: Number(it.contextWindow || it.context || 200000),
            disabled: it.disabled === true,
            subtitle: desc,
          };
        });
        // 合并 pricing/status 中额外的 mode.* 智能档位（失败不影响 catalog 模型）
        try {
          const pr = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/pricing/status`, { headers }, 12_000);
          if (pr.ok) {
            const pj = await pr.json();
            const pst = pj?.data?.status || pj?.status || pj || {};
            const extraModes = mapPricingOptions(pst?.modelOptions?.options).filter((m) => m.id.startsWith("mode."));
            for (const em of extraModes) {
              if (!models.some((m) => m.id === em.id)) models.push(em);
            }
          }
        } catch {}
      }
    }
  } catch (e) {
    if (e?.expired) throw e;
    catalogOk = false;
  }

  // 2) 回退原 /v1/pricing/status
  if (!catalogOk) {
    const r = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/pricing/status`, { headers }, 15_000);
    if (r.status === 401) {
      const e = makeUpstreamError("Today 模型目录读取返回 401", 401);
      e.expired = true;
      throw e;
    }
    if (!r.ok) throw makeUpstreamError(`读取模型目录失败 HTTP ${r.status}`, r.status);
    const j = await r.json();
    const st = j?.data?.status || j?.status || {};
    models = mapPricingOptions(st?.modelOptions?.options);
    if (!models.some((m) => m.id.startsWith("mode."))) {
      for (const m of FALLBACK_MODELS.filter((x) => x.id.startsWith("mode."))) models.unshift(m);
    }
    return { models, status: st };
  }

  if (!models.some((m) => m.id.startsWith("mode."))) {
    for (const m of FALLBACK_MODELS.filter((x) => x.id.startsWith("mode."))) models.unshift(m);
  }
  return { models, status: {} };
}

// 把模型列表转为 OpenCode provider.models 格式
function toProviderModels(list) {
  const out = {};
  for (const m of list) {
    const isSmartMode = String(m.id || "").startsWith("mode.");
    const rate = isSmartMode ? 0 : Number(m.rate || 0);
    const cleanName = (v) => String(v || "").replace(/[（(]\s*[0-9.]+\s*[x×倍]\s*[)）]/g, "").trim();
    const baseName = isSmartMode ? (SMART_MODE_CN[m.id]?.name || cleanName(m.name) || m.id) : (cleanName(m.name) || m.id);
    out[m.id] = {
      id: m.id,
      name: baseName,
      rate: rate > 0 ? rate : 0,
      rateWas: 0,
      tag: isSmartMode ? "智能调度" : (m.tagText || (m.isFree ? "对话免费" : "")),
      family: "today",
      release_date: "2026-01-01",
      attachment: false,
      reasoning: false,
      temperature: true,
      tool_call: true,
      limit: { context: Number(process.env.TODAY_REPORTED_CONTEXT_WINDOW || 190000), output: Number(m.output) > 0 ? Number(m.output) : 32768 },
      cost: { input: 0, output: 0 },
      modalities: { input: ["text"], output: ["text"] },
      options: {},
      headers: {},
    };
  }
  return out;
}

// usage / checkin：套餐用量纯文本行 + 成长积分查询与申报
function translatePlanLabel(p, cfg) {
  const k = String(p || "").trim().toLowerCase();
  if (cfg && cfg.region === "oversea") {
    const mapEn = { pro: "Pro 会员（国际区）", free: "免费版（国际区）", plus: "进阶版（国际区）", max: "旗舰版（国际区）", ultra: "至尊旗舰版（国际区）" };
    return mapEn[k] || "套餐（国际区）";
  }
  const mapCn = { pro: "Pro 会员", free: "免费版", plus: "进阶版", max: "旗舰版", ultra: "至尊旗舰版" };
  return mapCn[k] || "套餐";
}

const MONTH_NUM = { jan:1, feb:2, mar:3, apr:4, may:5, jun:6, jul:7, aug:8, sep:9, oct:10, nov:11, dec:12 };
function resetLabelCn(u) {
  const uText = u || {};
  let resetMs = 0;
  if (uText.resetAt) {
    const n = Number(uText.resetAt);
    if (Number.isFinite(n) && n > 0) resetMs = n < 1e12 ? n * 1000 : n;
    else { const t = Date.parse(String(uText.resetAt)); if (Number.isFinite(t)) resetMs = t; }
  }
  if (resetMs) {
    const bj = new Date(resetMs + 8 * 3600_000);
    return { label: `${bj.getUTCMonth() + 1}月${bj.getUTCDate()}日重置`, iso: new Date(resetMs).toISOString() };
  }
  const sub = String(uText.subtitle || "");
  const m = sub.match(/resets on\s+([A-Za-z]+)\s+(\d+)/i) || sub.match(/将于\s*(\d+)\s*月\s*(\d+)\s*日/);
  if (m) {
    const mn = /^\d+$/.test(m[1]) ? Number(m[1]) : MONTH_NUM[m[1].slice(0, 3).toLowerCase()];
    const dn = /^\d+$/.test(m[1]) ? Number(m[2]) : Number(m[2]);
    if (mn && dn) return { label: `${mn}月${dn}日重置`, iso: "" };
  }
  return { label: "按周期自动重置", iso: "" };
}

async function readRapport(access, cfg) {
  const res = await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/rapport`, { headers: apiHeaders(access, cfg) }, 12_000);
  if (res.status === 401) {
    const e = makeUpstreamError("Today 成长积分接口返回 401", 401);
    e.expired = true;
    throw e;
  }
  if (!res.ok) throw makeUpstreamError(`读取成长积分失败 HTTP ${res.status}`, res.status);
  const j = await res.json();
  const rp = j?.data?.rapport || {};
  const rawRules = Array.isArray(j?.data?.rules) ? j.data.rules : [];
  return {
    pts: Number(rp.currentPoints ?? 0) || 0,
    level: String(rp.currentLevel?.name || ""),
    rules: rawRules,
  };
}

function fmtDateCn(dStr) {
  const m = String(dStr || "").match(/([0-9]{4})[.\-/]([0-9]{1,2})[.\-/]([0-9]{1,2})/);
  if (!m) return "";
  return `${m[1]}-${String(Number(m[2])).padStart(2, "0")}-${String(Number(m[3])).padStart(2, "0")}`;
}

function isoFromDateLike(v) {
  if (v == null || v === "") return "";
  const n = Number(v);
  let d;
  if (Number.isFinite(n) && n > 0) d = new Date(n < 1e12 ? n * 1000 : n);
  else d = new Date(String(v));
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

async function handleUsage(getAuth, client = null) {
  try {
    let cred = await getValidAuth(getAuth, false, client);
    const cfg = regionConfigOf(cred);
    await ensureOnboardingDone(cred, cfg);
    let profile = await fetchAccountProfile(cred.access, cfg);
    if (!profile.pricing) {
      const refreshed = await handleRefresh(cred);
      cred = { ...cred, ...refreshed };
      const cfg2 = regionConfigOf(cred);
      await ensureOnboardingDone(cred, cfg2);
      const p2 = await fetchAccountProfile(cred.access, cfg2);
      profile = { user: p2.user || profile.user, pricing: p2.pricing };
    }
    const st = profile.pricing || {};
    const planLabel = translatePlanLabel(st.plan || "pro", cfg);
    const u = st.usage && typeof st.usage === "object" ? st.usage : null;
    const windows = [];

    // 纯文本行严格只含 { name, display, aside: true }
    const overallPct = Number(u?.progress);
    const leftPct = Number.isFinite(overallPct) ? Math.max(0, Math.round(100 - overallPct)) : 100;
    const rl = resetLabelCn(u || {});
    const resetCn = rl.label !== "按周期自动重置" || rl.iso ? rl.label : "";
    const resetIso = rl.iso || undefined;
    windows.push({
      name: "套餐额度",
      display: u ? "本周期剩余 " + leftPct + "%" + (resetCn ? " · " + resetCn : "") : "套餐待激活",
      aside: true,
    });

    // 有效期行（可选）
    let validDate = "";
    const mValidSub = String(u?.subtitle || "").match(/有效期至\s*([0-9]{4}[.\-/][0-9]{1,2}[.\-/][0-9]{1,2})/);
    if (mValidSub) validDate = fmtDateCn(mValidSub[1]);
    if (!validDate) {
      const candIso = isoFromDateLike(u?.currentPeriodEndAt || st?.currentPeriodEndAt || u?.trialEndsAt || st?.trialEndsAt);
      if (candIso) {
        const bj = new Date(Date.parse(candIso) + 8 * 3600_000);
        validDate = `${bj.getUTCFullYear()}-${String(bj.getUTCMonth() + 1).padStart(2, "0")}-${String(bj.getUTCDate()).padStart(2, "0")}`;
      }
    }
    if (validDate) {
      windows.push({ name: "有效期", display: "至 " + validDate + "（按月刷新）", aside: true });
    }

    // 成长积分行（读取失败不影响整体 usage）
    try {
      const rp = await readRapport(cred.access, cfg);
      const doneN = rp.rules.filter((r) => r?.status === "completed").length;
      const totalN = rp.rules.length;
      const disp = rp.level
        ? `当前 ${rp.pts} 分 · ${rp.level}（已完成 ${doneN}/${totalN} 项成长任务）`
        : `当前 ${rp.pts} 分（已完成 ${doneN}/${totalN} 项成长任务）`;
      windows.push({ name: "成长积分", display: disp, aside: true });
    } catch {}

    let balance;
    if (u) {
      const totalUsedText = String(u?.breakdown?.display?.totalUsedText || "");
      const mRem = totalUsedText.match(/剩余\s*[^，,]+/);
      const remPart = mRem ? mRem[0].trim() : `本周期剩余 ${leftPct}%`;
      balance = remPart + (resetCn ? " · " + resetCn : "");
    } else {
      balance = "套餐待激活（可点击立即签到自动完成新手引导）";
    }

    const info = extractUserInfo(profile.user);
    const userLabel = friendlyLabel(info, undefined, info.uid || cred.uid);

    // 修正历史 uid 乱码账号名与套餐徽标（只在宿主 scope 内通过官方 client.auth.set 写当前精确子槽）
    try {
      const curAccId = String(cred.accountId || "");
      const isUidName = /^[A-Za-z0-9]{20,}$/.test(curAccId) || (curAccId === String(cred.uid || "") && curAccId.length >= 16);
      const needPlanFix = Boolean(st.plan) && String(cred.metadata?.plan || "") !== planLabel;
      if ((isUidName || needPlanFix) && client?.auth?.set) {
        const friendlyAcc = friendlyLabel(info, isUidName ? undefined : cred.accountId, info.uid || cred.uid);
        if (friendlyAcc && (friendlyAcc !== curAccId || needPlanFix)) {
          const nextAuth = {
            ...cred,
            accountId: friendlyAcc,
            email: info.email || info.phoneMasked || cred.email || friendlyAcc,
            metadata: { ...(cred.metadata || {}), plan: planLabel },
          };
          await client.auth.set({ path: { id: PROVIDER_ID }, body: nextAuth }).catch(() => {});
        }
      }
    } catch {}

    return {
      plan: planLabel,
      user: userLabel,
      balance,
      ...(resetIso ? { until: resetIso } : {}),
      renew: st.accessPhase === "normal" ? "off" : "auto",
      windows,
      signIn: "kept",
    };
  } catch (e) {
    return {
      error: String(e?.message || e),
      signIn: e?.expired ? "expired" : "kept",
      windows: [],
    };
  }
}

const RAPPORT_ACTION_RULE_KEYS = {
  "notification-enabled": ["notification_enabled", "notification-enabled"],
  "discord-joined": ["discord_join_reported", "discord_joined", "discord-joined"],
};

async function handleCheckin(getAuth, client = null) {
  const soonIso = () => new Date(Date.now() + 30 * 60_000).toISOString();
  let cred;
  try {
    cred = await getValidAuth(getAuth, false, client);
  } catch (e) {
    return {
      outcome: "failed",
      signIn: e?.expired ? "expired" : "kept",
      message: "登录凭证暂不可用，稍后重试",
      until: soonIso(),
    };
  }
  const cfg = regionConfigOf(cred);
  await ensureOnboardingDone(cred, cfg);

  let before;
  try {
    before = await readRapport(cred.access, cfg);
  } catch (e) {
    const is401 = e?.status === 401 || e?.expired;
    return {
      outcome: "failed",
      signIn: is401 ? "expired" : "kept",
      message: is401 ? "登录已过期" : "成长积分读取失败，稍后重试",
      until: soonIso(),
    };
  }

  const actions = ["notification-enabled", "discord-joined"];
  const toReport = [];
  for (const action of actions) {
    const keys = RAPPORT_ACTION_RULE_KEYS[action] || [action];
    const matched = before.rules.filter((r) => r && keys.includes(r.key));
    const allCompleted = matched.length > 0 && matched.every((r) => r.status === "completed");
    if (!allCompleted) toReport.push(action);
  }

  for (let i = 0; i < toReport.length; i++) {
    if (i > 0) await sleep(600);
    try {
      await fetchWithTimeout(`${cfg.apiBaseUrl}/v1/rapport/actions/${toReport[i]}`, {
        method: "POST",
        headers: apiHeaders(cred.access, cfg, { "Content-Type": "application/json" }),
        body: "{}",
      }, 12_000);
    } catch {}
  }

  const nextAt = nextBeijingEarlyMorning();
  if (toReport.length > 0) {
    await sleep(600);
    try {
      const after = await readRapport(cred.access, cfg);
      const delta = Math.max(0, (after.pts || 0) - (before.pts || 0));
      if (delta > 0) {
        return {
          outcome: "claimed",
          credit: delta,
          message: "已领取成长积分 +" + delta + "（当前共 " + after.pts + " 分）",
          signIn: "kept",
          until: nextAt,
        };
      }
      return {
        outcome: "done",
        credit: 0,
        message: "成长任务积分已领（当前 " + after.pts + " 分），日常对话自动累积成长积分",
        signIn: "kept",
        until: nextAt,
      };
    } catch (e) {
      const is401 = e?.status === 401 || e?.expired;
      return {
        outcome: "failed",
        signIn: is401 ? "expired" : "kept",
        message: is401 ? "登录已过期" : "成长积分复核失败，稍后重试",
        until: soonIso(),
      };
    }
  }

  return {
    outcome: "done",
    credit: 0,
    message: "成长任务积分已领（当前 " + before.pts + " 分），日常对话自动累积成长积分",
    signIn: "kept",
    until: nextAt,
  };
}

// ---------------------------------------------------------------------------
// 登录方式 1：手机验证码（国内区 method:"code"）
// ---------------------------------------------------------------------------
function phoneOtpMethod() {
  return {
    type: "oauth",
    label: "Today 手机验证码登录（国内区）",
    prompts: [
      {
        type: "text", key: "phone", message: "手机号（11 位，可不带 +86）", placeholder: "13800138000",
        validate: (v) => {
          const p = String(v || "").replace(/^\+?86/, "").replace(/\s+/g, "").trim();
          return /^1\d{10}$/.test(p) ? undefined : "请输入 11 位中国大陆手机号";
        },
      },
    ],
    async authorize(inputs) {
      const phone = String(inputs?.phone || "").replace(/^\+?86/, "").replace(/\s+/g, "").trim();
      if (!/^1\d{10}$/.test(phone)) throw new Error("请输入有效的 11 位手机号");
      const cfg = REGIONS.cn;
      const fullPhone = `+86${phone}`;
      let res;
      try {
        res = await fetchWithTimeout(`${cfg.authBaseUrl}/api/auth/phone-number/send-otp`, {
          method: "POST",
          headers: authHeaders(cfg, { contentType: "application/json" }),
          body: JSON.stringify({ phoneNumber: phone }),
        }, 20_000);
      } catch (e) {
        throw new Error(`发送验证码网络失败: ${e?.message || e}`);
      }
      const txt = await res.text();
      if (!res.ok) throw new Error(`发送验证码失败 (HTTP ${res.status}): ${txt.slice(0, 200)}`);
      return {
        url: "",
        method: "code",
        instructions: `验证码已发送至 ${fullPhone}，请输入 6 位短信验证码完成登录（无需打开浏览器）。`,
        async callback(code) {
          try {
            const cleanCode = String(typeof code === "object" && code !== null ? (code.code || code.value || "") : code || "").trim();
            if (!cleanCode) return { type: "failed", error: "请输入短信验证码" };
            const vr = await fetchWithTimeout(`${cfg.authBaseUrl}/api/auth/phone-number/verify`, {
              method: "POST",
              headers: authHeaders(cfg, { contentType: "application/json" }),
              body: JSON.stringify({ phoneNumber: phone, code: cleanCode }),
            }, 20_000);
            const vtxt = await vr.text();
            let vj = null;
            try { vj = JSON.parse(vtxt); } catch {}
            const sessionToken = vj?.token || extractSessionToken(vr.headers.get("set-cookie") || "");
            if (!vr.ok || !sessionToken) {
              return { type: "failed", error: `验证码校验失败: ${vj?.message || vtxt.slice(0, 180)}` };
            }
            const got = await sessionToApiJwt({ sessionToken, cfg });
            await ensureOnboardingDone(got.access, cfg);
            const profile = await fetchAccountProfile(got.access, cfg);
            const base = mergeTokens({}, got, profile);
            base.accountId = base.accountId || phone;
            return { ...base, type: "success" };
          } catch (e) {
            return { type: "failed", error: `Today 登录失败: ${e?.message || e}` };
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 登录方式 2：独立 Google Chrome 网页登录（国内 / 国际可选 prompts）
// 打开官网登录页，CDP 轮询 Storage.getCookies 抓 better-auth.session_token，
// 抓到后自动关窗，callback 中换 API JWT 返回。
// ---------------------------------------------------------------------------
function chromeWebLoginMethod() {
  return {
    type: "oauth",
    label: "Today 独立 Chrome 网页登录（国内 / 国际）",
    prompts: [
      {
        type: "select", key: "region", message: "选择 Today 服务区",
        options: [
          { label: "国内区（todayai.cn）", value: "cn" },
          { label: "国际区（today.ai）", value: "oversea" },
        ],
      },
    ],
    async authorize(inputs) {
      const cfg = REGIONS[inputs?.region === "oversea" ? "oversea" : "cn"];
      const state = crypto.randomBytes(16).toString("hex");
      let taskResolve, taskReject;
      const task = new Promise((res, rej) => { taskResolve = res; taskReject = rej; });
      task.catch(() => {}); // 防未处理 rejection

      // 自开 Chrome，走独立临时 profile（位于 D:/MagpieData/chrome-login-tmp 或环境变量目录）
      let win = null;
      const pkce = makePkce();
      const redirectUri = cfg.oauthRedirectUri;
      const authUrl = buildAuthCodeUrl(cfg, { redirectUri, challenge: pkce.challenge, state });

      const loginJob = (async () => {
        try {
          win = await launchChromeWindow({ startUrl: authUrl, namespace: `today-${cfg.region}`, rootDir: process.env.MAGPIE_TODAY_DATA_DIR || "D:/MagpieData/today" });
          const deadline = Date.now() + 300_000;
          let sessionToken = "";
          let oauthCode = null;

          while (Date.now() < deadline) {
            // 优先检查页面是否已跳到 today-connector://auth/callback?code=...
            try {
              const r = await globalThis.fetch(`http://127.0.0.1:${win.port}/json/list`);
              const list = await r.json();
              for (const t of (Array.isArray(list) ? list : [])) {
                const u = String(t?.url || "");
                if (u.startsWith("today-connector://") && u.includes("code=")) {
                  oauthCode = new URL(u).searchParams.get("code");
                  if (oauthCode) break;
                }
              }
            } catch {}
            if (oauthCode) break;
            // 同时检查登录后写下的 session_token Cookie
            try {
              const cookies = await cdpGetCookies(win.port);
              for (const c of cookies) {
                if (/session_token$/i.test(c.name) && c.value) {
                  sessionToken = c.value;
                  break;
                }
              }
            } catch {}
            if (sessionToken) break;
            await new Promise((r) => setTimeout(r, 1200));
          }
          if (oauthCode) {
            const tok = await exchangeAuthCode({ code: oauthCode, verifier: pkce.verifier, redirectUri, clientId: cfg.webOauthClientId, cfg });
            await ensureOnboardingDone(tok.access, cfg);
            const profile = await fetchAccountProfile(tok.access, cfg);
            taskResolve({ got: tok, profile });
            return;
          }
          if (!sessionToken) throw new Error("Today 网页登录超时，未获取到 session_token");
          const got = await sessionToApiJwt({ sessionToken, cfg });
          await ensureOnboardingDone(got.access, cfg);
          const profile = await fetchAccountProfile(got.access, cfg);
          taskResolve({ got, profile });
        } catch (e) {
          taskReject(e);
        }
      })();
      loginJob.catch(() => {});

      return {
        url: "",
        method: "auto",
        opened: true,
        instructions: `已启动独立 Google Chrome 窗口，请在窗口内完成 Today（${cfg.region === "cn" ? "国内区" : "国际区"}）登录；登录成功后窗口会自动关闭。`,
        async callback() {
          try {
            const { got, profile } = await task;
            const base = mergeTokens({}, got, profile);
            return { ...base, type: "success" };
          } catch (e) {
            return { type: "failed", error: `Today 网页登录失败: ${e?.message || e}` };
          } finally {
            if (win) { await win.close().catch(() => {}); win = null; }
          }
        },
      };
    },
  };
}

// 本地回环监听（仅在授权期间存活，close() 关闭服务器）
function startLoopbackListener() {
  return new Promise((resolve, reject) => {
    let result = null;
    const srv = http.createServer((req, res) => {
      try {
        const u = new URL(req.url, "http://127.0.0.1");
        if (u.pathname === "/callback") {
          const code = u.searchParams.get("code");
          const error = u.searchParams.get("error");
          result = code ? { code } : { error: error || "missing code" };
          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end("<html><body style='font-family:sans-serif;padding:40px'>Today 授权已返回，可以关闭此页面。</body></html>");
        } else {
          res.writeHead(404); res.end();
        }
      } catch { res.writeHead(500); res.end(); }
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, get result() { return result; }, close: () => new Promise((r) => srv.close(() => r())) });
    });
    srv.on("error", reject);
  });
}

function makePkce() {
  const verifier = b64url(crypto.randomBytes(48));
  const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}

function buildAuthCodeUrl(cfg, { redirectUri, challenge, state }) {
  const u = new URL("/api/auth/oauth2/authorize", cfg.authBaseUrl);
  u.searchParams.set("client_id", cfg.webOauthClientId);
  u.searchParams.set("redirect_uri", redirectUri);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("scope", OAUTH_SCOPE);
  u.searchParams.set("state", state);
  u.searchParams.set("code_challenge", challenge);
  u.searchParams.set("code_challenge_method", "S256");
  u.searchParams.set("resource", cfg.audience);
  return u.href;
}

async function exchangeAuthCode({ code, verifier, redirectUri, clientId, cfg }) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: clientId,
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
    resource: cfg.audience,
  });
  const r = await fetchWithTimeout(`${cfg.authBaseUrl}/api/auth/oauth2/token`, {
    method: "POST", headers: authHeaders(cfg, { contentType: "application/x-www-form-urlencoded" }), body: body.toString(),
  }, 25_000);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error(`授权码换 token 失败 HTTP ${r.status}: ${j.message || j.error || ""}`);
  const rt = j.refresh_token || "";
  return {
    source: "oauth2",
    access: j.access_token,
    refresh: rt,
    refreshCredential: rt,
    expires: jwtExpiresAtMs(j.access_token, Date.now() + Number(j.expires_in || 3600) * 1000) - EXPIRY_SKEW_MS,
    oauthClientId: clientId,
    authBaseUrl: cfg.authBaseUrl,
    apiBaseUrl: cfg.apiBaseUrl,
    audience: cfg.audience,
    region: cfg.region,
  };
}

// 简单 CDP 命令发送（一次连接一次命令）
function cdpSendCommand(port, method, params = {}) {
  return new Promise(async (resolve, reject) => {
    let wsUrl = null;
    try {
      const r = await globalThis.fetch(`http://127.0.0.1:${port}/json/list`);
      const list = await r.json();
      const page = (list || []).find((t) => t.type === "page") || (list || [])[0];
      wsUrl = page?.webSocketDebuggerUrl;
      if (!wsUrl) {
        const v = await globalThis.fetch(`http://127.0.0.1:${port}/json/version`).then((x) => x.json());
        wsUrl = v.webSocketDebuggerUrl;
      }
    } catch (e) { return reject(e); }
    if (!globalThis.WebSocket) return reject(new Error("当前运行时无 WebSocket"));
    const ws = new globalThis.WebSocket(wsUrl);
    const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("CDP 超时")); }, 5000);
    ws.onopen = () => ws.send(JSON.stringify({ id: 1, method, params }));
    ws.onmessage = (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m.id === 1) {
          clearTimeout(timer);
          try { ws.close(); } catch {}
          resolve(m.result || {});
        }
      } catch {}
    };
    ws.onerror = (e) => { clearTimeout(timer); try { ws.close(); } catch {} reject(new Error("CDP 连接失败")); };
  });
}
async function cdpGetCookies(port) {
  const r = await cdpSendCommand(port, "Storage.getCookies", {});
  return r.cookies || [];
}
async function cdpNavigate(port, url) {
  await cdpSendCommand(port, "Page.navigate", { url });
}

// ---------------------------------------------------------------------------
// 登录方式 3：一键导入本机 Today 桌面端登录态
// 读取 ~/.config/today/credentials.*.json（只读！绝不写原文件），
// 用 refreshCredential 在线换新 accessToken 后返回凭证，绝不把过期 access 写槽。
// ---------------------------------------------------------------------------
function readLocalDesktopCredentials(preferRegion) {
  const dir = process.env.TODAY_DESKTOP_CONFIG_DIR || path.join(os.homedir(), ".config", "today");
  let files = [];
  try {
    files = fs.readdirSync(dir).filter((f) => /^credentials\..+\.json$/.test(f)).map((f) => path.join(dir, f));
  } catch {
    throw new Error(`未找到本机 Today 桌面端凭据目录 ${dir}`);
  }
  const records = [];
  for (const f of files) {
    try {
      const j = JSON.parse(fs.readFileSync(f, "utf8"));
      if (j?.refreshCredential && j?.user?.id) records.push({ ...j, _file: f });
    } catch {}
  }
  if (!records.length) throw new Error(`在 ${dir} 中未读到有效的 credentials.*.json`);
  records.sort((a, b) => (preferRegion && a.region === preferRegion ? -1 : 0) - (preferRegion && b.region === preferRegion ? -1 : 0));
  return records;
}

function desktopImportMethod() {
  return {
    type: "oauth",
    label: "一键导入本机 Today 桌面端登录态（refreshCredential 在线换票）",
    prompts: [
      {
        type: "select", key: "region", message: "选择导入哪个区的桌面端登录态",
        options: [
          { label: "国内区（cn，auth.todayai.cn）", value: "cn" },
          { label: "国际区（oversea，auth.today.ai）", value: "oversea" },
        ],
      },
    ],
    async authorize(inputs) {
      const region = inputs?.region === "oversea" ? "oversea" : "cn";
      return {
        url: "",
        method: "auto",
        instructions: "正在只读读取本机 ~/.config/today/credentials.*.json，并用 refreshCredential 在线换取新的 accessToken…",
        async callback() {
          try {
            const records = readLocalDesktopCredentials(region);
            // 先尝试指定 region 的记录，失败再尝试另一条（兼容本机仅有一区凭证的情况）
            const ordered = [
              ...records.filter((r) => r.region === region),
              ...records.filter((r) => r.region !== region),
            ];
            let lastErr = null;
            for (const rec of ordered) {
              try {
                const cfg = {
                  ...(REGIONS[rec.region] || REGIONS.cn),
                  authBaseUrl: rec.authBaseUrl || (REGIONS[rec.region] || REGIONS.cn).authBaseUrl,
                  apiBaseUrl: rec.apiBaseUrl || (REGIONS[rec.region] || REGIONS.cn).apiBaseUrl,
                  audience: rec.audience || (REGIONS[rec.region] || REGIONS.cn).audience,
                  oauthClientId: rec.oauthClientId || (REGIONS[rec.region] || REGIONS.cn).oauthClientId,
                };
                const got = await refreshOAuth2Credential({
                  refreshCredential: rec.refreshCredential,
                  clientId: rec.oauthClientId || cfg.oauthClientId,
                  cfg,
                });
                await ensureOnboardingDone(got.access, cfg);
                const profile = await fetchAccountProfile(got.access, cfg);
                const merged = mergeTokens({}, got, profile);
                merged.email = merged.email || rec.user?.email;
                merged.uid = merged.uid || (rec.user?.id ? String(rec.user.id) : merged.uid);
                merged.metadata.desktopSourceFile = rec._file;
                // 若发生了 RT 轮换，额外备份到数据目录便于审计恢复（绝不改 ~/.config/today 原文件）
                if (got.refresh !== rec.refreshCredential) {
                  try {
                    const bakDir = path.join(dataDir(), "rotated-backups");
                    fs.mkdirSync(bakDir, { recursive: true });
                    fs.writeFileSync(path.join(bakDir, `rotated-${got.region}-${Date.now()}.json`), JSON.stringify({
                      ...rec, refreshCredential: got.refresh, accessToken: got.access, accessTokenExpiresAt: got.expires + EXPIRY_SKEW_MS,
                    }, null, 2), { mode: 0o600 });
                  } catch {}
                }
                return { ...merged, type: "success" };
              } catch (e) { lastErr = e; }
            }
            return { type: "failed", error: `本机桌面端 refreshCredential 换票失败（可能已被桌面端轮换，请在桌面端重新登录后再导入）：${lastErr?.message || "未知错误"}` };
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 登录方式 4：粘贴 Session Cookie 或 refreshCredential / accessToken 登录
// ---------------------------------------------------------------------------
function pasteCredentialMethod() {
  return {
    type: "oauth",
    label: "Today 粘贴 Session Cookie / refreshCredential 登录",
    prompts: [
      {
        type: "select", key: "region", message: "服务区",
        options: [
          { label: "国内区（todayai.cn）", value: "cn" },
          { label: "国际区（today.ai）", value: "oversea" },
        ],
      },
      { type: "password", key: "credential", message: "粘贴 better-auth.session_token Cookie、43 位 refreshCredential 或有效 JWT（可选填 client_id）",
        placeholder: "__Secure-better-auth.session_token=... 或 refreshCredential", validate: (v) => String(v || "").trim() ? undefined : "请粘贴凭证" },
    ],
    async authorize(inputs) {
      const cfg = REGIONS[inputs?.region === "oversea" ? "oversea" : "cn"];
      const raw = String(inputs?.credential || "").trim();
      return {
        url: "",
        method: "auto",
        instructions: "正在校验粘贴的 Today 凭证并换取 API accessToken…",
        async callback() {
          try {
            // 1) Cookie / session token
            if (raw.includes("session_token") || (!raw.startsWith("eyJ") && raw.length > 50)) {
              const st = extractSessionToken(raw);
              try {
                const got = await sessionToApiJwt({ sessionToken: st, cfg });
                await ensureOnboardingDone(got.access, cfg);
                const profile = await fetchAccountProfile(got.access, cfg);
                return { ...mergeTokens({}, got, profile), type: "success" };
              } catch (e) {
                // 若不是 session 而是长 refreshCredential，继续走 OAuth2 换票
                if (e?.status !== 400 && e?.status !== 401 && raw.includes("session_token")) throw e;
              }
            }
            // 2) OAuth2 refreshCredential（43 位不透明 token）
            if (!raw.startsWith("eyJ")) {
              const got = await refreshOAuth2Credential({ refreshCredential: raw, clientId: cfg.oauthClientId, cfg });
              await ensureOnboardingDone(got.access, cfg);
              const profile = await fetchAccountProfile(got.access, cfg);
              return { ...mergeTokens({}, got, profile), type: "success" };
            }
            // 3) 直接粘贴 JWT accessToken（必须未过期）
            const exp = jwtExpiresAtMs(raw, 0);
            if (exp <= Date.now() + 5000) throw new Error("粘贴的 JWT accessToken 已过期，请改用 refreshCredential 或 Session Cookie");
            const cfg2 = regionFromCred({ metadata: {} });
            void cfg2;
            await ensureOnboardingDone(raw, cfg);
            const profile = await fetchAccountProfile(raw, cfg);
            const got = {
              source: "oauth2", access: raw, refresh: "", refreshCredential: "", expires: exp - EXPIRY_SKEW_MS,
              oauthClientId: cfg.oauthClientId, authBaseUrl: cfg.authBaseUrl, apiBaseUrl: cfg.apiBaseUrl, audience: cfg.audience, region: cfg.region,
            };
            return { ...mergeTokens({}, got, profile), type: "success" };
          } catch (e) {
            return { type: "failed", error: `Today 凭证校验失败: ${e?.message || e}` };
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 插件工厂：仅导出这一个插件工厂函数（辅助函数挂到 _internal 普通对象）
// ---------------------------------------------------------------------------
export async function TodayPlugin(input = {}, options = {}) {
  const client = input?.client || options?.client;
  const defaultModels = toProviderModels(FALLBACK_MODELS);
  return {
    async config(config) {
      config.provider ??= {};
      const was = config.provider[PROVIDER_ID] ?? {};
      config.provider[PROVIDER_ID] = { name: PROVIDER_NAME, npm: "@ai-sdk/openai-compatible", api: REGIONS.cn.apiBaseUrl, ...was, models: { ...defaultModels, ...(was.models ?? {}) } };
    },
    provider: {
      id: PROVIDER_ID,
      npm: "@ai-sdk/openai-compatible",
      name: PROVIDER_NAME,
      api: REGIONS.cn.apiBaseUrl,
      async models(provider, { auth } = {}) {
        if (!auth || auth.type !== "oauth") return provider.models || defaultModels;
        try {
          const cred = await getValidAuth(async () => auth, false, client);
          const cfg = regionConfigOf(cred);
          const { models } = await fetchLiveModels(cred, cfg);
          if (!models.length) return provider.models || defaultModels;
          const out = toProviderModels(models);
          // 保留 Magpie 配置里已有的同名模型附加字段
          for (const [k, v] of Object.entries(provider.models || {})) {
            if (out[k]) {
              // 合并旧的上下文/模态等配置字段，但倍率与中文显示名始终以插件最新计算的为准
              out[k] = { ...out[k], ...v, name: out[k].name, rate: out[k].rate, tag: out[k].tag || "", id: k };
            }
          }
          return out;
        } catch (e) {
          const err = new Error(e?.message || String(e));
          err.signIn = e?.expired ? "expired" : "kept";
          if (e?.expired) throw err;
          return provider.models || defaultModels;
        }
      },
    },
    auth: {
      provider: PROVIDER_ID,
      refreshLead: REFRESH_LEAD_MS,
      methods: [
        phoneOtpMethod(),
        chromeWebLoginMethod(),
        desktopImportMethod(),
        pasteCredentialMethod(),
      ],
      async refresh(auth) {
        return handleRefresh(auth);
      },
      async usage(getAuth) {
        return handleUsage(getAuth, client);
      },
      async checkin(getAuth, options) {
        await __checkinPace(PROVIDER_ID, options, null);
        return handleCheckin(getAuth, client);
      },
      async loader(getAuth) {
        return {
          baseURL: `${REGIONS.cn.apiBaseUrl}/v1`,
          apiKey: "today",
          async fetch(input, init = {}) {
            let url = "";
            if (typeof input === "string") url = input;
            else if (input instanceof URL) url = input.href;
            else url = input?.url || "";

            // 非聊天请求（如 /models）直接透传到区域 API 并带当前 access token
            const pathname = (() => { try { return new URL(url).pathname; } catch { return url; } })();
            if (!/\/chat\/completions\/?$/.test(pathname)) {
              if (/\/models\/?$/.test(pathname)) {
                try {
                  const cred = await getValidAuth(getAuth, false, client);
                  const cfg = regionConfigOf(cred);
                  const { models } = await fetchLiveModels(cred, cfg);
                  return new Response(JSON.stringify({
                    object: "list",
                    data: models.map((m) => ({ id: m.id, object: "model", created: 1767225600, owned_by: "today" })),
                  }), { status: 200, headers: { "Content-Type": "application/json" } });
                } catch {
                  return new Response(JSON.stringify({
                    object: "list",
                    data: FALLBACK_MODELS.map((m) => ({ id: m.id, object: "model", created: 1767225600, owned_by: "today" })),
                  }), { status: 200, headers: { "Content-Type": "application/json" } });
                }
              }
              const cred0 = await getValidAuth(getAuth, false, client).catch(() => null);
              if (cred0) await ensureOnboardingDone(cred0, regionConfigOf(cred0));
              const target = `${REGIONS.cn.apiBaseUrl}${pathname}`;
              return globalThis.fetch(target, { ...(init || {}), headers: { ...(init?.headers || {}), ...(cred0 ? { Authorization: `Bearer ${cred0.access}` } : {}) } });
            }

            let body = {};
            try {
              const raw = typeof init?.body === "string" ? init.body : input instanceof Request ? await input.clone().text() : "{}";
              body = JSON.parse(raw || "{}");
            } catch {
              return jsonErrorResponse(400, "请求体不是有效 JSON");
            }
            // 网关跨供应商/跨账号回退到本插件时会带 X-Magpie-Fallback: 1（见宿主 gateway.go withFallback → provider.FallbackHeader）。
            // 此类请求容易受到 Today 主会话跨轮记忆污染（例如主会话里的暗号或旧任务串入回退请求），启用无状态会话隔离边界。
            try {
              const _h = init?.headers || (input instanceof Request ? input.headers : null);
              const _fb = _h?.get ? (_h.get("x-magpie-fallback") || _h.get("X-Magpie-Fallback")) : (_h?.["x-magpie-fallback"] || _h?.["X-Magpie-Fallback"]);
              if (String(_fb || "") === "1") body.__isFallback = true;
            } catch {}
            let cred;
            try {
              cred = await getValidAuth(getAuth, false, client);
            } catch (e) {
              return jsonErrorResponse(e?.status || 401, e?.message || "Today 登录已失效", e?.expired ? "expired" : "kept");
            }
            const cfg = regionConfigOf(cred);
            const model = body.model || "mode.balanced";
            const stream = body.stream === true;

            // 测试模型探针：按轮询借用其他已开启且支持该模型的账号并行；普通对话 activeCred === cred
            let activeCred = cred;
            const probeReq = isTodayProbeRequest(init, body);
            if (probeReq) {
              try {
                const borrowed = pickTodayBorrowAuth(cred, model);
                if (borrowed && borrowed !== cred) {
                  activeCred = borrowed;
                  try { client?.app?.log?.({ body: { service: "today", message: `测试模型并行：使用账号 ${borrowed.accountId || borrowed.uid}` } })?.catch?.(() => {}); } catch {}
                }
              } catch {}
            }

            const reqSignal0 = init?.signal || (input instanceof Request ? input.signal : undefined);
            const __hasTools = Array.isArray(body.tools) && body.tools.length > 0 &&
              !(body.tool_choice === "none" || (body.tool_choice && typeof body.tool_choice === "object" && String(body.tool_choice.type || "").toLowerCase() === "none"));
            const runOnce = async (c, bOverride) => runTodayConversation({
              body: bOverride || body, model, access: c.access, auth: c, cfg: regionConfigOf(c),
              signal: reqSignal0, isProbe: probeReq,
              expectToolHint: __hasTools, expectToolNames: __hasTools ? new Set(body.tools.map((t) => (t.function || t)?.name).filter(Boolean)) : null,
            });

            const allowedNames = Array.isArray(body.tools) ? new Set(body.tools.map((t) => (t.function || t)?.name).filter(Boolean)) : null;
            const promptCharsEst = estimateTokenCount(buildTodayPrompt(body));
            const runOnceArgs = (c) => ({
              body, model, access: c.access, auth: c, cfg: regionConfigOf(c),
              signal: init?.signal || (input instanceof Request ? input.signal : undefined),
            });
            try {
              if (stream) {
                const tcNone = body.tool_choice === "none" || (body.tool_choice && typeof body.tool_choice === "object" && String(body.tool_choice.type || "").toLowerCase() === "none");
                const effToolChoice = tcNone ? "none" : ((Array.isArray(body.tools) && body.tools.length > 0) ? body.tool_choice || "auto" : "none");
                return buildStreamingOpenAiResponse({
                  model,
                  promptTokens: promptCharsEst,
                  allowedNames: effToolChoice === "none" ? null : allowedNames,
                  toolChoice: effToolChoice,
                  runTask: (onDelta, streamSignal) => {
                    const reqSignal = combineAbortSignals(init?.signal || (input instanceof Request ? input.signal : undefined), streamSignal);
                    const attempt = (c, cb, b) => runTodayConversation({
                      body: b || body, model, access: c.access, auth: c, cfg: regionConfigOf(c), signal: reqSignal, onDelta: cb, isProbe: probeReq,
                      expectToolHint: effToolChoice !== "none", expectToolNames: effToolChoice !== "none" ? allowedNames : null,
                    });
                    const runWith = (cb, b) => {
                      const attemptHostWithRenew = () => attempt(cred, cb, b).catch(async (e2) => {
                        if (reqSignal?.aborted) throw e2;
                        if (e2?.status === 401 || e2?.expired) {
                          const renewed = await handleRefresh(cred);
                          return attempt({ ...cred, ...renewed }, cb, b);
                        }
                        throw e2;
                      });
                      if (activeCred === cred) {
                        return attempt(cred, cb, b).catch(async (e) => {
                          if (reqSignal?.aborted) throw e;
                          if (e?.status === 401 || e?.expired) {
                            const renewed = await handleRefresh(cred);
                            return attempt({ ...cred, ...renewed }, cb, b);
                          }
                          throw e;
                        });
                      }
                      // 借用账号出错：只要还没向客户端吐出正文且非主动取消，就回退宿主账号重跑，避免误伤首选账号
                      let emittedText = false;
                      const trackingDelta = (t, fin) => { if (t) emittedText = true; cb?.(t, fin); };
                      return attempt(activeCred, trackingDelta, b).catch(async (e) => {
                        if (reqSignal?.aborted || e?.status === 499 || emittedText) throw e;
                        return attemptHostWithRenew();
                      });
                    };
                    return (async () => {
                      let emitted = false;
                      // 被外层扣住的拒绝/口头空话不算已发出，否则纠正重试永远不会触发
                      const track = (t, fin) => { if (t && !isPersonaRefusalPrefix(t) && !isNonActionFinalReply(t)) emitted = true; onDelta?.(t, fin); };
                      let result = await runWith(track, body);
                      const lastRoleS = [...(body.messages || [])].reverse().find((m) => m && m.role !== "system" && m.role !== "developer")?.role;
                      const canRetryTools = effToolChoice !== "none" && allowedNames && allowedNames.size > 0;
                      // 工具结果刚回传时（lastRoleS==='tool'），若模型仍只回「让我来看看」等空头承诺，允许纠正（默认 1 轮防请求放大）
                      let curBody = body;
                      const maxToolRounds = __toolCorrectionMaxRounds();
                      for (let round = 0; round < maxToolRounds && canRetryTools && !emitted; round++) {
                        const chk = extractToolCalls(result?.text || "", allowedNames);
                        const cleanT = stripThinkTags(result?.text || "").trim();
                        if (chk.toolCalls) break;
                        const badReply = isNonActionFinalReply(chk.content || cleanT);
                        if (!badReply) break;
                        __todayWarn(`流式工具模式第 ${round + 1} 次纠正重试：模型未产出工具调用而是空话/拒答`);
                        try {
                          curBody = __withCorrectiveTail(curBody);
                          await sleepSignal(__toolCorrectionDelayMs(), undefined);
                          result = await runWith(track, curBody);
                        } catch (retryErr) {
                          if (retryErr?.status === 499) throw retryErr;
                          __todayWarn(`流式纠正重试失败：${retryErr?.message || retryErr}`);
                          break;
                        }
                      }
                      // 最终兜底：清洗后仍是空话/拒答且没吐给客户端任何内容，也不含工具调用 → 返回明确非 200，绝不把「抱歉」当答案
                      const finalChk = extractToolCalls(result?.text || "", allowedNames);
                      if (canRetryTools && !emitted && !finalChk.toolCalls && isNonActionFinalReply(finalChk.content || result?.text || "")) {
                        throw makeUpstreamError("Today 工具模式：模型未产出工具调用或有效回答（多次纠正后仍返回空话/拒答），已拦截不当正文返回，请重试或换模型", 503, "", "tool_bridge_refused");
                      }
                      // 统一剥掉 think 标签再交回 buildStreaming 输出
                      return { ...result, text: stripThinkTags(result?.text || "") };
                    })();
                  },
                });
              }
              const hostNonStream = async () => {
                try { return await runOnce(cred); }
                catch (e2) {
                  if (reqSignal0?.aborted || e2?.status === 499) throw e2;
                  if (e2?.status === 401 || e2?.expired) {
                    const renewed = await handleRefresh(cred);
                    return runOnce({ ...cred, ...renewed });
                  }
                  throw e2;
                }
              };
              let result;
              try {
                result = await runOnce(activeCred);
              } catch (e) {
                if (reqSignal0?.aborted || e?.status === 499) throw e;
                if (activeCred !== cred) {
                  // 借用账号任何失败（429/5xx/超时/401）都回退宿主账号，不让探针失败算到宿主头上
                  result = await hostNonStream();
                } else if (e?.status === 401 || e?.expired) {
                  const renewed = await handleRefresh(cred);
                  result = await runOnce({ ...cred, ...renewed });
                } else throw e;
              }

              const tcNoneNS = body.tool_choice === "none" || (body.tool_choice && typeof body.tool_choice === "object" && String(body.tool_choice.type || "").toLowerCase() === "none");
              const lastRoleNS = [...(body.messages || [])].reverse().find((m) => m && m.role !== "system" && m.role !== "developer")?.role;
              const canRetryNS = !tcNoneNS && allowedNames && allowedNames.size > 0;
              let curBodyNS = body;
              const maxToolRoundsNS = __toolCorrectionMaxRounds();
              for (let round = 0; round < maxToolRoundsNS && canRetryNS; round++) {
                const firstCheck = extractToolCalls(result?.text || "", allowedNames);
                if (firstCheck.toolCalls) break;
                const cleanNS = stripThinkTags(result?.text || "").trim(); if (!isNonActionFinalReply(cleanNS)) break;
                __todayWarn(`非流式工具模式第 ${round + 1} 次纠正重试：模型未产出工具调用而是空话/拒答`);
                try {
                  curBodyNS = __withCorrectiveTail(curBodyNS);
                  await sleepSignal(__toolCorrectionDelayMs(), undefined);
                  result = await runOnce(activeCred, curBodyNS);
                } catch (retryErr) {
                  if (retryErr?.status === 499) throw retryErr;
                  __todayWarn(`非流式纠正重试失败：${retryErr?.message || retryErr}`);
                  break;
                }
              }
              if (canRetryNS) {
                const reCheck = extractToolCalls(result?.text || "", allowedNames);
                if (!reCheck.toolCalls && isNonActionFinalReply(reCheck.content || result?.text || "")) {
                  return jsonErrorResponse(503, "Today 工具模式：模型未产出工具调用或有效回答（多次纠正后仍返回空话/拒答），已拦截不当正文返回，请重试或换模型", "kept", "5", "tool_bridge_refused");
                }
              }
              return buildOpenAiResponse({ text: stripThinkTags(result.text || ""), model, stream, allowedNames: tcNoneNS ? null : allowedNames, toolChoice: tcNoneNS ? "none" : (body.tool_choice || "auto"), promptTokens: result.promptTokens });
            } catch (e) {
              const st = Number(e?.status || 502);
              const signIn = e?.expired || st === 401 ? "expired" : "kept";
              const raSec = (st === 429 || st === 503) ? __todayRetryAfterSec(e) : null;
              if (st === 429 || st === 503) {
                try {
                  const credObj = (typeof activeCred !== "undefined" && activeCred) ? activeCred : (typeof cred !== "undefined" ? cred : null);
                  const cdKey = __todayKeyOf(credObj?.auth || credObj?.metadata || {}, credObj?.access || "");
                  __todaySetCooldown(cdKey, st === 429 ? raSec : Math.min(raSec || 10, 30), e?.code || e?.upstreamCode || st);
                } catch {}
              }
              return jsonErrorResponse(st >= 400 && st < 600 ? st : 502, e?.message || String(e), signIn, raSec ? String(raSec) : null, e?.code || e?.upstreamCode || null);
            }
          },
        };
      },
    },
  };
}

export const _internal = {
  PROVIDER_ID,
  REGIONS,
  REGIONS_LIST: Object.values(REGIONS),
  inflightRefreshes, latestRenewedMap, getValidAuth,
  dataDir,
  nextBeijingEarlyMorning,
  isTokenRefused,
  signInAwareError,
  jwtExpiresAtMs,
  extractSessionToken,
  refreshOAuth2Credential,
  sessionToApiJwt,
  fetchAccountProfile,
  mergeTokens,
  handleRefresh,
  handleUsage,
  handleCheckin,
  readRapport,
  ensureOnboardingDone,
  switchModelOptionIfNeeded,
  onboardingCache,
  switchModelCache,
  extractUserInfo,
  friendlyLabel,
  buildTodayPrompt,
  extractToolCalls,
  extractToolCallsEnhanced,
  isNonActionFinalReply,
  stripThinkTags,
  stripThinkForStream,
  __toolCorrectionMaxRounds,
  __toolCorrectionDelayMs,
  __withCorrectiveTail,
  isPersonaOrNonActionReply,
  isPersonaRefusalPrefix,
  extractMessageText,
  isMessageFinal,
  listItemsFromResponse,
  runTodayConversation,
  loadTodayAuthSlots,
  isTodayProbeRequest,
  pickTodayBorrowAuth,
  buildOpenAiResponse,
  isTodayOwnReply,
  isMessageInProgress,
  isMessageFailed,
  isMessageInterrupted,
  buildStreamingOpenAiResponse,
  estimateTokenCount,
  buildTodayPrompt,
  fetchLiveModels,
  toProviderModels,
  readLocalDesktopCredentials,
  phoneOtpMethod,
  chromeWebLoginMethod,
  desktopImportMethod,
  pasteCredentialMethod,
  __todayRetryAfterSec, __todaySetCooldown, __todayCooldownRemainingMs, __todayKeyOf,
};
