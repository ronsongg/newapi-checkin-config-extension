'use strict';

const WAF_COOKIE_NAMES = new Set([
  'acw_tc',
  'cdn_sec_tc',
  'acw_sc__v2',
  'cf_clearance',
  '__cf_bm',
  '__cflb',
  'aliyungf_tc',
]);

const AUTH_COOKIE_HINTS = ['session', 'session_id', 'user_session', 'auth', 'token'];

function collectPageSnapshot() {
  return {
    href: window.location.href,
    origin: window.location.origin,
    hostname: window.location.hostname,
    protocol: window.location.protocol,
    resourceUrls: Array.from(document.querySelectorAll('script[src], link[href]')).map((node) => node.src || node.href).filter(Boolean),
    localStorage: {
      user: window.localStorage.getItem('user'),
      status: window.localStorage.getItem('status'),
    },
  };
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id) {
    throw new Error('未找到当前活动标签页');
  }
  return tab;
}

function safeJsonParse(value) {
  try {
    return value ? JSON.parse(value) : null;
  } catch {
    return null;
  }
}

function extractFirstValue(...values) {
  const found = values.find((value) => value !== undefined && value !== null && String(value).trim() !== '');
  return found === undefined ? null : String(found);
}

function extractUserIdFromLocalStorage(snapshot) {
  const user = safeJsonParse(snapshot.localStorage?.user);
  if (!user || typeof user !== 'object') return null;
  return extractFirstValue(user.id, user.user_id, user.userId, user.data?.id, user.data?.user_id);
}

function extractUserIdFromUserInfo(userInfoJson) {
  if (!userInfoJson || typeof userInfoJson !== 'object') return null;
  const data = userInfoJson.data;
  if (!data || typeof data !== 'object') return null;
  return extractFirstValue(data.id, data.user_id, data.userId);
}

function makeProviderKey(hostname) {
  return hostname
    .replace(/^www\./, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'custom_provider';
}

function formatJson(value) {
  return JSON.stringify(value, null, 2);
}

function makeSecretSuffix(providerKey) {
  return String(providerKey || 'custom_provider').toUpperCase();
}

function setText(id, value) {
  document.getElementById(id).textContent = value;
}

function setTextarea(id, value) {
  document.getElementById(id).value = value;
}

function setStatus(items) {
  const statusList = document.getElementById('statusList');
  statusList.replaceChildren(...items.map((item) => {
    const div = document.createElement('div');
    div.className = `status-item ${item.type || ''}`.trim();
    div.textContent = item.text;
    return div;
  }));
}

function appendStatus(existing, item) {
  existing.push(item);
  setStatus(existing);
}

function classifyCookies(cookies) {
  const wafCookieNames = [];
  const authMatches = [];
  const nonWafCookies = [];

  for (const cookie of cookies) {
    if (!cookie?.name) continue;
    const name = cookie.name;
    const lowerName = name.toLowerCase();
    if (WAF_COOKIE_NAMES.has(name) || WAF_COOKIE_NAMES.has(lowerName)) {
      wafCookieNames.push(name);
      continue;
    }

    nonWafCookies.push(cookie);
    if (AUTH_COOKIE_HINTS.some((hint) => lowerName === hint || lowerName.includes(hint))) {
      authMatches.push(cookie);
    }
  }

  const exactSession = nonWafCookies.find((cookie) => cookie.name && cookie.name.toLowerCase() === 'session');
  const selected = exactSession ? [exactSession] : (authMatches.length ? authMatches : nonWafCookies);
  const accountCookies = {};
  for (const cookie of selected) {
    if (cookie.name && cookie.value !== undefined) {
      accountCookies[cookie.name] = cookie.value;
    }
  }

  return {
    accountCookies,
    wafCookieNames: [...new Set(wafCookieNames)],
    allCookieNames: cookies.map((cookie) => cookie.name).filter(Boolean),
    sessionLength: exactSession?.value?.length || 0,
    usedFallbackCookies: !exactSession && authMatches.length === 0 && nonWafCookies.length > 0,
  };
}

async function sha256Short(value) {
  if (!value || !globalThis.crypto?.subtle) return '';
  const bytes = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash)).slice(0, 6).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}
async function readCookies(origin) {
  return chrome.cookies.getAll({ url: origin });
}

async function fetchJson(url, apiUser) {
  const headers = apiUser ? { 'New-API-User': apiUser } : {};
  const response = await fetch(url, {
    method: 'GET',
    credentials: 'include',
    cache: 'no-store',
    headers,
  });

  const text = await response.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }

  return {
    ok: response.ok,
    status: response.status,
    json,
    text,
    responseHeaders: Object.fromEntries(response.headers.entries()),
  };
}

function isLikelyUserInfo(json) {
  return Boolean(json && typeof json === 'object' && json.success === true && json.data && typeof json.data === 'object');
}

function isLikelyCheckinStatus(json) {
  if (!json || typeof json !== 'object') return false;
  if (json.success !== true || !json.data || typeof json.data !== 'object') return false;
  const data = json.data;
  if (data.stats && typeof data.stats === 'object') return true;
  return ['enabled', 'min_quota', 'max_quota'].some((key) => Object.prototype.hasOwnProperty.call(data, key));
}

async function probeUserInfo(origin, apiUser) {
  try {
    const result = await fetchJson(`${origin}/api/user/self`, apiUser);
    return {
      path: '/api/user/self',
      confirmed: isLikelyUserInfo(result.json),
      ...result,
    };
  } catch (error) {
    return {
      path: '/api/user/self',
      confirmed: false,
      error: error.message || String(error),
    };
  }
}

async function probeCheckinStatus(origin, apiUser) {
  const month = new Date().toISOString().slice(0, 7);
  try {
    const result = await fetchJson(`${origin}/api/user/checkin?month=${encodeURIComponent(month)}`, apiUser);
    const confirmed = isLikelyCheckinStatus(result.json);
    return {
      path: '/api/user/checkin',
      statusPath: `/api/user/checkin?month=${month}`,
      confirmed,
      signInPath: confirmed ? '/api/user/checkin' : '/api/user/sign_in',
      confidence: confirmed ? 'high' : 'fallback',
      ...result,
    };
  } catch (error) {
    return {
      path: '/api/user/checkin',
      confirmed: false,
      signInPath: '/api/user/sign_in',
      confidence: 'fallback',
      error: error.message || String(error),
    };
  }
}

function inferWafCookieNames(cookieInfo, snapshot, userInfoProbe, checkinProbe) {
  const names = new Set(cookieInfo?.wafCookieNames || []);
  const resourceUrls = snapshot?.resourceUrls || [];
  const headerSources = [userInfoProbe?.responseHeaders, checkinProbe?.responseHeaders].filter(Boolean);
  const hasCloudflareResource = resourceUrls.some((url) => /\/cdn-cgi\/challenge-platform\//i.test(url));
  const hasCloudflareHeader = headerSources.some((headers) => {
    const normalized = Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), String(value).toLowerCase()]));
    return normalized.server === 'cloudflare' || Boolean(normalized['cf-ray']) || Boolean(normalized['cf-cache-status']);
  });

  if ((hasCloudflareResource || hasCloudflareHeader) && !names.has('cf_clearance')) {
    names.add('cf_clearance');
  }

  return [...names];
}
function buildConfigs({ snapshot, apiUser, accountCookies, wafCookieNames, signInPath }) {
  const providerKey = makeProviderKey(snapshot.hostname);
  const accounts = [
    {
      name: snapshot.hostname,
      provider: providerKey,
      cookies: accountCookies,
      api_user: apiUser || '',
    },
  ];

  const provider = {
    domain: snapshot.origin,
    sign_in_path: signInPath,
    user_info_path: '/api/user/self',
    api_user_key: 'New-API-User',
  };

  if (wafCookieNames.length) {
    provider.bypass_method = 'waf_cookies';
    provider.waf_cookie_names = wafCookieNames;
  }

  const providers = {
    [providerKey]: provider,
  };

  const readmeProvider = {
    domain: snapshot.origin,
    login_path: '/login',
    sign_in_path: signInPath,
    user_info_path: '/api/user/self',
    api_user_key: 'New-API-User',
  };

  if (wafCookieNames.length) {
    readmeProvider.request_method = 'browser';
    readmeProvider.bypass_method = 'waf_cookies';
    readmeProvider.waf_cookie_names = wafCookieNames;
  }

  const readmeProviders = {
    [providerKey]: readmeProvider,
  };

  const secrets = {
    ANYROUTER_ACCOUNTS: JSON.stringify(accounts, null, 2),
    PROVIDERS: JSON.stringify(providers, null, 2),
  };

  const secretSuffix = makeSecretSuffix(providerKey);
  const singleAccountSecretName = `ANYROUTER_ACCOUNT_${secretSuffix}`;
  const singleProviderSecretName = `PROVIDER_${secretSuffix}`;
  const singleAccountSecretValue = JSON.stringify(accounts[0], null, 2);
  const singleProviderSecretValue = JSON.stringify(readmeProvider, null, 2);
  const singleAccountSecret = {
    [singleAccountSecretName]: singleAccountSecretValue,
  };
  const singleProviderSecret = {
    [singleProviderSecretName]: singleProviderSecretValue,
  };

  const readmeSecretsText = `ANYROUTER_ACCOUNTS
${secrets.ANYROUTER_ACCOUNTS}

PROVIDERS
${JSON.stringify(readmeProviders, null, 2)}`;

  return {
    accounts,
    providers,
    readmeProviders,
    secrets,
    singleAccountSecretName,
    singleAccountSecretValue,
    singleProviderSecretName,
    singleProviderSecretValue,
    singleAccountSecret,
    singleProviderSecret,
    secretsText: `ANYROUTER_ACCOUNTS
${secrets.ANYROUTER_ACCOUNTS}

PROVIDERS
${secrets.PROVIDERS}`,
    readmeSecretsText,
    envText: `ANYROUTER_ACCOUNTS=${JSON.stringify(accounts)}
PROVIDERS=${JSON.stringify(providers)}`,
  };
}

function setCopyButtonsEnabled(enabled) {
  document.querySelectorAll('[data-copy-target]').forEach((button) => {
    button.disabled = !enabled;
  });
}
const STORAGE_LAST_RESULT_KEY = 'lastGeneratedCheckinConfig';

function serializePersistedConfig(configs) {
  const providerId = Object.keys(configs.providers || {})[0] || '';
  return {
    accountsText: JSON.stringify(configs.accounts, null, 2),
    providersText: JSON.stringify(configs.providers, null, 2),
    singleAccountSecretName: configs.singleAccountSecretName || '',
    singleAccountSecretValue: configs.singleAccountSecretValue || '',
    singleProviderSecretName: configs.singleProviderSecretName || '',
    singleProviderSecretValue: configs.singleProviderSecretValue || '',
    millySecretsText: configs.secretsText,
    readmeSecretsText: configs.readmeSecretsText,
    siteOrigin: configs.accounts?.[0]?.name ? configs.providers?.[providerId]?.domain || '' : '',
    apiUser: configs.accounts?.[0]?.api_user || '',
    providerId,
  };
}

async function saveLastResult(configs) {
  if (!chrome?.storage?.local) return;
  await chrome.storage.local.set({ [STORAGE_LAST_RESULT_KEY]: serializePersistedConfig(configs) });
}

async function loadLastResult() {
  if (!chrome?.storage?.local) return null;
  const result = await chrome.storage.local.get(STORAGE_LAST_RESULT_KEY);
  return result?.[STORAGE_LAST_RESULT_KEY] || null;
}

function renderPersistedResult(result) {
  if (!result) return false;
  setTextarea('accountsOutput', result.accountsText || '');
  setTextarea('providersOutput', result.providersText || '');
  const singleAccountName = document.getElementById('singleAccountName');
  if (singleAccountName) singleAccountName.textContent = result.singleAccountSecretName || 'ANYROUTER_ACCOUNT_*';
  const singleProviderName = document.getElementById('singleProviderName');
  if (singleProviderName) singleProviderName.textContent = result.singleProviderSecretName || 'PROVIDER_*';
  const singleAccountOutput = document.getElementById('singleAccountOutput');
  if (singleAccountOutput) singleAccountOutput.value = result.singleAccountSecretValue || '';
  const singleProviderOutput = document.getElementById('singleProviderOutput');
  if (singleProviderOutput) singleProviderOutput.value = result.singleProviderSecretValue || '';
  setTextarea('envOutput', result.millySecretsText || '');
  const readmeOutput = document.getElementById('readmeOutput');
  if (readmeOutput) readmeOutput.value = result.readmeSecretsText || '';
  if (result.siteOrigin) setText('siteOrigin', result.siteOrigin);
  if (result.apiUser) setText('apiUser', result.apiUser);
  setCopyButtonsEnabled(Boolean(result.accountsText || result.providersText || result.singleAccountSecretValue || result.singleProviderSecretValue || result.millySecretsText || result.readmeSecretsText));
  setStatus([
    { type: 'success', text: '✅ 已恢复上次生成的配置，可直接复制。' },
    result.providerId ? { type: 'success', text: `✅ Provider ID：${result.providerId}` } : { type: 'warning', text: '⚠️ 未记录 Provider ID。' },
  ]);
  return true;
}

async function restoreLastResultOnOpen() {
  try {
    const result = await loadLastResult();
    if (result) renderPersistedResult(result);
  } catch (error) {
    setStatus([{ type: 'warning', text: `⚠️ 恢复上次配置失败：${error.message || String(error)}` }]);
  }
}
function renderConfigs(configs) {
  setTextarea('accountsOutput', formatJson(configs.accounts));
  setTextarea('providersOutput', formatJson(configs.providers));
  const singleAccountName = document.getElementById('singleAccountName');
  if (singleAccountName) singleAccountName.textContent = configs.singleAccountSecretName;
  const singleProviderName = document.getElementById('singleProviderName');
  if (singleProviderName) singleProviderName.textContent = configs.singleProviderSecretName;
  const singleAccountOutput = document.getElementById('singleAccountOutput');
  if (singleAccountOutput) singleAccountOutput.value = configs.singleAccountSecretValue;
  const singleProviderOutput = document.getElementById('singleProviderOutput');
  if (singleProviderOutput) singleProviderOutput.value = configs.singleProviderSecretValue;
  setTextarea('envOutput', configs.secretsText);
  const readmeOutput = document.getElementById('readmeOutput');
  if (readmeOutput) readmeOutput.value = configs.readmeSecretsText;
  setCopyButtonsEnabled(true);
}

async function detectCurrentSite() {
  const detectBtn = document.getElementById('detectBtn');
  detectBtn.disabled = true;
  const statuses = [{ type: 'warning', text: '正在检测当前站点...' }];
  setStatus(statuses);

  try {
    const tab = await getActiveTab();
    if (!tab.url || !/^https?:\/\//i.test(tab.url)) {
      throw new Error('不支持当前页面，请在 http/https 网站中使用。');
    }

    const [{ result: snapshot }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: collectPageSnapshot,
    });

    if (!snapshot?.origin || !/^https?:$/i.test(snapshot.protocol)) {
      throw new Error('不支持当前页面，请在 http/https 网站中使用。');
    }

    setText('siteOrigin', snapshot.origin);
    appendStatus(statuses, { type: 'success', text: `✅ 当前站点：${snapshot.origin}` });

    let apiUser = extractUserIdFromLocalStorage(snapshot);
    if (apiUser) {
      appendStatus(statuses, { type: 'success', text: `✅ 从 localStorage.user 检测到 API User：${apiUser}` });
    } else {
      appendStatus(statuses, { type: 'warning', text: '⚠️ 未从 localStorage.user 检测到 API User，尝试 /api/user/self。' });
    }

    const cookies = await readCookies(snapshot.origin);
    const cookieInfo = classifyCookies(cookies);
    if (cookieInfo.allCookieNames.length) {
      appendStatus(statuses, { type: 'success', text: `✅ 读取到 ${cookieInfo.allCookieNames.length} 个 Cookie。` });
    } else {
      appendStatus(statuses, { type: 'warning', text: '⚠️ 未读取到 Cookie，请确认已登录且插件有 Cookie 权限。' });
    }

    if (cookieInfo.wafCookieNames.length) {
      appendStatus(statuses, { type: 'warning', text: `⚠️ 检测到 WAF Cookie：${cookieInfo.wafCookieNames.join(', ')}` });
    } else {
      appendStatus(statuses, { type: 'success', text: '✅ 未检测到常见 WAF Cookie。' });
    }
    if (cookieInfo.accountCookies.session) {
      const sessionHash = await sha256Short(cookieInfo.accountCookies.session);
      appendStatus(statuses, {
        type: 'success',
        text: `✅ 已选择精确 session Cookie；长度 ${cookieInfo.sessionLength}${sessionHash ? `，sha256 前 12 位 ${sessionHash}` : ''}。`,
      });
    }

    if (cookieInfo.usedFallbackCookies) {
      appendStatus(statuses, { type: 'warning', text: '⚠️ 未识别到典型登录 Cookie，已使用非 WAF Cookie 作为账号 Cookie，请人工确认。' });
    }

    const userInfoProbe = await probeUserInfo(snapshot.origin, apiUser);
    if (userInfoProbe.confirmed) {
      appendStatus(statuses, { type: 'success', text: '✅ /api/user/self 可用。' });
      if (!apiUser) {
        apiUser = extractUserIdFromUserInfo(userInfoProbe.json);
        if (apiUser) {
          appendStatus(statuses, { type: 'success', text: `✅ 从 /api/user/self 检测到 API User：${apiUser}` });
        }
      }
    } else {
      const reason = userInfoProbe.error ? userInfoProbe.error : `HTTP ${userInfoProbe.status || 'unknown'}`;
      appendStatus(statuses, { type: 'warning', text: `⚠️ /api/user/self 未确认可用：${reason}` });
    }

    setText('apiUser', apiUser || '未检测');
    if (!apiUser) {
      appendStatus(statuses, { type: 'error', text: '❌ 未检测到 API User。生成结果会保留空值，请登录后重试或手动填写。' });
    }

    const checkinProbe = await probeCheckinStatus(snapshot.origin, apiUser);
    if (checkinProbe.confirmed) {
      appendStatus(statuses, { type: 'success', text: '✅ 检测到新版 NewAPI 签到接口：/api/user/checkin。' });
    } else {
      appendStatus(statuses, { type: 'warning', text: '⚠️ 未确认 /api/user/checkin，已 fallback 到 /api/user/sign_in，请人工确认。' });
    }

    const finalWafCookieNames = inferWafCookieNames(cookieInfo, snapshot, userInfoProbe, checkinProbe);
    if (finalWafCookieNames.includes('cf_clearance') && !cookieInfo.wafCookieNames.includes('cf_clearance')) {
      appendStatus(statuses, { type: 'warning', text: '⚠️ 检测到 Cloudflare challenge 迹象，已建议写入 WAF Cookie：cf_clearance。' });
    }

    const configs = buildConfigs({
      snapshot,
      apiUser,
      accountCookies: cookieInfo.accountCookies,
      wafCookieNames: finalWafCookieNames,
      signInPath: checkinProbe.signInPath,
    });
    renderConfigs(configs);
    await saveLastResult(configs);

    appendStatus(statuses, { type: 'success', text: '✅ 已生成 milly.me 最终 Secrets 兼容格式。第一版不会执行 POST 签到。' });
  } catch (error) {
    setStatus([{ type: 'error', text: `❌ ${error.message || String(error)}` }]);
  } finally {
    detectBtn.disabled = false;
  }
}

function setupCopyButtons() {
  document.querySelectorAll('[data-copy-target]').forEach((button) => {
    button.addEventListener('click', async () => {
      const targetId = button.getAttribute('data-copy-target');
      const target = document.getElementById(targetId);
      const value = target?.value || target?.textContent || '';
      const copyStatus = document.getElementById('copyStatus');
      try {
        if (!value.trim()) {
          copyStatus.textContent = '暂无可复制内容，请先检测当前站点';
          return;
        }
        await navigator.clipboard.writeText(value);
        const oldText = button.textContent;
        button.textContent = '已复制';
        copyStatus.textContent = '已复制';
        window.setTimeout(() => { button.textContent = oldText; }, 1200);
      } catch {
        target?.select?.();
        copyStatus.textContent = '复制失败，请手动复制选中的内容';
      }
      window.setTimeout(() => { copyStatus.textContent = ''; }, 1800);
    });
  });
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('detectBtn').addEventListener('click', detectCurrentSite);
  setupCopyButtons();
  setCopyButtonsEnabled(false);
  restoreLastResultOnOpen();
});
