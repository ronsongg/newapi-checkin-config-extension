const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const popupPath = path.join(__dirname, '..', 'popup.js');
const code = fs.readFileSync(popupPath, 'utf8');

const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id, { addEventListener() {}, textContent: '', value: '', disabled: false });
  return elements.get(id);
}

const sandbox = {
  console,
  window: { setTimeout() {} },
  document: {
    addEventListener() {},
    querySelectorAll() { return []; },
    getElementById(id) { return element(id); },
  },
  chrome: { tabs: {}, scripting: {}, cookies: {}, storage: { local: { _data: {}, async set(value) { Object.assign(this._data, value); }, async get(key) { return { [key]: this._data[key] }; } } } },
};
vm.createContext(sandbox);
vm.runInContext(`${code}\nthis.__exports = { buildConfigs, classifyCookies, makeProviderKey, setCopyButtonsEnabled, serializePersistedConfig, saveLastResult, loadLastResult, inferWafCookieNames, renderConfigs, renderPersistedResult };`, sandbox);

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

const snapshot = {
  origin: 'https://custom.example.com',
  hostname: 'custom.example.com',
};

const configs = sandbox.__exports.buildConfigs({
  snapshot,
  apiUser: '12345',
  accountCookies: { session: 'sess-value' },
  wafCookieNames: ['acw_tc'],
  signInPath: '/api/user/checkin',
});

assert.deepEqual(plain(configs.accounts), [
  {
    name: 'custom.example.com',
    provider: 'custom_example_com',
    cookies: { session: 'sess-value' },
    api_user: '12345',
  },
]);

assert.deepEqual(plain(configs.providers), {
  custom_example_com: {
    domain: 'https://custom.example.com',
    sign_in_path: '/api/user/checkin',
    user_info_path: '/api/user/self',
    api_user_key: 'New-API-User',
    bypass_method: 'waf_cookies',
    waf_cookie_names: ['acw_tc'],
  },
});

assert.equal(Object.prototype.hasOwnProperty.call(configs.providers.custom_example_com, 'login_path'), false);

assert.deepEqual(plain(configs.secrets), {
  ANYROUTER_ACCOUNTS: JSON.stringify(configs.accounts, null, 2),
  PROVIDERS: JSON.stringify(configs.providers, null, 2),
});

assert.equal(
  configs.secretsText,
  `ANYROUTER_ACCOUNTS\n${configs.secrets.ANYROUTER_ACCOUNTS}\n\nPROVIDERS\n${configs.secrets.PROVIDERS}`,
);

const noWaf = sandbox.__exports.buildConfigs({
  snapshot,
  apiUser: '12345',
  accountCookies: { session: 'sess-value' },
  wafCookieNames: [],
  signInPath: '/api/user/checkin',
});
assert.equal(Object.prototype.hasOwnProperty.call(noWaf.providers.custom_example_com, 'bypass_method'), false);
assert.equal(Object.prototype.hasOwnProperty.call(noWaf.providers.custom_example_com, 'waf_cookie_names'), false);

assert.deepEqual(plain(configs.readmeProviders), {
  custom_example_com: {
    domain: 'https://custom.example.com',
    login_path: '/login',
    request_method: 'browser',
    sign_in_path: '/api/user/checkin',
    user_info_path: '/api/user/self',
    api_user_key: 'New-API-User',
    bypass_method: 'waf_cookies',
    waf_cookie_names: ['acw_tc'],
  },
});

assert.equal(
  configs.readmeSecretsText,
  `ANYROUTER_ACCOUNTS\n${configs.secrets.ANYROUTER_ACCOUNTS}\n\nPROVIDERS\n${JSON.stringify(configs.readmeProviders, null, 2)}`,
);

assert.equal(configs.singleAccountSecretName, 'ANYROUTER_ACCOUNT_CUSTOM_EXAMPLE_COM');
assert.equal(configs.singleProviderSecretName, 'PROVIDER_CUSTOM_EXAMPLE_COM');
assert.equal(configs.singleAccountSecretValue, JSON.stringify(configs.accounts[0], null, 2));
assert.equal(configs.singleProviderSecretValue, JSON.stringify(configs.readmeProviders.custom_example_com, null, 2));
assert.deepEqual(plain(configs.singleAccountSecret), {
  ANYROUTER_ACCOUNT_CUSTOM_EXAMPLE_COM: configs.singleAccountSecretValue,
});
assert.deepEqual(plain(configs.singleProviderSecret), {
  PROVIDER_CUSTOM_EXAMPLE_COM: configs.singleProviderSecretValue,
});

assert.deepEqual(plain(noWaf.readmeProviders), {
  custom_example_com: {
    domain: 'https://custom.example.com',
    login_path: '/login',
    sign_in_path: '/api/user/checkin',
    user_info_path: '/api/user/self',
    api_user_key: 'New-API-User',
  },
});

const cloudflareCookieInfo = sandbox.__exports.classifyCookies([
  { name: 'session', value: 'session-value' },
  { name: 'cf_clearance', value: 'cf-clearance-value' },
]);
const cloudflareConfig = sandbox.__exports.buildConfigs({
  snapshot,
  apiUser: '5210',
  accountCookies: cloudflareCookieInfo.accountCookies,
  wafCookieNames: cloudflareCookieInfo.wafCookieNames,
  signInPath: '/api/user/checkin',
});
assert.deepEqual(plain(cloudflareCookieInfo.accountCookies), { session: 'session-value' });
assert.deepEqual(plain(cloudflareConfig.providers.custom_example_com), {
  domain: 'https://custom.example.com',
  sign_in_path: '/api/user/checkin',
  user_info_path: '/api/user/self',
  api_user_key: 'New-API-User',
  bypass_method: 'waf_cookies',
  waf_cookie_names: ['cf_clearance'],
});
assert.deepEqual(plain(cloudflareConfig.readmeProviders.custom_example_com), {
  domain: 'https://custom.example.com',
  login_path: '/login',
  request_method: 'browser',
  sign_in_path: '/api/user/checkin',
  user_info_path: '/api/user/self',
  api_user_key: 'New-API-User',
  bypass_method: 'waf_cookies',
  waf_cookie_names: ['cf_clearance'],
});

const inferredCloudflareWaf = sandbox.__exports.inferWafCookieNames(
  { wafCookieNames: [] },
  { resourceUrls: ['https://muyuan.do/cdn-cgi/challenge-platform/scripts/jsd/main.js'] },
  null,
  null,
);
assert.deepEqual(plain(inferredCloudflareWaf), ['cf_clearance']);

const inferredHeaderCloudflareWaf = sandbox.__exports.inferWafCookieNames(
  { wafCookieNames: [] },
  { resourceUrls: [] },
  { responseHeaders: { server: 'cloudflare', 'cf-ray': 'abc' } },
  null,
);
assert.deepEqual(plain(inferredHeaderCloudflareWaf), ['cf_clearance']);
assert.equal(typeof sandbox.__exports.setCopyButtonsEnabled, 'function');

sandbox.__exports.renderConfigs(configs);
assert.equal(element('singleAccountOutput').value, configs.singleAccountSecretValue);
assert.equal(element('singleProviderOutput').value, configs.singleProviderSecretValue);

const cookieInfo = sandbox.__exports.classifyCookies([
  { name: 'token', value: 'token-value' },
  { name: 'session', value: 'session-value' },
  { name: 'cf_clearance', value: 'cf-value' },
]);
assert.deepEqual(plain(cookieInfo.accountCookies), { session: 'session-value' });
assert.deepEqual(plain(cookieInfo.wafCookieNames), ['cf_clearance']);

const persisted = sandbox.__exports.serializePersistedConfig(configs);
assert.deepEqual(plain(persisted), {
  accountsText: JSON.stringify(configs.accounts, null, 2),
  providersText: JSON.stringify(configs.providers, null, 2),
  singleAccountSecretName: 'ANYROUTER_ACCOUNT_CUSTOM_EXAMPLE_COM',
  singleAccountSecretValue: configs.singleAccountSecretValue,
  singleProviderSecretName: 'PROVIDER_CUSTOM_EXAMPLE_COM',
  singleProviderSecretValue: configs.singleProviderSecretValue,
  millySecretsText: configs.secretsText,
  readmeSecretsText: configs.readmeSecretsText,
  siteOrigin: 'https://custom.example.com',
  apiUser: '12345',
  providerId: 'custom_example_com',
});

(async () => {
  await sandbox.__exports.saveLastResult(configs);
  const loaded = await sandbox.__exports.loadLastResult();
  assert.deepEqual(plain(loaded), plain(persisted));
  console.log('milly-compatible config tests passed');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
