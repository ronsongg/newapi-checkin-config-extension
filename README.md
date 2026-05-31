# NewAPI Check-in Config Generator

A local-only Chrome / Edge Manifest V3 extension that generates GitHub Actions check-in configuration for NewAPI, OneAPI, AnyRouter, and similar sites from the current logged-in browser tab.

## What it generates

The extension generates copyable outputs for both the new per-secret style and the legacy all-in-one style:

- Single account secret
  - Name: `ANYROUTER_ACCOUNT_<PROVIDER_ID_UPPER>`
  - Value: one account JSON object
- Single provider secret
  - Name: `PROVIDER_<PROVIDER_ID_UPPER>`
  - Value: one provider JSON object
- Legacy `ANYROUTER_ACCOUNTS`
- Legacy `PROVIDERS`
- milly.me-compatible final Secrets text
- README/full Secrets text with `login_path`

These values are intended for projects compatible with the `anyrouter-check-in` configuration format.

## Install locally

1. Open Chrome or Edge.
2. Go to `chrome://extensions` or `edge://extensions`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select this repository folder after cloning it.
6. Pin the extension if desired.

## Usage

1. Open the target NewAPI/OneAPI-like site.
2. Log in normally.
3. Click the extension icon.
4. Click **??????**.
5. Review the detection result.
6. Copy the generated GitHub Secret name and value into your repository Environment Secrets.

Recommended GitHub Environment Secret names for one site:

```text
ANYROUTER_ACCOUNT_MUYUAN_DO
PROVIDER_MUYUAN_DO
```

Example values:

```json
{"name":"muyuan.do","provider":"muyuan_do","cookies":{"session":"xxx"},"api_user":"5210"}
```

```json
{"domain":"https://muyuan.do","login_path":"/login","sign_in_path":"/api/user/checkin","user_info_path":"/api/user/self","api_user_key":"New-API-User","bypass_method":"waf_cookies","waf_cookie_names":["cf_clearance"],"request_method":"browser"}
```

## Detection behavior

The extension only performs safe GET requests. It does **not** execute a check-in POST request.

It detects:

- Current site domain from `location.origin`.
- API user ID from `localStorage.user` or `GET /api/user/self`.
- Login cookies through the Chrome cookies API.
- WAF cookie names such as `acw_tc`, `cdn_sec_tc`, `acw_sc__v2`, `cf_clearance`, and `__cf_bm`.
- Cloudflare WAF hints from `/cdn-cgi/challenge-platform/` resources and response headers.
- NewAPI check-in status through `GET /api/user/checkin?month=YYYY-MM`.

If `/api/user/checkin` cannot be confirmed, the extension falls back to:

```text
/api/user/sign_in
```

Review fallback results manually before relying on them.

## Security notes

Cookies and session values are sensitive credentials.

- Do not commit generated output to Git.
- Only paste generated values into GitHub Secrets or another trusted secret store.
- The extension does not upload data to any server.
- The extension persists only the last generated local result in `chrome.storage.local` for convenience.

## Development

Run local checks:

```bash
node tests/config.test.cjs
node --check popup.js
python -m json.tool manifest.json
```

GitHub Actions runs the same checks on pushes, pull requests, and manual dispatch.

## Files

```text
manifest.json       Extension manifest
popup.html          Popup UI
popup.css           Popup styling
popup.js            Detection and config generation logic
content-script.js   Reserved for future file-based injection
tests/              Node-based unit tests
```

## License

MIT
