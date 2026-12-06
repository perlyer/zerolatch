import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const buildDir = join(rootDir, '.output', 'chrome-mv3');

const failures = [];
function assert(condition, message) {
  if (!condition) failures.push(message);
}

const manifestPath = join(buildDir, 'manifest.json');
assert(existsSync(manifestPath), 'Missing .output/chrome-mv3/manifest.json');

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

// 1. Zero-Scare Install permissions
assert(!manifest.host_permissions, 'manifest.host_permissions must NOT be present');
assert(!manifest.content_scripts, 'manifest.content_scripts must NOT be statically injected');
assert(
  JSON.stringify(manifest.permissions) ===
    JSON.stringify(['storage', 'alarms', 'idle', 'activeTab', 'scripting']),
  `Unexpected base permissions: ${JSON.stringify(manifest.permissions)}`,
);
assert(
  JSON.stringify(manifest.optional_host_permissions) === JSON.stringify(['https://*/*']),
  `Unexpected optional_host_permissions: ${JSON.stringify(manifest.optional_host_permissions)}`,
);
assert(
  !JSON.stringify(manifest.optional_permissions || []).includes('nativeMessaging'),
  'manifest.optional_permissions must NOT include nativeMessaging in v1.0',
);
assert(
  manifest.web_accessible_resources?.some(
    (r) => r.resources?.includes('wasm/zxing_reader.wasm') && r.use_dynamic_url === true,
  ),
  'web_accessible_resources for wasm/zxing_reader.wasm must set use_dynamic_url: true',
);
assert(!JSON.stringify(manifest).includes('<all_urls>'), 'Manifest must never contain <all_urls>');

// 2. Strict CSP
const expectedCsp =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; style-src 'self' 'unsafe-inline'; connect-src https://www.googleapis.com https://oauth2.googleapis.com";
assert(
  manifest.content_security_policy?.extension_pages === expectedCsp,
  `CSP mismatch: ${manifest.content_security_policy?.extension_pages}`,
);

// 3. Options opens in full tab (required for WebAuthn PRF OS prompt)
assert(manifest.options_ui?.open_in_tab === true, 'options_ui.open_in_tab must be true');

// 4. Local WASM binary bundled
const wasmPath = join(buildDir, 'wasm', 'zxing_reader.wasm');
assert(existsSync(wasmPath) && statSync(wasmPath).size > 100_000, 'Local zxing_reader.wasm missing');

// 5. No rem units in content script CSS
const autofillCssPath = join(buildDir, 'content-scripts', 'autofill.css');
assert(existsSync(autofillCssPath), 'Missing content-scripts/autofill.css');
const autofillCss = readFileSync(autofillCssPath, 'utf8');
const remMatches = autofillCss.match(/\d*\.?\d+rem\b/g) || [];
assert(remMatches.length === 0, `Found rem units in autofill.css: ${remMatches.slice(0, 5)}`);

// 6. No external CDNs, eval(), or new Function() in built JS
function walkJs(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkJs(full, out);
    else if (name.endsWith('.js')) out.push(full);
  }
  return out;
}

for (const jsFile of walkJs(buildDir)) {
  const code = readFileSync(jsFile, 'utf8');
  assert(!code.includes('jsdelivr'), `CDN reference (jsdelivr) found in ${jsFile}`);
  assert(!code.includes('fonts.googleapis.com'), `External Google Fonts found in ${jsFile}`);
  assert(!/\beval\s*\(/.test(code), `eval() call found in ${jsFile}`);
  assert(!/new\s+Function\s*\(/.test(code), `new Function() call found in ${jsFile}`);
}

if (failures.length > 0) {
  console.error('[verify-invariants] FAILED:');
  for (const f of failures) console.error('  -', f);
  process.exit(1);
}

console.log('[verify-invariants] All security and build invariants verified.');
