import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'wxt';
import { BRAND } from './src/config/brand';

function rewriteRemAndHost(css: string): string {
  const pxCss = css.replace(/(\d*\.?\d+)rem/g, (_match: string, numStr: string) => {
    const px = Number.parseFloat(numStr) * 16;
    return Number.isInteger(px) ? `${px}px` : `${Number(px.toFixed(3))}px`;
  });
  return pxCss.replace(/:root(?![\w-])/g, ':root, :host');
}

/**
 * 1. Converts `rem` units to `px` (16px root) and scopes `:root` to `:root, :host`
 *    for `autofill.content` CSS inside the closed ShadowRoot.
 * 2. Strips the default jsDelivr CDN fallback inside `zxing-wasm` so zero external
 *    CDN URLs appear in any built extension bundle.
 */
function zerolatchBuildHardeningPlugin() {
  const decoder = new TextDecoder();
  return {
    name: 'zerolatch-build-hardening',
    enforce: 'post' as const,
    transform(code: string, id: string) {
      const cleanId = id.split('?')[0] ?? id;
      if (cleanId.endsWith('.css') && cleanId.includes('autofill.content')) {
        return { code: rewriteRemAndHost(code), map: null };
      }
      if (cleanId.includes('zxing-wasm') && code.includes('jsdelivr.net')) {
        const hardened = code.replace(
          /`https:\/\/fastly\.jsdelivr\.net\/npm\/zxing-wasm[^`]*`/g,
          '`/wasm/${path}`',
        ).replace(
          /"https:\/\/fastly\.jsdelivr\.net\/[^"]*"/g,
          '"/wasm/zxing_reader.wasm"',
        );
        return { code: hardened, map: null };
      }
      return null;
    },
    generateBundle(
      _options: unknown,
      bundle: Record<string, { type: string; source?: string | Uint8Array; code?: string }>,
    ) {
      for (const [fileName, asset] of Object.entries(bundle)) {
        if (
          asset.type === 'asset' &&
          fileName.endsWith('.css') &&
          fileName.includes('autofill') &&
          asset.source !== undefined
        ) {
          const source =
            typeof asset.source === 'string' ? asset.source : decoder.decode(asset.source);
          asset.source = rewriteRemAndHost(source);
        }
        if (asset.type === 'chunk' && typeof asset.code === 'string' && asset.code.includes('jsdelivr.net')) {
          asset.code = asset.code.replace(
            /`https:\/\/fastly\.jsdelivr\.net[^`]*`/g,
            '"/wasm/zxing_reader.wasm"',
          );
        }
      }
    },
  };
}

export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  vite: () => ({
    plugins: [tailwindcss(), zerolatchBuildHardeningPlugin()],
    worker: {
      format: 'es',
    },
  }),
  hooks: {
    'vite:build:extendConfig'(entrypoints, config) {
      // Only split chunks for multi-entrypoint ESM builds (options, popup, module background).
      // Single-entrypoint IIFE content scripts (autofill.content) must stay self-contained.
      if (config.build?.lib || entrypoints.length <= 1) return;

      config.build ??= {};
      config.build.rolldownOptions ??= {};
      const existingOutput = config.build.rolldownOptions.output;
      if (Array.isArray(existingOutput)) return;

      config.build.rolldownOptions.output = {
        ...existingOutput,
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
              priority: 30,
            },
            {
              name: 'vendor-ui',
              test: /node_modules[\\/](?:@radix-ui|lucide-react|@floating-ui)[\\/]/,
              priority: 25,
            },
            {
              name: 'vendor-qr',
              test: /node_modules[\\/](?:barcode-detector|zxing-wasm|uqr)[\\/]/,
              priority: 25,
            },
            {
              name: 'vendor-tldts',
              test: /node_modules[\\/](?:tldts|tldts-core)[\\/]/,
              priority: 25,
            },
            {
              name: 'vendor-crypto',
              test: /node_modules[\\/]@noble[\\/]/,
              priority: 25,
            },
            {
              name: 'i18n',
              test: /[\\/]src[\\/]core[\\/]i18n[\\/]/,
              priority: 20,
            },
            {
              name: 'domain-matcher',
              test: /[\\/]src[\\/]core[\\/]autofill[\\/](?:domainMatcher|domainDirectory)/,
              priority: 15,
            },
          ],
        },
      };
    },
    'build:manifestGenerated'(_wxt, manifest) {
      // Enforce Zero-Scare Install: never promote runtime content-script matches to install-time host_permissions
      delete manifest.host_permissions;
      manifest.options_ui = {
        page: 'options.html',
        open_in_tab: true,
      };
    },
  },
  manifest: {
    name: BRAND.name,
    short_name: BRAND.name,
    description:
      'Zero-knowledge, zero-backend 2FA authenticator with instant QR capture, smart account-aware autofill, and E2EE Google Drive sync.',
    icons: {
      16: 'icon/16.png',
      32: 'icon/32.png',
      48: 'icon/48.png',
      128: 'icon/128.png',
    },
    options_ui: {
      page: 'options.html',
      open_in_tab: true,
    },
    permissions: ['storage', 'alarms', 'idle', 'activeTab', 'scripting'],
    optional_permissions: ['identity'],
    optional_host_permissions: ['https://*/*'],
    commands: {
      'trigger-zerolatch': {
        suggested_key: {
          default: BRAND.defaultShortcut,
          mac: BRAND.defaultShortcut,
        },
        description: 'Scan 2FA QR code or autofill 2FA code on the active tab',
      },
    },
    content_security_policy: {
      extension_pages:
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; style-src 'self' 'unsafe-inline'; connect-src https://www.googleapis.com https://oauth2.googleapis.com",
    },
    web_accessible_resources: [
      {
        resources: ['wasm/zxing_reader.wasm'],
        matches: ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*'],
        use_dynamic_url: true,
      },
    ],
  },
});
