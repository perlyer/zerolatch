import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { chromium, expect, test } from '@playwright/test';

const EXTENSION_PATH = resolve(import.meta.dirname, '../../.output/chrome-mv3');

function resolveChromiumExecutable(): string | undefined {
  const defaultPath = chromium.executablePath();
  if (existsSync(defaultPath)) return defaultPath;

  const cacheDir = join(homedir(), 'Library', 'Caches', 'ms-playwright');
  if (existsSync(cacheDir)) {
    const dirs = readdirSync(cacheDir)
      .filter((d) => d.startsWith('chromium-'))
      .sort()
      .reverse();
    for (const d of dirs) {
      const candidate = join(
        cacheDir,
        d,
        'chrome-mac-arm64',
        'Google Chrome for Testing.app',
        'Contents',
        'MacOS',
        'Google Chrome for Testing',
      );
      if (existsSync(candidate)) return candidate;
    }
  }
  return undefined;
}

test('loads ZeroLatch MV3 extension, initializes vault in popup, and renders options tab without hanging', async () => {
  const userDataDir = mkdtempSync(join(tmpdir(), 'zerolatch-e2e-'));
  const consoleErrors: string[] = [];
  const executablePath = resolveChromiumExecutable();

  const context = await chromium.launchPersistentContext(userDataDir, {
    ...(executablePath ? { executablePath } : { channel: 'chromium' }),
    headless: true,
    args: [
      `--disable-extensions-except=${EXTENSION_PATH}`,
      `--load-extension=${EXTENSION_PATH}`,
    ],
  });

  try {
    let [sw] = context.serviceWorkers();
    if (!sw) {
      sw = await context.waitForEvent('serviceworker');
    }
    const extensionId = new URL(sw.url()).host;

    // 1. Verify Options page opens cleanly BEFORE initialization (must NOT hang on Loading...)
    const optionsPre = await context.newPage();
    optionsPre.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    await optionsPre.goto(`chrome-extension://${extensionId}/options.html`);
    await expect(optionsPre.getByText(/Сейф ещё не создан|Vault not initialized/i)).toBeVisible({
      timeout: 10_000,
    });
    await optionsPre.close();

    // 2. Initialize vault & add a key in Popup
    const popup = await context.newPage();
    popup.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);

    await expect(popup.getByRole('heading', { name: /Создать сейф|Create vault/i })).toBeVisible();
    const inputs = popup.locator('input[type="password"]');
    await inputs.nth(0).fill('e2e-test-master-password');
    await inputs.nth(1).fill('e2e-test-master-password');
    await popup.getByRole('button', { name: /Создать сейф|Create vault/i }).click();

    await expect(popup.locator('main')).toBeVisible({ timeout: 20_000 });
    await popup.locator('header button').nth(1).click(); // + Add button
    await popup
      .getByPlaceholder('otpauth://totp/GitHub:user@mail.com?secret=...')
      .fill('otpauth://totp/GitHub:e2e@zerolatch.dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub');
    await popup.getByRole('button', { name: /Сохранить|Save/i }).click();

    await expect(popup.getByText('GitHub')).toBeVisible();
    await expect(popup.getByText('e2e@zerolatch.dev')).toBeVisible();

    // 3. Verify Options page loads full dashboard when unlocked in a real tab
    const optionsUnlocked = await context.newPage();
    optionsUnlocked.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    await optionsUnlocked.goto(`chrome-extension://${extensionId}/options.html`);
    await expect(optionsUnlocked.locator('aside')).toBeVisible({ timeout: 10_000 });
    await expect(optionsUnlocked.getByText('ZeroLatch')).toBeVisible();

    expect(consoleErrors).toEqual([]);
  } finally {
    await context.close();
    rmSync(userDataDir, { recursive: true, force: true });
  }
});
