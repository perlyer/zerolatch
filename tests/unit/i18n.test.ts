import { describe, expect, it } from 'vitest';
import {
  SUPPORTED_LOCALES,
  TRANSLATIONS,
  detectBrowserLocale,
  resolveLocale,
  translateError,
} from '../../src/core/i18n';

function flattenEntries(obj: Record<string, unknown>, prefix = ''): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      entries.push(...flattenEntries(v as Record<string, unknown>, path));
    } else {
      entries.push([path, String(v ?? '')]);
    }
  }
  return entries.sort(([a], [b]) => a.localeCompare(b));
}

function extractPlaceholders(value: string): string[] {
  return Array.from(value.matchAll(/\{([a-zA-Z0-9_]+)\}/g))
    .map((m) => m[1]!)
    .sort();
}

describe('i18n browser locale detection & dictionary completeness', () => {
  it('auto-detects browser language with sensible fallbacks', () => {
    expect(detectBrowserLocale('ru-RU')).toBe('ru');
    expect(detectBrowserLocale('uk')).toBe('ru');
    expect(detectBrowserLocale('en-US')).toBe('en');
    expect(detectBrowserLocale('de-AT')).toBe('de');
    expect(detectBrowserLocale('es-MX')).toBe('es');
    expect(detectBrowserLocale('zh-CN')).toBe('zh');
    expect(detectBrowserLocale('fr-FR')).toBe('en');
    expect(resolveLocale('de', 'ru-RU')).toBe('de');
    expect(resolveLocale('auto', 'es-ES')).toBe('es');
  });

  it('has 100% key parity, placeholder parity, and non-empty strings across all 5 locales', () => {
    const baseEntries = flattenEntries(TRANSLATIONS.ru as unknown as Record<string, unknown>);
    const baseKeys = baseEntries.map(([k]) => k);
    const baseMap = new Map(baseEntries);

    for (const locale of SUPPORTED_LOCALES) {
      const dict = TRANSLATIONS[locale];
      const entries = flattenEntries(dict as unknown as Record<string, unknown>);
      const keys = entries.map(([k]) => k);
      expect(keys).toEqual(baseKeys);
      for (const [key, val] of entries) {
        expect(val.trim().length, `${locale}.${key} should be non-empty`).toBeGreaterThan(0);
        expect(extractPlaceholders(val), `${locale}.${key} placeholders`).toEqual(
          extractPlaceholders(baseMap.get(key)!),
        );
      }
    }
  });

  it('translates common backend error codes and default space labels across locales', () => {
    expect(TRANSLATIONS.en.spaces.defaultPersonal).toBe('Personal');
    expect(TRANSLATIONS.en.spaces.defaultWork).toBe('Work');
    expect(TRANSLATIONS.ru.spaces.defaultPersonal).toBe('Личный');
    expect(TRANSLATIONS.ru.spaces.defaultWork).toBe('Рабочий');

    expect(translateError(TRANSLATIONS.en, new Error('Vault is locked'))).toBe(
      TRANSLATIONS.en.errors.vaultLocked,
    );
    expect(translateError(TRANSLATIONS.de, new Error('REMOTE_VAULT_PASSPHRASE_REQUIRED'))).toBe(
      TRANSLATIONS.de.errors.remotePassphraseRequired,
    );
    expect(translateError(TRANSLATIONS.es, new Error('REAUTH_REQUIRED'))).toBe(
      TRANSLATIONS.es.errors.reauthRequired,
    );
    expect(translateError(TRANSLATIONS.en, new Error('Re-authentication required'))).toBe(
      TRANSLATIONS.en.errors.reauthRequired,
    );
    expect(translateError(TRANSLATIONS.en, new Error('HTTPS URL required'))).toBe(
      TRANSLATIONS.en.errors.httpsRequired,
    );
    expect(
      translateError(
        TRANSLATIONS.en,
        new Error('Drive upload failed (500): https://www.googleapis.com/upload'),
      ),
    ).toBe('Drive upload failed (500): https://www.googleapis.com/upload');
  });
});
