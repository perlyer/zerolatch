import { useEffect, useMemo } from 'react';
import { type TranslationDict, getTranslations } from '../core/i18n';
import type { LanguagePreference } from '../core/types';

export function useI18n(
  language: LanguagePreference = 'auto',
  getTitle?: (t: TranslationDict) => string,
) {
  const result = useMemo(() => getTranslations(language), [language]);
  const title = getTitle ? getTitle(result.t) : undefined;

  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.documentElement.lang = result.locale;
    if (title) {
      document.title = title;
    }
  }, [result.locale, title]);

  return result;
}
