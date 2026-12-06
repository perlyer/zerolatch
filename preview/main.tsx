import '@fontsource-variable/montserrat';
import { Moon, Sun } from 'lucide-react';
import { StrictMode, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { AutofillWidget } from '../entrypoints/autofill.content/AutofillWidget';
import { QrEnrollmentToast } from '../entrypoints/autofill.content/QrEnrollmentToast';
import OptionsApp from '../entrypoints/options/App';
import PopupApp from '../entrypoints/popup/App';
import { LANGUAGE_LABELS } from '../src/core/i18n';
import { generateTotpWithGuard } from '../src/core/otp/totp';
import type { LanguagePreference } from '../src/core/types';
import { Select } from '../src/ui/components/Select';
import { ZeroLatchLogo } from '../src/ui/components/ZeroLatchLogo';
import { useI18n } from '../src/ui/useI18n';
import { applyTheme } from '../src/ui/useTheme';
import '../src/ui/theme.css';
import {
  installChromeMock,
  setMockLanguage,
  setMockTheme,
  setMockVaultMode,
  setOnOpenOptionsHandler,
} from './chromeMock';

installChromeMock();
applyTheme('light');

type PreviewScreen =
  | 'popup-unlocked'
  | 'popup-locked'
  | 'popup-onboarding'
  | 'options'
  | 'page-widgets';

function DesignPreviewShell() {
  const [screen, setScreen] = useState<PreviewScreen>('popup-unlocked');
  const [theme, setTheme] = useState<'dark' | 'light'>('light');
  const [language, setLanguage] = useState<LanguagePreference>('auto');
  const [renderKey, setRenderKey] = useState(0);
  const { t } = useI18n(language);

  setOnOpenOptionsHandler(() => {
    setMockVaultMode('unlocked');
    setScreen('options');
    setRenderKey((k) => k + 1);
  });

  const switchScreen = (next: PreviewScreen) => {
    if (next === 'popup-unlocked' || next === 'options' || next === 'page-widgets') {
      setMockVaultMode('unlocked');
    } else if (next === 'popup-locked') {
      setMockVaultMode('locked');
    } else if (next === 'popup-onboarding') {
      setMockVaultMode('onboarding');
    }
    setScreen(next);
    setRenderKey((k) => k + 1);
  };

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    setMockTheme(next);
    applyTheme(next);
    setRenderKey((k) => k + 1);
  };

  const changeLanguage = (nextLang: LanguagePreference) => {
    setLanguage(nextLang);
    setMockLanguage(nextLang);
    setRenderKey((k) => k + 1);
  };

  const tabs: Array<{ id: PreviewScreen; label: string }> = [
    { id: 'popup-unlocked', label: 'Popup' },
    { id: 'popup-locked', label: t.auth.lockedTitle },
    { id: 'popup-onboarding', label: t.auth.createTitle },
    { id: 'options', label: t.common.settings },
    { id: 'page-widgets', label: 'Widgets' },
  ];

  return (
    <div className="min-h-screen bg-[var(--zl-bg)] text-[var(--zl-text)]">
      {/* Compact responsive preview toolbar */}
      <div className="sticky top-0 z-50 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--zl-border)] bg-[var(--zl-surface)]/95 px-4 py-2 backdrop-blur-md">
        <div className="flex shrink-0 items-center gap-2">
          <ZeroLatchLogo size={22} />
          <span className="text-xs font-semibold tracking-tight">ZeroLatch Preview</span>
        </div>

        <div className="flex items-center gap-1 overflow-x-auto">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => switchScreen(tab.id)}
              className={`shrink-0 rounded-[8px] border px-2.5 py-1 text-xs font-medium transition ${
                screen === tab.id
                  ? 'border-[var(--zl-accent)] bg-[var(--zl-accent)] text-white'
                  : 'border-[var(--zl-border)] bg-[var(--zl-bg)] text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Select
            aria-label="Preview Language"
            value={language}
            onChange={(e) => changeLanguage(e.target.value as LanguagePreference)}
            className="!py-1 !pr-7 !pl-2.5 text-xs"
          >
            {(Object.entries(LANGUAGE_LABELS) as Array<[LanguagePreference, string]>).map(
              ([code, label]) => (
                <option key={code} value={code}>
                  {label}
                </option>
              ),
            )}
          </Select>

          <button
            type="button"
            onClick={toggleTheme}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1 text-xs font-medium text-[var(--zl-text)] hover:bg-[var(--zl-surface-hover)]"
          >
            {theme === 'dark' ? (
              <Sun className="h-3.5 w-3.5" strokeWidth={1.5} />
            ) : (
              <Moon className="h-3.5 w-3.5" strokeWidth={1.5} />
            )}
            {theme === 'dark' ? 'Light' : 'Dark'}
          </button>
        </div>
      </div>

      {/* Stage */}
      <div className="p-4 sm:p-6">
        {(screen === 'popup-unlocked' ||
          screen === 'popup-locked' ||
          screen === 'popup-onboarding') && (
          <div className="mx-auto w-full max-w-[390px] overflow-hidden rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-bg)] shadow-2xl">
            <PopupApp key={renderKey} />
          </div>
        )}

        {screen === 'options' && (
          <div className="mx-auto flex min-h-[660px] max-w-[1020px] flex-col overflow-hidden rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-bg)] shadow-xl">
            <OptionsApp key={renderKey} />
          </div>
        )}

        {screen === 'page-widgets' && (
          <div className="relative mx-auto max-w-4xl rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-6 shadow-xl">
            <div className="mb-5 border-b border-[var(--zl-border)] pb-3">
              <p className="text-[11px] text-[var(--zl-text-muted)]">
                https://github.com/sessions/two-factor
              </p>
              <h2 className="mt-1 text-sm font-semibold">ShadowRoot Inline Widgets</h2>
            </div>

            <div className="max-w-sm rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-bg)] p-4">
              <label className="block text-xs font-medium text-[var(--zl-text-muted)]">
                Two-factor authentication code
              </label>
              <input
                type="text"
                defaultValue=""
                placeholder="XXXXXX"
                className="zl-tabular mt-2 w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-2 text-sm"
              />
            </div>

            <div
              className={`mt-6 grid gap-6 md:grid-cols-2 ${
                theme === 'light' ? 'zl-theme-light' : 'zl-theme-dark'
              }`}
            >
              <div className="relative min-h-[250px]">
                <p className="mb-2 text-xs font-medium text-[var(--zl-text-muted)]">
                  AutofillWidget
                </p>
                <div className="[&>div]:!static [&>div]:!z-10">
                  <AutofillWidget
                    locked={false}
                    etldPlusOne="github.com"
                    isOriginApproved={false}
                    language={language}
                    candidates={[
                      {
                        id: 'e-github',
                        issuer: 'GitHub',
                        accountName: 'alex@company.dev',
                        spaceId: 'sp-work',
                        spaceLabel: 'Рабочий',
                        spaceColor: '#3B82F6',
                        isExactSessionMatch: true,
                        kind: 'totp',
                        digits: 6,
                        period: 30,
                      },
                      {
                        id: 'e-github-personal',
                        issuer: 'GitHub',
                        accountName: 'perlyer.home@gmail.com',
                        spaceId: 'sp-personal',
                        spaceLabel: 'Личный',
                        spaceColor: '#10B981',
                        isExactSessionMatch: false,
                        kind: 'totp',
                        digits: 6,
                        period: 30,
                      },
                    ]}
                    anchorRect={null}
                    onSelectCandidate={async () => {
                      const res = await generateTotpWithGuard('JBSWY3DPEHPK3PXP');
                      return { code: res.code, isNextWindow: res.isNextWindow, waitMs: res.waitMs };
                    }}
                    onApproveOrigin={async () => {}}
                    onDismiss={() => {}}
                  />
                </div>
              </div>

              <div className="relative min-h-[250px]">
                <p className="mb-2 text-xs font-medium text-[var(--zl-text-muted)]">
                  QrEnrollmentToast
                </p>
                <div className="[&>div]:!static [&>div]:!z-10">
                  <QrEnrollmentToast
                    draft={{
                      issuer: 'Cloudflare',
                      accountName: 'infra@company.dev',
                      secretBase32: 'MFRGGZDFMZTWQ2LK',
                      kind: 'totp',
                      algorithm: 'SHA1',
                      digits: 6,
                      period: 30,
                      allowedDomains: ['cloudflare.com'],
                    }}
                    isDuplicate={false}
                    language={language}
                    spaces={[
                      { id: 'sp-work', label: 'Рабочий', colorTag: '#3B82F6' },
                      { id: 'sp-personal', label: 'Личный', colorTag: '#10B981' },
                    ]}
                    vaultLocked={false}
                    onSaveAndVerify={async () => {
                      const res = await generateTotpWithGuard('MFRGGZDFMZTWQ2LK');
                      return { code: res.code, isNextWindow: res.isNextWindow };
                    }}
                    onDismiss={() => {}}
                  />
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <DesignPreviewShell />
  </StrictMode>,
);
