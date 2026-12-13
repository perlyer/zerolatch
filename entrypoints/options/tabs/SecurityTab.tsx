import { Fingerprint, KeyRound, Shield, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { bytesToHex } from '../../../src/core/crypto/bytes';
import {
  isWebAuthnPrfSupported,
  registerWebAuthnPrfCredential,
} from '../../../src/core/crypto/webauthnPrf';
import { LANGUAGE_LABELS, translateError } from '../../../src/core/i18n';
import type { VaultSnapshotResponse } from '../../../src/core/messaging/protocol';
import type {
  KdfProfileName,
  LanguagePreference,
  ThemePreference,
} from '../../../src/core/types';
import { sendExtensionMessage } from '../../../src/ui/client';
import { CollapsibleDrawer } from '../../../src/ui/components/CollapsibleDrawer';
import { InfoTooltip } from '../../../src/ui/components/InfoTooltip';
import { Select } from '../../../src/ui/components/Select';
import { useToast } from '../../../src/ui/components/Toast';
import { useI18n } from '../../../src/ui/useI18n';
import { ApprovedSitesTab } from './ApprovedSitesTab';
import { KeePassXcTab } from './KeePassXcTab';

function clampInt(raw: string, min: number, max: number, fallback: number): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

export function SecurityTab({
  snapshot,
  onRefresh,
  initialApprovedSitesOpen = false,
  pendingApproveOrigin = null,
  onApproveOriginConsumed,
}: {
  snapshot: VaultSnapshotResponse;
  onRefresh: () => Promise<void>;
  initialApprovedSitesOpen?: boolean;
  pendingApproveOrigin?: string | null;
  onApproveOriginConsumed?: () => void;
}) {
  const { pushToast } = useToast();
  const { t } = useI18n(snapshot.settings.language);
  const [autoLockMinutesInput, setAutoLockMinutesInput] = useState(
    String(snapshot.settings.autoLockMinutes),
  );
  const [lockOnOsIdle, setLockOnOsIdle] = useState(snapshot.settings.lockOnOsIdle);
  const [clipboardClearSecondsInput, setClipboardClearSecondsInput] = useState(
    String(snapshot.settings.clipboardClearSeconds),
  );
  const [theme, setTheme] = useState<ThemePreference>(snapshot.settings.theme);
  const [language, setLanguage] = useState<LanguagePreference>(snapshot.settings.language);
  const [kdfProfile, setKdfProfile] = useState<KdfProfileName>(snapshot.settings.kdfProfile);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [approvedSitesOpen, setApprovedSitesOpen] = useState(
    initialApprovedSitesOpen || Boolean(pendingApproveOrigin),
  );
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setAutoLockMinutesInput(String(snapshot.settings.autoLockMinutes));
    setLockOnOsIdle(snapshot.settings.lockOnOsIdle);
    setClipboardClearSecondsInput(String(snapshot.settings.clipboardClearSeconds));
    setTheme(snapshot.settings.theme);
    setLanguage(snapshot.settings.language);
    setKdfProfile(snapshot.settings.kdfProfile);
  }, [snapshot.settings]);

  useEffect(() => {
    if (initialApprovedSitesOpen || pendingApproveOrigin) {
      setApprovedSitesOpen(true);
    }
  }, [initialApprovedSitesOpen, pendingApproveOrigin]);

  const prfSupported = isWebAuthnPrfSupported();
  const prfSlots = snapshot.slots.filter((s) => s.type === 'webauthn-prf');

  const saveGeneral = async () => {
    if (busy) return;
    const autoLockMinutes = clampInt(autoLockMinutesInput, 1, 240, 15);
    const clipboardClearSeconds = clampInt(clipboardClearSecondsInput, 0, 300, 30);
    setAutoLockMinutesInput(String(autoLockMinutes));
    setClipboardClearSecondsInput(String(clipboardClearSeconds));

    setBusy(true);
    try {
      await sendExtensionMessage({
        type: 'UPDATE_SETTINGS',
        patch: {
          autoLockMinutes,
          lockOnOsIdle,
          clipboardClearSeconds,
          theme,
          language,
        },
      });
      pushToast('success', t.common.save);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (newPassword.length < 8) {
      pushToast('warning', t.auth.min8Chars);
      return;
    }
    if (newPassword !== confirmPassword) {
      pushToast('error', t.auth.passwordMismatch);
      return;
    }
    setBusy(true);
    try {
      await sendExtensionMessage({
        type: 'CHANGE_MASTER_PASSWORD',
        newPassword,
        kdfProfile,
      });
      setNewPassword('');
      setConfirmPassword('');
      pushToast('success', t.options.updatePasswordBtn);
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterPasskey = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const reg = await registerWebAuthnPrfCredential('ZeroLatch Vault');
      await sendExtensionMessage({
        type: 'REGISTER_PRF_SLOT',
        credentialIdBase64Url: reg.credentialIdBase64Url,
        prfOutputHex: bytesToHex(reg.prfOutput),
        prfSaltHex: bytesToHex(reg.prfSalt),
      });
      pushToast('success', 'Passkey (WebAuthn PRF)');
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveKeySlot = async (slotId: string) => {
    if (busy) return;
    setBusy(true);
    try {
      await sendExtensionMessage({
        type: 'REMOVE_KEY_SLOT',
        slotId,
      });
      pushToast('warning', 'Passkey');
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div>
        <div className="flex items-center gap-1.5">
          <h2 className="text-base font-semibold">{t.options.securityTitle}</h2>
          <InfoTooltip text={t.options.securityTooltip} />
        </div>
        <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.options.securitySubtitle}</p>
      </div>

      {/* General Security + Language + Theme */}
      <section className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
          <h3 className="text-sm font-semibold">{t.options.lockAndLookTitle}</h3>
        </div>

        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex flex-col gap-1">
            <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
              {t.options.autoLockLabel}
            </span>
            <input
              type="number"
              min={1}
              max={240}
              value={autoLockMinutesInput}
              onChange={(e) => setAutoLockMinutesInput(e.target.value)}
              className="zl-tabular rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
              {t.options.clipboardClearLabel}
            </span>
            <input
              type="number"
              min={0}
              max={300}
              value={clipboardClearSecondsInput}
              onChange={(e) => setClipboardClearSecondsInput(e.target.value)}
              className="zl-tabular rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
              {t.options.themeLabel}
            </span>
            <Select
              value={theme}
              onChange={(e) => setTheme(e.target.value as ThemePreference)}
            >
              <option value="system">{t.options.themeSystem}</option>
              <option value="dark">{t.options.themeDark}</option>
              <option value="light">{t.options.themeLight}</option>
            </Select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
              {t.options.languageLabel}
            </span>
            <Select
              value={language}
              onChange={(e) => setLanguage(e.target.value as LanguagePreference)}
            >
              {(Object.entries(LANGUAGE_LABELS) as Array<[LanguagePreference, string]>).map(
                ([code, label]) => (
                  <option key={code} value={code}>
                    {code === 'auto' ? t.options.languageAuto : label}
                  </option>
                ),
              )}
            </Select>
          </label>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-[var(--zl-text-muted)]">
            <input
              type="checkbox"
              checked={lockOnOsIdle}
              onChange={(e) => setLockOnOsIdle(e.target.checked)}
            />
            {t.options.lockOnOsIdle}
          </label>

          <button
            type="button"
            disabled={busy}
            onClick={() => void saveGeneral()}
            className="rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
          >
            {busy ? t.common.saving : t.common.save}
          </button>
        </div>
      </section>

      {/* Passkey WebAuthn PRF */}
      <section className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Fingerprint className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
            <div>
              <div className="flex items-center gap-1.5">
                <h3 className="text-sm font-semibold">{t.options.passkeyTitle}</h3>
                <InfoTooltip text={t.options.passkeyTooltip} />
              </div>
              <p className="text-[11px] text-[var(--zl-text-muted)]">{t.options.passkeySubtitle}</p>
            </div>
          </div>

          <button
            type="button"
            disabled={!prfSupported || busy}
            onClick={() => void handleRegisterPasskey()}
            className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-1.5 text-xs font-medium hover:bg-[var(--zl-surface-hover)] disabled:opacity-50"
          >
            {t.options.bindPasskey}
          </button>
        </div>

        {prfSlots.length > 0 && (
          <div className="mt-3 flex flex-col gap-1.5">
            {prfSlots.map((slot) => (
              <div
                key={slot.slotId}
                className="flex items-center justify-between rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs"
              >
                <span className="zl-tabular truncate text-[var(--zl-text-muted)]">
                  {slot.credentialIdBase64Url.slice(0, 28)}...
                </span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRemoveKeySlot(slot.slotId)}
                  className="rounded-[6px] p-1 text-[var(--zl-danger)] hover:bg-[var(--zl-danger-bg)] disabled:opacity-50"
                  title={t.common.delete}
                  aria-label={t.common.delete}
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <CollapsibleDrawer title={t.options.changePwdTitle} subtitle={t.options.changePwdSubtitle}>
        <form onSubmit={(e) => void handleChangePassword(e)} className="grid gap-2.5 sm:grid-cols-3">
          <input
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder={t.options.newPasswordPlaceholder}
            aria-label={t.options.newPasswordPlaceholder}
            className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
          />
          <input
            type="password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            placeholder={t.options.repeatPasswordPlaceholder}
            aria-label={t.options.repeatPasswordPlaceholder}
            className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
          />
          <Select
            value={kdfProfile}
            onChange={(e) => setKdfProfile(e.target.value as KdfProfileName)}
          >
            <option value="owasp-min">{t.options.kdfOwaspMin}</option>
            <option value="balanced">{t.options.kdfBalanced}</option>
            <option value="standard">{t.options.kdfStandard}</option>
          </Select>
          <button
            type="submit"
            disabled={busy}
            className="inline-flex w-fit items-center gap-1.5 rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60 sm:col-span-3"
          >
            <KeyRound className="h-3.5 w-3.5" strokeWidth={1.5} />
            {t.options.updatePasswordBtn}
          </button>
        </form>
      </CollapsibleDrawer>

      <CollapsibleDrawer
        open={approvedSitesOpen}
        onOpenChange={setApprovedSitesOpen}
        title={t.options.approvedSitesTitle}
        subtitle={`${snapshot.settings.approvedOrigins.length}`}
      >
        <ApprovedSitesTab
          snapshot={snapshot}
          onRefresh={onRefresh}
          pendingOrigin={pendingApproveOrigin}
          onPendingConsumed={onApproveOriginConsumed}
        />
      </CollapsibleDrawer>

      <CollapsibleDrawer title={t.options.keepassTitle} subtitle={t.options.keepassSubtitle}>
        <KeePassXcTab snapshot={snapshot} onRefresh={onRefresh} />
      </CollapsibleDrawer>
    </div>
  );
}
