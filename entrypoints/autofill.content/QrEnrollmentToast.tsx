import { CheckCircle2, ChevronDown, Lock, QrCode, ShieldCheck, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { getTranslations } from '../../src/core/i18n';
import { formatOtpCode } from '../../src/core/otp/totp';
import type { LanguagePreference, OtpEntryDraft } from '../../src/core/types';

interface QrEnrollmentToastProps {
  draft: OtpEntryDraft;
  isDuplicate: boolean;
  existingEntryId?: string;
  existingIssuer?: string;
  existingAccountName?: string;
  spaces: Array<{ id: string; label: string; colorTag: string }>;
  vaultLocked: boolean;
  language?: LanguagePreference;
  onSaveAndVerify: (
    editedDraft: OtpEntryDraft,
    spaceId: string,
  ) => Promise<{ code: string; isNextWindow: boolean }>;
  onRequestUnlock?: () => void;
  onDismiss: () => void;
}

export function QrEnrollmentToast({
  draft,
  isDuplicate,
  existingIssuer,
  existingAccountName,
  spaces,
  vaultLocked,
  language = 'auto',
  onSaveAndVerify,
  onRequestUnlock,
  onDismiss,
}: QrEnrollmentToastProps) {
  const { t } = getTranslations(language);
  const [issuer, setIssuer] = useState(draft.issuer);
  const [accountName, setAccountName] = useState(draft.accountName);
  const [spaceId, setSpaceId] = useState(spaces[0]?.id ?? 'default');
  const [busy, setBusy] = useState(false);
  const [doneMessage, setDoneMessage] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const dismissTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    if (spaces.length === 0) return;
    if (!spaces.some((s) => s.id === spaceId)) {
      setSpaceId(spaces[0]!.id);
    }
  }, [spaces, spaceId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.isTrusted) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onDismiss();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [onDismiss]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (dismissTimerRef.current !== null) {
        window.clearTimeout(dismissTimerRef.current);
        dismissTimerRef.current = null;
      }
    };
  }, []);

  const handleAction = async () => {
    if (busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await onSaveAndVerify(
        {
          ...draft,
          issuer: issuer.trim() || draft.issuer,
          accountName: accountName.trim() || draft.accountName,
        },
        spaceId,
      );
      if (!mountedRef.current) return;
      setDoneMessage(formatOtpCode(res.code));
      if (dismissTimerRef.current !== null) {
        window.clearTimeout(dismissTimerRef.current);
      }
      dismissTimerRef.current = window.setTimeout(onDismiss, 1400);
    } catch (err) {
      if (!mountedRef.current) return;
      setErrorMsg(err instanceof Error ? err.message : t.common.unknownError);
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  };

  return (
    <div
      style={{
        backgroundColor: 'var(--zls-surface, var(--zl-surface))',
        borderColor: 'var(--zls-border, var(--zl-border))',
        color: 'var(--zls-text, var(--zl-text))',
        fontFamily:
          '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
      }}
      className="zl-widget-in fixed right-4 bottom-4 z-[2147483647] w-[340px] rounded-[12px] border p-3.5 shadow-2xl"
      role="dialog"
      aria-label="ZeroLatch QR Enrollment"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <div
            style={{
              backgroundColor: 'var(--zls-bg, var(--zl-bg))',
              borderColor: 'var(--zls-border, var(--zl-border))',
              color: 'var(--zls-accent, var(--zl-accent))',
            }}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] border"
          >
            <QrCode className="h-4 w-4" strokeWidth={1.5} />
          </div>
          <div className="min-w-0">
            <p className="truncate text-[12px] font-semibold">
              {isDuplicate ? t.widget.qrAlreadySaved : t.widget.qrFound}
            </p>
            <p
              style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
              className="truncate text-[11px]"
            >
              {isDuplicate
                ? `${existingIssuer ?? issuer} · ${existingAccountName ?? accountName}`
                : t.widget.qrSaveSubtitle}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
          className="rounded-[6px] p-1 hover:opacity-80"
          aria-label={t.common.close}
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>

      {vaultLocked ? (
        <div className="mt-3 flex flex-col gap-2">
          <div
            style={{
              backgroundColor: 'var(--zls-bg, var(--zl-bg))',
              borderColor: 'var(--zls-border, var(--zl-border))',
              color: 'var(--zls-text-muted, var(--zl-text-muted))',
            }}
            className="flex items-start gap-2 rounded-[8px] border p-2.5 text-[11px]"
          >
            <Lock
              className="mt-0.5 h-3.5 w-3.5 shrink-0"
              style={{ color: 'var(--zls-warning, var(--zl-warning))' }}
              strokeWidth={1.5}
            />
            <span>{t.widget.unlockFirst}</span>
          </div>
          {onRequestUnlock && (
            <button
              type="button"
              onClick={onRequestUnlock}
              style={{ backgroundColor: 'var(--zls-accent, var(--zl-accent))' }}
              className="flex w-full items-center justify-center gap-1.5 rounded-[8px] px-3 py-2 text-[12px] font-semibold text-white transition hover:opacity-90 active:scale-[0.985]"
            >
              <Lock className="h-3.5 w-3.5" strokeWidth={1.5} />
              {t.common.unlock}
            </button>
          )}
        </div>
      ) : (
        <div className="mt-3 flex flex-col gap-2">
          {!isDuplicate && (
            <>
              <div className="grid grid-cols-2 gap-2">
                <label className="flex flex-col gap-1">
                  <span
                    style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                    className="text-[10px] font-medium"
                  >
                    {t.popup.issuerLabel}
                  </span>
                  <input
                    type="text"
                    value={issuer}
                    onChange={(e) => setIssuer(e.target.value)}
                    style={{
                      backgroundColor: 'var(--zls-bg, var(--zl-bg))',
                      borderColor: 'var(--zls-border, var(--zl-border))',
                      color: 'var(--zls-text, var(--zl-text))',
                    }}
                    className="rounded-[8px] border px-2 py-1 text-[12px] focus:outline-none"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span
                    style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                    className="text-[10px] font-medium"
                  >
                    {t.popup.accountLabel}
                  </span>
                  <input
                    type="text"
                    value={accountName}
                    onChange={(e) => setAccountName(e.target.value)}
                    style={{
                      backgroundColor: 'var(--zls-bg, var(--zl-bg))',
                      borderColor: 'var(--zls-border, var(--zl-border))',
                      color: 'var(--zls-text, var(--zl-text))',
                    }}
                    className="rounded-[8px] border px-2 py-1 text-[12px] focus:outline-none"
                  />
                </label>
              </div>

              {spaces.length > 0 && (
                <label className="flex flex-col gap-1">
                  <span
                    style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                    className="text-[10px] font-medium"
                  >
                    {t.popup.spaceLabel}
                  </span>
                  <div className="relative">
                    <select
                      value={spaceId}
                      onChange={(e) => setSpaceId(e.target.value)}
                      style={{
                        backgroundColor: 'var(--zls-bg, var(--zl-bg))',
                        borderColor: 'var(--zls-border, var(--zl-border))',
                        color: 'var(--zls-text, var(--zl-text))',
                        WebkitAppearance: 'none',
                        MozAppearance: 'none',
                        appearance: 'none',
                      }}
                      className="w-full appearance-none rounded-[8px] border py-1 pr-[28px] pl-2 text-[12px] focus:outline-none"
                    >
                      {spaces.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.label}
                        </option>
                      ))}
                    </select>
                    <ChevronDown
                      className="pointer-events-none absolute top-1/2 right-[8px] h-[14px] w-[14px] -translate-y-1/2"
                      style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                  </div>
                </label>
              )}
            </>
          )}

          {errorMsg && (
            <div
              style={{
                backgroundColor: 'var(--zls-danger-bg, var(--zl-danger-bg))',
                borderColor: 'var(--zls-danger-border, var(--zl-danger-border))',
                color: 'var(--zls-danger, var(--zl-danger))',
              }}
              className="rounded-[8px] border px-2.5 py-1.5 text-[11px]"
            >
              {errorMsg}
            </div>
          )}

          {doneMessage ? (
            <div
              style={{
                backgroundColor: 'var(--zls-success-bg, var(--zl-success-bg))',
                borderColor: 'var(--zls-success-border, var(--zl-success-border))',
                color: 'var(--zls-success, var(--zl-success))',
              }}
              className="flex items-center gap-1.5 rounded-[8px] border px-2.5 py-2 text-[12px] font-medium"
            >
              <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.5} />
              <span className="zl-tabular">{doneMessage}</span>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => void handleAction()}
              disabled={busy}
              style={{
                backgroundColor: 'var(--zls-accent, var(--zl-accent))',
              }}
              className="mt-1 flex w-full items-center justify-center gap-1.5 rounded-[8px] px-3 py-2 text-[12px] font-semibold text-white transition hover:opacity-90 active:scale-[0.985] disabled:opacity-60"
            >
              <ShieldCheck className="h-4 w-4" strokeWidth={1.5} />
              {busy
                ? t.widget.saving
                : isDuplicate
                  ? t.widget.insertCodeBtn
                  : t.widget.saveAndInsertBtn}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
