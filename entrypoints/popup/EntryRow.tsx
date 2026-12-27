import { Check, Copy, Pencil, QrCode, RefreshCw, Star, Trash2 } from 'lucide-react';
import { memo, useCallback } from 'react';
import type { TranslationDict } from '../../src/core/i18n';
import { formatOtpCode, getTotpWindowInfo } from '../../src/core/otp/totp';
import type { OtpEntry } from '../../src/core/types';
import { CountdownRing } from '../../src/ui/components/CountdownRing';
import { IssuerMonogram } from '../../src/ui/components/IssuerMonogram';
import { useClockSecond } from './clock';

const TotpCodeAndRing = memo(function TotpCodeAndRing({
  code,
  nextCode,
  period,
  privacyBlur,
  isCopied,
  copiedLabel,
  refreshInTemplate,
}: {
  code: string;
  nextCode: string | undefined;
  period: number;
  privacyBlur: boolean;
  isCopied: boolean;
  copiedLabel: string;
  refreshInTemplate: string;
}) {
  const nowSec = useClockSecond(true);
  const win = getTotpWindowInfo(period, nowSec * 1000);

  return (
    <>
      <div className="flex flex-col items-end">
        <span
          key={code}
          className={`zl-tabular zl-code-flip whitespace-nowrap text-sm font-bold tracking-wider text-[var(--zl-text)] transition ${
            privacyBlur ? 'blur-[5px] group-hover:blur-none' : ''
          }`}
        >
          {formatOtpCode(code)}
        </span>
        {isCopied ? (
          <span
            style={{ color: 'var(--zl-success)' }}
            className="whitespace-nowrap text-[10px] font-semibold"
          >
            {copiedLabel}
          </span>
        ) : (
          win.remainingSeconds <= 5 &&
          nextCode && (
            <span
              className={`zl-tabular text-[10px] text-[var(--zl-warning)] transition ${
                privacyBlur ? 'blur-[3px] group-hover:blur-none' : ''
              }`}
            >
              → {formatOtpCode(nextCode)}
            </span>
          )
        )}
      </div>

      <CountdownRing
        remainingSeconds={win.remainingSeconds}
        period={period}
        progress={win.progress}
        size={28}
        title={refreshInTemplate
          .replace('{seconds}', String(win.remainingSeconds))
          .replace('{period}', String(period))}
      />
    </>
  );
});

export interface EntryRowProps {
  entry: OtpEntry;
  index: number;
  code: string;
  nextCode: string | undefined;
  isSiteMatch: boolean;
  spaceColorTag: string | undefined;
  isSelected: boolean;
  isCopied: boolean;
  isHotpBusy: boolean;
  privacyBlur: boolean;
  t: TranslationDict;
  onSelectIndex: (index: number) => void;
  onCopy: (entry: OtpEntry) => void;
  onAutofill: (entry: OtpEntry) => void;
  onToggleFavorite: (entry: OtpEntry) => void;
  onEdit: (entry: OtpEntry) => void;
  onDelete: (entry: OtpEntry) => void;
  onShowQr: (entry: OtpEntry) => void;
  onNextHotp: (entryId: string) => void;
  registerRowRef: (index: number, el: HTMLDivElement | null) => void;
}

export const EntryRow = memo(function EntryRow({
  entry,
  index,
  code,
  nextCode,
  isSiteMatch,
  spaceColorTag,
  isSelected,
  isCopied,
  isHotpBusy,
  privacyBlur,
  t,
  onSelectIndex,
  onCopy,
  onAutofill,
  onToggleFavorite,
  onEdit,
  onDelete,
  onShowQr,
  onNextHotp,
  registerRowRef,
}: EntryRowProps) {
  const handleRef = useCallback(
    (el: HTMLDivElement | null) => {
      registerRowRef(index, el);
    },
    [index, registerRowRef],
  );

  return (
    <div
      ref={handleRef}
      role="option"
      aria-selected={isSelected}
      onMouseEnter={() => onSelectIndex(index)}
      onClick={() => onCopy(entry)}
      style={{
        animationDelay: `${Math.min(index, 8) * 20}ms`,
        ...(isCopied
          ? {
              borderColor: 'var(--zl-success-border)',
              boxShadow: '0 0 0 1px var(--zl-success-bg)',
            }
          : isSelected
            ? {
                borderColor: 'var(--zl-accent)',
                boxShadow: '0 0 0 1px var(--zl-accent-glow)',
              }
            : undefined),
      }}
      className="zl-fade-up group relative flex cursor-pointer items-center justify-between rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-2.5 transition duration-150 hover:bg-[var(--zl-surface-hover)] active:scale-[0.99]"
    >
      <div className="flex min-w-0 flex-1 items-center gap-2.5 pr-2">
        <IssuerMonogram issuer={entry.issuer} size={34} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span className="truncate text-xs font-semibold text-[var(--zl-text)]">
              {entry.issuer}
            </span>
            {isSiteMatch && (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onAutofill(entry);
                }}
                title={t.popup.autofillSite}
                aria-label={t.popup.autofillSite}
                style={{
                  backgroundColor: 'var(--zl-success-bg)',
                  borderColor: 'var(--zl-success-border)',
                  color: 'var(--zl-success)',
                }}
                className="shrink-0 whitespace-nowrap rounded-[6px] border px-1.5 py-0.5 text-[9px] font-semibold transition hover:opacity-85 active:scale-95"
              >
                {t.popup.siteBadge} ↵
              </button>
            )}
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onToggleFavorite(entry);
              }}
              className={`shrink-0 transition ${
                entry.favorite
                  ? 'opacity-100'
                  : 'opacity-0 group-hover:opacity-60 group-focus-within:opacity-60 focus:opacity-100 hover:!opacity-100'
              }`}
              title={t.popup.favoriteToggle}
              aria-label={t.popup.favoriteToggle}
              aria-pressed={Boolean(entry.favorite)}
            >
              <Star
                className={`h-3 w-3 transition-transform ${
                  entry.favorite
                    ? 'zl-pop fill-amber-400 text-amber-400'
                    : 'text-[var(--zl-text-muted)]'
                }`}
                strokeWidth={1.5}
              />
            </button>
          </div>
          <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[var(--zl-text-muted)]">
            {spaceColorTag && (
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full"
                style={{ backgroundColor: spaceColorTag }}
              />
            )}
            <span className="truncate">{entry.accountName}</span>
            {entry.kind === 'hotp' && (
              <span className="zl-tabular shrink-0 rounded-[4px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-1 py-0 text-[9px] text-[var(--zl-text-muted)]">
                #{entry.counter ?? 0}
              </span>
            )}
          </div>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {entry.kind !== 'hotp' ? (
          <TotpCodeAndRing
            code={code}
            nextCode={nextCode}
            period={entry.period}
            privacyBlur={privacyBlur}
            isCopied={isCopied}
            copiedLabel={t.common.copied}
            refreshInTemplate={t.common.refreshIn}
          />
        ) : (
          <div className="flex flex-col items-end">
            <span
              key={code}
              className={`zl-tabular zl-code-flip whitespace-nowrap text-sm font-bold tracking-wider text-[var(--zl-text)] transition ${
                privacyBlur ? 'blur-[5px] group-hover:blur-none' : ''
              }`}
            >
              {formatOtpCode(code)}
            </span>
            {isCopied && (
              <span
                style={{ color: 'var(--zl-success)' }}
                className="whitespace-nowrap text-[10px] font-semibold"
              >
                {t.common.copied}
              </span>
            )}
          </div>
        )}

        {/* Fixed-width right slot: swaps ONLY Ring/Refresh + Copy + QR with action buttons on hover, keeping OTP digits 100% legible */}
        <div
          className={`relative flex h-7 shrink-0 items-center justify-end ${
            entry.kind === 'hotp' ? 'w-[84px]' : 'w-[64px]'
          }`}
          onClick={(e) => e.stopPropagation()}
        >
          <div className="flex items-center justify-end gap-1 transition-opacity duration-150 group-focus-within:opacity-0 group-hover:opacity-0">
            {entry.kind === 'hotp' && (
              <button
                type="button"
                disabled={isHotpBusy}
                onClick={() => onNextHotp(entry.id)}
                className="flex h-7 w-7 items-center justify-center rounded-[6px] text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-bg)] hover:text-[var(--zl-accent)] disabled:opacity-50"
                title={t.popup.hotpNextCode}
                aria-label={t.popup.hotpNextCode}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isHotpBusy ? 'animate-spin' : ''}`}
                  strokeWidth={1.5}
                />
              </button>
            )}
            <button
              type="button"
              onClick={() => onCopy(entry)}
              className="rounded-[6px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-text)]"
              title={t.popup.copyCode}
              aria-label={t.popup.copyCode}
            >
              {isCopied ? (
                <Check
                  className="zl-pop h-3.5 w-3.5"
                  style={{ color: 'var(--zl-success)' }}
                  strokeWidth={1.75}
                />
              ) : (
                <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
              )}
            </button>
            <button
              type="button"
              onClick={() => onShowQr(entry)}
              className="rounded-[6px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-accent)]"
              title={t.popup.showQr}
              aria-label={t.popup.showQr}
            >
              <QrCode className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          </div>

          <div className="pointer-events-none absolute inset-0 flex items-center justify-end gap-0.5 opacity-0 transition-opacity duration-150 group-focus-within:pointer-events-auto group-focus-within:opacity-100 group-hover:pointer-events-auto group-hover:opacity-100">
            {entry.kind === 'hotp' && (
              <button
                type="button"
                disabled={isHotpBusy}
                onClick={() => onNextHotp(entry.id)}
                className="inline-flex rounded-[6px] p-[3px] text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-accent)] disabled:opacity-50"
                title={t.popup.hotpNextCode}
                aria-label={t.popup.hotpNextCode}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isHotpBusy ? 'animate-spin' : ''}`}
                  strokeWidth={1.5}
                />
              </button>
            )}
            <button
              type="button"
              onClick={() => onEdit(entry)}
              className="inline-flex rounded-[6px] p-[3px] text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-text)]"
              title={t.common.edit}
              aria-label={t.common.edit}
            >
              <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              onClick={() => onDelete(entry)}
              className="inline-flex rounded-[6px] p-[3px] text-[var(--zl-text-muted)] hover:bg-[var(--zl-danger-bg)] hover:text-[var(--zl-danger)]"
              title={t.common.delete}
              aria-label={t.common.delete}
            >
              <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              onClick={() => onShowQr(entry)}
              className="inline-flex rounded-[6px] p-[3px] text-[var(--zl-text-muted)] hover:bg-[var(--zl-bg)] hover:text-[var(--zl-accent)]"
              title={t.popup.showQr}
              aria-label={t.popup.showQr}
            >
              <QrCode className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
});
