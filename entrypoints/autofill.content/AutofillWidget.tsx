import { AlertTriangle, Check, KeyRound, Lock, X } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { BRAND } from '../../src/config/brand';
import { getTranslations } from '../../src/core/i18n';
import { formatOtpCode, getTotpWindowInfo } from '../../src/core/otp/totp';
import type { AutofillCandidate, LanguagePreference } from '../../src/core/types';
import { ZeroLatchLogo } from '../../src/ui/components/ZeroLatchLogo';

interface AutofillWidgetProps {
  locked: boolean;
  etldPlusOne: string | null;
  isOriginApproved: boolean;
  candidates: AutofillCandidate[];
  anchorRect: { top: number; left: number; width: number; height: number } | null;
  anchorEl?: Element | null;
  language?: LanguagePreference;
  onSelectCandidate: (candidate: AutofillCandidate) => Promise<{
    code: string;
    isNextWindow: boolean;
    waitMs: number;
  }>;
  onApproveOrigin: () => Promise<void>;
  onRequestUnlock?: () => void;
  onDismiss: () => void;
}

function hasNonEmptyHostInput(anchorEl?: Element | null): boolean {
  if (anchorEl instanceof HTMLInputElement && anchorEl.value.trim().length > 0) {
    return true;
  }
  const active = document.activeElement;
  if (
    active instanceof HTMLInputElement &&
    anchorEl &&
    ((anchorEl.parentElement && anchorEl.parentElement.contains(active)) ||
      (anchorEl.closest('form') !== null && anchorEl.closest('form') === active.closest('form'))) &&
    active.value.trim().length > 0
  ) {
    return true;
  }
  return false;
}

export function AutofillWidget({
  locked,
  etldPlusOne,
  isOriginApproved,
  candidates,
  anchorRect,
  anchorEl,
  language = 'auto',
  onSelectCandidate,
  onApproveOrigin,
  onRequestUnlock,
  onDismiss,
}: AutofillWidgetProps) {
  const { t } = getTranslations(language);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [filling, setFilling] = useState(false);
  const [approvedNow, setApprovedNow] = useState(isOriginApproved);
  const activeCandidate = candidates[selectedIndex] ?? candidates[0];
  const showCountdown = Boolean(!locked && activeCandidate && activeCandidate.kind !== 'hotp');
  const activePeriod =
    activeCandidate?.period && activeCandidate.period > 0 ? activeCandidate.period : 30;
  const [remainingSeconds, setRemainingSeconds] = useState(() =>
    getTotpWindowInfo(activePeriod, Date.now()).remainingSeconds,
  );
  const [rect, setRect] = useState(anchorRect);
  const [widgetHeight, setWidgetHeight] = useState(220);

  const widgetRef = useRef<HTMLDivElement | null>(null);
  const userNavigatedRef = useRef(false);
  const dismissTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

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

  // Reset per-target interaction state when anchorEl changes
  useEffect(() => {
    setSelectedIndex(0);
    setStatusMessage(null);
    setErrorMessage(null);
    setFilling(false);
    userNavigatedRef.current = false;
    if (dismissTimerRef.current !== null) {
      window.clearTimeout(dismissTimerRef.current);
      dismissTimerRef.current = null;
    }
  }, [anchorEl]);

  // Clamp selectedIndex and reset explicit navigation when candidates list changes
  useEffect(() => {
    userNavigatedRef.current = false;
    setSelectedIndex((prev) => {
      if (candidates.length === 0) return 0;
      return Math.min(prev, candidates.length - 1);
    });
  }, [candidates]);

  useEffect(() => {
    if (!showCountdown) return;
    let timerId: number | null = null;
    let cancelled = false;

    const tick = () => {
      if (cancelled) return;
      const now = Date.now();
      const next = getTotpWindowInfo(activePeriod, now).remainingSeconds;
      setRemainingSeconds((prev) => (prev === next ? prev : next));
      const msToNextSecond = 1000 - (now % 1000);
      timerId = window.setTimeout(tick, msToNextSecond + 5);
    };

    tick();
    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [showCountdown, activePeriod]);

  useEffect(() => {
    setApprovedNow(isOriginApproved);
  }, [isOriginApproved]);

  // Keep rect synchronized with anchorEl across scroll & resize
  useEffect(() => {
    if (!anchorEl) {
      setRect(anchorRect);
      return;
    }
    const updateRect = () => {
      const r = anchorEl.getBoundingClientRect();
      setRect((prev) =>
        prev &&
        prev.top === r.top &&
        prev.left === r.left &&
        prev.width === r.width &&
        prev.height === r.height
          ? prev
          : { top: r.top, left: r.left, width: r.width, height: r.height },
      );
    };
    updateRect();
    window.addEventListener('scroll', updateRect, true);
    window.addEventListener('resize', updateRect);
    return () => {
      window.removeEventListener('scroll', updateRect, true);
      window.removeEventListener('resize', updateRect);
    };
  }, [anchorEl, anchorRect]);

  useLayoutEffect(() => {
    const h = widgetRef.current?.offsetHeight;
    if (h && h > 0) {
      setWidgetHeight(h);
    }
  }, [locked, candidates.length, approvedNow, statusMessage, errorMessage]);

  const handleChoose = useCallback(
    async (idx: number) => {
      const candidate = candidates[idx];
      if (!candidate || filling || statusMessage) return;
      setFilling(true);
      setErrorMessage(null);
      try {
        const result = await onSelectCandidate(candidate);
        if (!mountedRef.current) return;
        setStatusMessage(formatOtpCode(result.code));
        if (dismissTimerRef.current !== null) {
          window.clearTimeout(dismissTimerRef.current);
        }
        dismissTimerRef.current = window.setTimeout(onDismiss, 900);
      } catch (err) {
        if (!mountedRef.current) return;
        setErrorMessage(err instanceof Error ? err.message : t.common.unknownError);
      } finally {
        if (mountedRef.current) {
          setFilling(false);
        }
      }
    },
    [candidates, filling, statusMessage, onSelectCandidate, onDismiss, t.common.unknownError],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.isTrusted) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onDismiss();
        return;
      }
      if (locked || candidates.length === 0) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopPropagation();
        userNavigatedRef.current = true;
        setSelectedIndex((prev) => (prev + 1) % candidates.length);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopPropagation();
        userNavigatedRef.current = true;
        setSelectedIndex((prev) => (prev - 1 + candidates.length) % candidates.length);
      } else if (e.key === 'Enter') {
        if (e.isComposing || statusMessage || filling) return;
        if (!userNavigatedRef.current && hasNonEmptyHostInput(anchorEl)) return;
        e.preventDefault();
        e.stopPropagation();
        void handleChoose(selectedIndex);
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [locked, candidates.length, selectedIndex, statusMessage, filling, anchorEl, handleChoose, onDismiss]);

  // Dismiss on outside pointerdown (ignoring clicks inside the widget, its shadow host, or target input)
  useEffect(() => {
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (
        target instanceof Element &&
        target.tagName.toLowerCase() === BRAND.shadowHostTag.toLowerCase()
      ) {
        return;
      }
      if (anchorEl && target && (anchorEl === target || anchorEl.contains(target))) {
        return;
      }
      if (
        widgetRef.current &&
        target &&
        (widgetRef.current.contains(target) || e.composedPath().includes(widgetRef.current))
      ) {
        return;
      }
      onDismiss();
    };

    window.addEventListener('pointerdown', onPointerDown, true);
    return () => window.removeEventListener('pointerdown', onPointerDown, true);
  }, [anchorEl, onDismiss]);

  const computeTopPos = (): number => {
    if (!rect) return 16;
    const margin = 12;
    const gap = 8;
    const spaceBelow = window.innerHeight - (rect.top + rect.height + gap) - margin;
    const spaceAbove = rect.top - gap - margin;
    const rawTop =
      spaceBelow < widgetHeight && spaceAbove > spaceBelow
        ? rect.top - widgetHeight - gap
        : rect.top + rect.height + gap;
    const maxTop = Math.max(margin, window.innerHeight - widgetHeight - margin);
    return Math.max(margin, Math.min(maxTop, rawTop));
  };

  const topPos = computeTopPos();
  const leftPos = rect
    ? Math.max(12, Math.min(window.innerWidth - 332, rect.left))
    : Math.max(12, window.innerWidth - 344);

  const isExpiringSoon = remainingSeconds <= 5;

  return (
    <div
      ref={widgetRef}
      style={{
        top: `${topPos}px`,
        left: `${leftPos}px`,
        backgroundColor: 'var(--zls-surface, var(--zl-surface))',
        borderColor: 'var(--zls-border, var(--zl-border))',
        color: 'var(--zls-text, var(--zl-text))',
        fontFamily:
          '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
      }}
      className="zl-widget-in fixed z-[2147483647] w-[320px] rounded-[12px] border shadow-2xl"
      role="dialog"
      aria-label="ZeroLatch 2FA Autofill"
    >
      <div
        style={{ borderColor: 'var(--zls-border, var(--zl-border))' }}
        className="flex items-center justify-between border-b px-3 py-2.5"
      >
        <div className="flex items-center gap-2">
          <ZeroLatchLogo size={24} />
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="text-[12px] font-semibold">ZeroLatch</span>
            {etldPlusOne && (
              <span
                style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                className="max-w-[140px] truncate text-[11px]"
              >
                {etldPlusOne}
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {showCountdown && (
            <span
              style={
                isExpiringSoon
                  ? {
                      backgroundColor: 'var(--zls-warning-bg, var(--zl-warning-bg))',
                      borderColor: 'var(--zls-warning-border, var(--zl-warning-border))',
                      color: 'var(--zls-warning, var(--zl-warning))',
                    }
                  : {
                      backgroundColor: 'var(--zls-bg, var(--zl-bg))',
                      borderColor: 'var(--zls-border, var(--zl-border))',
                      color: 'var(--zls-text-muted, var(--zl-text-muted))',
                    }
              }
              className="zl-tabular rounded-[6px] border px-1.5 py-0.5 text-[10px] font-medium"
            >
              {remainingSeconds}
              {t.qrModal.secondsSuffix}
            </span>
          )}
          <button
            type="button"
            onMouseDown={(e) => e.preventDefault()}
            onClick={onDismiss}
            style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
            className="rounded-[6px] p-1 hover:opacity-80"
            aria-label={t.common.close}
          >
            <X className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
      </div>

      <div className="p-2">
        {locked ? (
          <div className="flex flex-col gap-2">
            <div
              style={{
                backgroundColor: 'var(--zls-bg, var(--zl-bg))',
                borderColor: 'var(--zls-border, var(--zl-border))',
              }}
              className="flex items-start gap-2.5 rounded-[8px] border p-2.5"
            >
              <Lock
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: 'var(--zls-warning, var(--zl-warning))' }}
                strokeWidth={1.5}
              />
              <div className="text-[12px]">
                <p className="font-medium">{t.widget.lockedTitle}</p>
                <p
                  style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                  className="mt-0.5 text-[11px]"
                >
                  {t.widget.lockedHint}
                </p>
              </div>
            </div>
            {onRequestUnlock && (
              <button
                type="button"
                onMouseDown={(e) => e.preventDefault()}
                onClick={onRequestUnlock}
                style={{ backgroundColor: 'var(--zls-accent, var(--zl-accent))' }}
                className="flex w-full items-center justify-center gap-1.5 rounded-[8px] px-3 py-2 text-[12px] font-semibold text-white transition hover:opacity-90 active:scale-[0.985]"
              >
                <Lock className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.common.unlock}
              </button>
            )}
          </div>
        ) : candidates.length === 0 ? (
          <div
            style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
            className="px-2 py-3 text-center text-[12px]"
          >
            {t.widget.noKeysFor} {etldPlusOne ?? t.widget.thisSite}
          </div>
        ) : (
          <div className="flex flex-col gap-1 overflow-y-auto" style={{ maxHeight: '220px' }}>
            {candidates.map((candidate, idx) => {
              const isSelected = idx === selectedIndex;
              return (
                <button
                  key={candidate.id}
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => void handleChoose(idx)}
                  disabled={filling}
                  style={{
                    borderColor: isSelected
                      ? 'var(--zls-accent, var(--zl-accent))'
                      : 'transparent',
                    backgroundColor: isSelected
                      ? 'var(--zls-surface-hover, var(--zl-surface-hover))'
                      : 'transparent',
                  }}
                  className="flex w-full items-center justify-between rounded-[8px] border px-2.5 py-2 text-left transition duration-150 active:scale-[0.985]"
                >
                  <div className="min-w-0 flex-1 pr-2">
                    <div className="flex items-center gap-1.5">
                      <span
                        className="h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{ backgroundColor: candidate.spaceColor }}
                      />
                      <span className="truncate text-[12px] font-semibold">{candidate.issuer}</span>
                      {candidate.isExactSessionMatch && (
                        <span
                          style={{
                            backgroundColor: 'var(--zls-success-bg, var(--zl-success-bg))',
                            borderColor: 'var(--zls-success-border, var(--zl-success-border))',
                            color: 'var(--zls-success, var(--zl-success))',
                          }}
                          className="shrink-0 whitespace-nowrap rounded-[6px] border px-1.5 py-0.5 text-[9px] font-semibold"
                        >
                          {t.widget.currentLogin}
                        </span>
                      )}
                    </div>
                    <div
                      style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                      className="mt-0.5 truncate pl-3 text-[11px]"
                    >
                      {candidate.accountName} · {candidate.spaceLabel}
                    </div>
                  </div>
                  <KeyRound
                    className="h-3.5 w-3.5 shrink-0"
                    style={{ color: 'var(--zls-text-muted, var(--zl-text-muted))' }}
                    strokeWidth={1.5}
                  />
                </button>
              );
            })}
          </div>
        )}

        {errorMessage && (
          <div
            style={{
              backgroundColor: 'var(--zls-danger-bg, var(--zl-danger-bg))',
              borderColor: 'var(--zls-danger-border, var(--zl-danger-border))',
              color: 'var(--zls-danger, var(--zl-danger))',
            }}
            className="mt-2 flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[11px] font-medium"
          >
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            <span>{errorMessage}</span>
          </div>
        )}

        {statusMessage && (
          <div
            style={{
              backgroundColor: 'var(--zls-success-bg, var(--zl-success-bg))',
              borderColor: 'var(--zls-success-border, var(--zl-success-border))',
              color: 'var(--zls-success, var(--zl-success))',
            }}
            className="mt-2 flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[11px] font-medium"
          >
            <Check className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            <span className="zl-tabular">{statusMessage}</span>
          </div>
        )}

        {!approvedNow && (
          <div
            style={{ borderColor: 'var(--zls-border, var(--zl-border))' }}
            className="mt-2 border-t pt-2"
          >
            <button
              type="button"
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => {
                void onApproveOrigin()
                  .then(() => {
                    if (mountedRef.current) {
                      setApprovedNow(true);
                    }
                  })
                  .catch(() => undefined);
              }}
              style={{
                backgroundColor: 'var(--zls-bg, var(--zl-bg))',
                borderColor: 'var(--zls-border, var(--zl-border))',
                color: 'var(--zls-text-muted, var(--zl-text-muted))',
              }}
              className="w-full rounded-[8px] border px-2.5 py-1.5 text-[11px] font-medium transition hover:opacity-90 active:scale-[0.985]"
            >
              {t.widget.enableAutoDetect}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
