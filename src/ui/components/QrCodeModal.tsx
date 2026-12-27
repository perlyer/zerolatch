import * as Dialog from '@radix-ui/react-dialog';
import { Check, Copy, Eye, EyeOff, Smartphone, X } from 'lucide-react';
import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { renderSVG } from 'uqr';
import { BRAND } from '../../config/brand';
import type { TranslationDict } from '../../core/i18n';
import { serializeOtpAuthUri } from '../../core/otp/uri';
import type { OtpEntry } from '../../core/types';
import { useI18n } from '../useI18n';

interface QrCodeModalProps {
  entry: OtpEntry | null;
  onClose: () => void;
  t?: TranslationDict;
}

export const QrCodeModal = memo(function QrCodeModal({
  entry,
  onClose,
  t: propT,
}: QrCodeModalProps) {
  const { t: fallbackT } = useI18n('auto');
  const t = propT ?? fallbackT;

  const [revealed, setRevealed] = useState(false);
  const [uriCopied, setUriCopied] = useState(false);
  const [secondsLeft, setSecondsLeft] = useState(Math.round(BRAND.qrAutoHideMs / 1000));
  const copyTimerRef = useRef<number | undefined>(undefined);

  // Keep latest onClose in a ref so parent re-renders never reset the modal timer
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const entryId = entry?.id ?? null;

  useEffect(() => {
    if (!entryId) return;
    const totalSeconds = Math.round(BRAND.qrAutoHideMs / 1000);
    let remaining = totalSeconds;
    setRevealed(false);
    setUriCopied(false);
    setSecondsLeft(totalSeconds);

    const interval = window.setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        window.clearInterval(interval);
        setSecondsLeft(0);
        onCloseRef.current();
        return;
      }
      setSecondsLeft(remaining);
    }, 1000);

    return () => {
      window.clearInterval(interval);
      if (copyTimerRef.current !== undefined) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = undefined;
      }
    };
  }, [entryId]);

  const otpUri = useMemo(() => (entry ? serializeOtpAuthUri(entry) : ''), [entry]);

  const svgMarkup = useMemo(() => {
    if (!otpUri) return '';
    return renderSVG(otpUri, {
      ecc: 'M',
      border: 2,
      pixelSize: 6,
      whiteColor: '#ffffff',
      blackColor: '#090A0D',
    });
  }, [otpUri]);

  const handleCopyUri = async () => {
    if (!otpUri) return;
    try {
      await navigator.clipboard.writeText(otpUri);
      setUriCopied(true);
      if (copyTimerRef.current !== undefined) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = undefined;
        setUriCopied(false);
      }, 1500);
    } catch {
      // Clipboard write may fail if document loses focus
    }
  };

  return (
    <Dialog.Root open={Boolean(entry)} onOpenChange={(open) => !open && onCloseRef.current()}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-50 bg-black/65 backdrop-blur-xs" />
        <Dialog.Content className="zl-dialog-in fixed top-1/2 left-1/2 z-50 max-h-[calc(100vh-24px)] w-[324px] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl">
          <div className="flex items-start justify-between gap-2">
            <div className="flex min-w-0 flex-1 items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface-hover)] text-[var(--zl-accent)]">
                <Smartphone className="h-4 w-4" strokeWidth={1.5} />
              </div>
              <div className="min-w-0 flex-1">
                <Dialog.Title className="text-sm font-semibold">{t.qrModal.title}</Dialog.Title>
                <Dialog.Description className="truncate text-xs text-[var(--zl-text-muted)]">
                  {entry?.accountName ? `${entry.issuer} · ${entry.accountName}` : entry?.issuer}
                </Dialog.Description>
              </div>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                className="shrink-0 rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <div className="mt-4 flex flex-col items-center">
            <div className="relative overflow-hidden rounded-[12px] border border-[var(--zl-border)] bg-white p-3">
              <div
                className={`h-[192px] w-[192px] transition-[filter,transform] duration-300 ease-out [&>svg]:h-full [&>svg]:w-full ${
                  revealed ? 'scale-100 blur-none' : 'scale-[0.98] blur-md select-none'
                }`}
                dangerouslySetInnerHTML={{ __html: svgMarkup }}
              />
              {!revealed && (
                <button
                  type="button"
                  onClick={() => setRevealed(true)}
                  className="zl-overlay-in absolute inset-0 flex flex-col items-center justify-center gap-1.5 bg-black/45 text-xs font-semibold text-white backdrop-blur-[2px] transition-colors duration-150 hover:bg-black/55 active:scale-[0.99]"
                >
                  <Eye className="h-5 w-5" strokeWidth={1.5} />
                  <span>{t.qrModal.revealOverlay}</span>
                </button>
              )}
            </div>

            <div className="mt-3 flex w-full items-center justify-between gap-2 text-xs text-[var(--zl-text-muted)]">
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => setRevealed((v) => !v)}
                  className="inline-flex items-center gap-1 font-medium text-[var(--zl-text)] hover:text-[var(--zl-accent)]"
                >
                  {revealed ? (
                    <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                  ) : (
                    <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                  )}
                  {revealed ? t.qrModal.hide : t.qrModal.show}
                </button>
                {revealed && (
                  <button
                    type="button"
                    onClick={() => void handleCopyUri()}
                    className="inline-flex items-center gap-1 font-medium text-[var(--zl-text-muted)] hover:text-[var(--zl-accent)]"
                  >
                    {uriCopied ? (
                      <Check
                        className="zl-pop h-3.5 w-3.5"
                        style={{ color: 'var(--zl-success)' }}
                        strokeWidth={1.75}
                      />
                    ) : (
                      <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
                    )}
                    {uriCopied ? t.common.copied : t.qrModal.copyUri}
                  </button>
                )}
              </div>
              <span className="zl-tabular shrink-0">
                {t.qrModal.autoHide}: {secondsLeft}
                {t.qrModal.secondsSuffix}
              </span>
            </div>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
});
