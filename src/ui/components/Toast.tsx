import { AlertTriangle, CheckCircle2, X, XCircle } from 'lucide-react';
import { createContext, useCallback, useContext, useState } from 'react';

export type ToastTone = 'success' | 'warning' | 'error';

interface ToastItem {
  id: string;
  tone: ToastTone;
  message: string;
}

interface ToastContextValue {
  pushToast: (tone: ToastTone, message: string) => void;
}

const ToastContext = createContext<ToastContextValue>({
  pushToast: () => {},
});

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}

const TONE_STYLES: Record<
  ToastTone,
  { color: string; bg: string; border: string; Icon: typeof CheckCircle2 }
> = {
  success: {
    color: 'var(--zl-success)',
    bg: 'var(--zl-success-bg)',
    border: 'var(--zl-success-border)',
    Icon: CheckCircle2,
  },
  warning: {
    color: 'var(--zl-warning)',
    bg: 'var(--zl-warning-bg)',
    border: 'var(--zl-warning-border)',
    Icon: AlertTriangle,
  },
  error: {
    color: 'var(--zl-danger)',
    bg: 'var(--zl-danger-bg)',
    border: 'var(--zl-danger-border)',
    Icon: XCircle,
  },
};

export function ToastProvider({
  children,
  closeLabel = 'Close',
}: {
  children: React.ReactNode;
  closeLabel?: string;
}) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback(
    (tone: ToastTone, message: string) => {
      const id = crypto.randomUUID();
      setItems((prev) => [
        ...prev.filter((item) => !(item.tone === tone && item.message === message)).slice(-3),
        { id, tone, message },
      ]);
      window.setTimeout(() => dismiss(id), 4200);
    },
    [dismiss],
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        className="pointer-events-none fixed right-4 bottom-4 z-[90] flex w-[320px] flex-col gap-2"
        aria-live="polite"
      >
        {items.map((item) => {
          const style = TONE_STYLES[item.tone];
          const Icon = style.Icon;
          return (
            <div
              key={item.id}
              style={{
                backgroundColor: 'var(--zl-surface)',
                backgroundImage: `linear-gradient(${style.bg}, ${style.bg})`,
                borderColor: style.border,
                color: 'var(--zl-text)',
              }}
              className="zl-toast-in pointer-events-auto flex items-start gap-2.5 rounded-[12px] border px-3 py-2.5 shadow-xl backdrop-blur-md transition-all duration-200"
            >
              <Icon
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: style.color }}
                strokeWidth={1.5}
              />
              <span className="flex-1 text-xs leading-snug">{item.message}</span>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                className="rounded-[6px] p-0.5 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
                aria-label={closeLabel}
              >
                <X className="h-3.5 w-3.5" strokeWidth={1.5} />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}
