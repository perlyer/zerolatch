import * as Tooltip from '@radix-ui/react-tooltip';
import { HelpCircle } from 'lucide-react';

export function InfoTooltip({ text, label = 'Info' }: { text: string; label?: string }) {
  return (
    <Tooltip.Provider delayDuration={180}>
      <Tooltip.Root>
        <Tooltip.Trigger asChild>
          <button
            type="button"
            className="inline-flex h-5 w-5 items-center justify-center rounded-[6px] text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
            aria-label={label}
          >
            <HelpCircle className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </Tooltip.Trigger>
        <Tooltip.Portal>
          <Tooltip.Content
            sideOffset={6}
            className="z-[100] max-w-[260px] rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2.5 py-2 text-[11px] leading-relaxed text-[var(--zl-text)] shadow-xl"
          >
            {text}
            <Tooltip.Arrow className="fill-[var(--zl-border)]" />
          </Tooltip.Content>
        </Tooltip.Portal>
      </Tooltip.Root>
    </Tooltip.Provider>
  );
}
