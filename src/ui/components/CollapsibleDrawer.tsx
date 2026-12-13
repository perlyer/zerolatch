import { ChevronDown } from 'lucide-react';
import { useState } from 'react';

export function CollapsibleDrawer({
  title,
  subtitle,
  defaultOpen = false,
  open: controlledOpen,
  onOpenChange,
  children,
}: {
  title: string;
  subtitle?: string;
  defaultOpen?: boolean;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: React.ReactNode;
}) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(defaultOpen);
  const open = controlledOpen ?? uncontrolledOpen;
  const toggleOpen = () => {
    const next = !open;
    if (controlledOpen === undefined) {
      setUncontrolledOpen(next);
    }
    onOpenChange?.(next);
  };

  return (
    <div className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)]">
      <button
        type="button"
        onClick={toggleOpen}
        aria-expanded={open}
        className={`flex w-full items-center justify-between gap-3 rounded-t-[11px] px-4 py-3 text-left transition-colors duration-150 hover:bg-[var(--zl-surface-hover)] active:scale-[0.995] ${
          open ? '' : 'rounded-b-[11px]'
        }`}
      >
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--zl-text)]">{title}</div>
          {subtitle && (
            <div className="mt-0.5 text-[11px] text-[var(--zl-text-muted)]">{subtitle}</div>
          )}
        </div>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-[var(--zl-text-muted)] transition-transform duration-200 ease-out ${
            open ? 'rotate-180' : ''
          }`}
          strokeWidth={1.5}
        />
      </button>
      <div
        inert={!open}
        className={`grid transition-[grid-template-rows,opacity] duration-200 ease-out ${
          open ? 'grid-rows-[1fr] opacity-100' : 'invisible grid-rows-[0fr] opacity-0'
        }`}
      >
        <div className="overflow-hidden">
          <div className="border-t border-[var(--zl-border)] px-4 py-3.5">{children}</div>
        </div>
      </div>
    </div>
  );
}
