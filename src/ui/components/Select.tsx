import { ChevronDown } from 'lucide-react';
import type { SelectHTMLAttributes } from 'react';

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  wrapperClassName?: string;
}

export function Select({
  wrapperClassName = '',
  className = '',
  style,
  children,
  ...props
}: SelectProps) {
  return (
    <div className={`relative ${wrapperClassName}`}>
      <select
        {...props}
        style={{
          WebkitAppearance: 'none',
          MozAppearance: 'none',
          appearance: 'none',
          backgroundImage: 'none',
          ...style,
        }}
        className={`zl-select w-full appearance-none rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-8 pl-3 text-xs text-[var(--zl-text)] transition-colors duration-150 focus:border-[var(--zl-accent)] focus:outline-none ${className}`}
      >
        {children}
      </select>
      <ChevronDown
        className="pointer-events-none absolute top-1/2 right-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--zl-text-muted)]"
        strokeWidth={1.5}
        aria-hidden="true"
      />
    </div>
  );
}
