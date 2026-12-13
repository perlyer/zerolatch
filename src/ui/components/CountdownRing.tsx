import { memo } from 'react';
import { BRAND } from '../../config/brand';

interface CountdownRingProps {
  remainingSeconds: number;
  period: number;
  progress: number;
  size?: number;
  title?: string;
}

export const CountdownRing = memo(function CountdownRing({
  remainingSeconds,
  period,
  progress,
  size = 30,
  title,
}: CountdownRingProps) {
  const strokeWidth = 2.4;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(1, progress));
  const dashOffset = circumference * (1 - clamped);
  const isWarning = remainingSeconds <= 5;
  const isNextWindow = remainingSeconds * 1000 < BRAND.smartNextWindowThresholdMs;

  const strokeColor =
    isNextWindow || isWarning ? 'var(--zl-warning)' : 'var(--zl-accent)';
  const resolvedTitle = title ?? `Refresh in ${remainingSeconds}s (${period}s)`;

  return (
    <div
      className="relative inline-flex shrink-0 items-center justify-center"
      style={{ width: size, height: size }}
      title={resolvedTitle}
    >
      <svg width={size} height={size} className="-rotate-90" aria-hidden="true">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--zl-border)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          strokeLinecap="round"
          className="transition-[stroke-dashoffset,stroke] duration-200"
        />
      </svg>
      <span
        style={isWarning ? { color: 'var(--zl-warning)' } : undefined}
        className="zl-tabular absolute text-[10px] font-semibold text-[var(--zl-text-muted)]"
      >
        {remainingSeconds}
      </span>
    </div>
  );
});
