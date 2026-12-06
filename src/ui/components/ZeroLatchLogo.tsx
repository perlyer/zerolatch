import { useId } from 'react';

export function ZeroLatchLogo({
  size = 28,
  className = '',
}: {
  size?: number;
  className?: string;
}) {
  const uid = useId().replace(/:/g, '');
  const tileGradId = `zl-tile-${uid}`;
  const maskId = `zl-keyhole-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={`shrink-0 ${className}`}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={tileGradId} x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" style={{ stopColor: 'var(--zl-logo-bg-start, #3B82F6)' }} />
          <stop offset="100%" style={{ stopColor: 'var(--zl-logo-bg-end, #1D4ED8)' }} />
        </linearGradient>
        <mask id={maskId}>
          <rect x="0" y="0" width="64" height="64" fill="white" />
          <circle cx="32" cy="30.5" r="3.9" fill="black" />
          <path d="M29.4 32.3H34.6L35.5 42.2H28.5L29.4 32.3Z" fill="black" />
        </mask>
      </defs>

      <rect
        x="2"
        y="2"
        width="60"
        height="60"
        rx="15"
        fill={`url(#${tileGradId})`}
        style={{
          stroke: 'var(--zl-logo-rim, #93C5FD)',
          strokeOpacity: 'var(--zl-logo-rim-opacity, 0.45)',
        }}
        strokeWidth="2"
      />

      <g mask={`url(#${maskId})`}>
        <path
          d="M32 12L49.3 22L32 32L14.7 22L32 12Z"
          style={{ fill: 'var(--zl-logo-top, #FFFFFF)' }}
        />
        <path
          d="M14.7 22L32 32V52L14.7 42V22Z"
          style={{ fill: 'var(--zl-logo-left, #DBEAFE)' }}
        />
        <path
          d="M32 32L49.3 22V42L32 52V32Z"
          style={{ fill: 'var(--zl-logo-right, #93C5FD)' }}
        />
      </g>
    </svg>
  );
}
