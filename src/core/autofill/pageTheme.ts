/**
 * Parses a CSS rgb()/rgba() color string and returns relative sRGB luminance [0..1].
 * Returns `null` when transparent (alpha < 0.2) or unparseable.
 */
export function parseRgbLuminance(color: string | null | undefined): number | null {
  if (!color) return null;
  const match = color
    .trim()
    .match(/^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+)(%?))?\s*\)$/i);
  if (!match) return null;

  const r = Number(match[1]);
  const g = Number(match[2]);
  const b = Number(match[3]);
  const rawAlpha = match[4];
  const alpha =
    rawAlpha === undefined
      ? 1
      : match[5] === '%'
        ? Number(rawAlpha) / 100
        : Number(rawAlpha);

  if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b) || !Number.isFinite(alpha) || alpha < 0.2) {
    return null;
  }

  return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
}

/**
 * Parses a CSS oklch(L ...) color string and returns lightness [0..1].
 * Returns `null` when transparent (alpha < 0.2) or unparseable.
 */
export function parseOklchLightness(color: string | null | undefined): number | null {
  if (!color) return null;
  const match = color
    .trim()
    .match(/^oklch\(\s*([\d.]+)(%?)\s+[^\s/)]+\s+[^\s/)]+(?:\s*\/\s*([\d.]+)(%?))?\s*\)$/i);
  if (!match) return null;

  const rawL = Number(match[1]);
  const l = match[2] === '%' ? rawL / 100 : rawL;
  const rawAlpha = match[3];
  const alpha =
    rawAlpha === undefined ? 1 : match[4] === '%' ? Number(rawAlpha) / 100 : Number(rawAlpha);

  if (!Number.isFinite(l) || !Number.isFinite(alpha) || alpha < 0.2) {
    return null;
  }
  return l;
}

function classifyBackgroundColor(color: string | null | undefined): 'light' | 'dark' | null {
  const lum = parseRgbLuminance(color);
  if (lum !== null) {
    return lum < 0.45 ? 'dark' : 'light';
  }
  const oklchL = parseOklchLightness(color);
  if (oklchL !== null) {
    return oklchL < 0.52 ? 'dark' : 'light';
  }
  return null;
}

/**
 * Automatically detects whether the host webpage (or anchor SPA container) is dark or light
 * so inline ShadowRoot widgets match the active site first, then fall back to the browser scheme.
 */
export function detectPageTheme(
  doc: Document = document,
  anchorEl?: Element | null,
): 'light' | 'dark' {
  const view = doc.defaultView;
  if (view) {
    const candidates: Element[] = [];
    const seen = new Set<Element>();

    let current: Element | null | undefined = anchorEl;
    while (current) {
      if (!seen.has(current)) {
        seen.add(current);
        candidates.push(current);
      }
      if (current === doc.body || current === doc.documentElement) break;
      const nextParent: Element | null = current.parentElement;
      if (!nextParent) {
        const root = current.getRootNode?.();
        if (typeof ShadowRoot !== 'undefined' && root instanceof ShadowRoot) {
          current = root.host;
          continue;
        }
      }
      current = nextParent;
    }

    for (const el of [doc.body, doc.documentElement]) {
      if (el && !seen.has(el)) {
        seen.add(el);
        candidates.push(el);
      }
    }

    const styleCache = new Map<Element, CSSStyleDeclaration>();
    const readStyle = (el: Element): CSSStyleDeclaration => {
      const cached = styleCache.get(el);
      if (cached) return cached;
      const computed = view.getComputedStyle(el);
      styleCache.set(el, computed);
      return computed;
    };

    for (const el of candidates) {
      try {
        const bg = readStyle(el).backgroundColor;
        const theme = classifyBackgroundColor(bg);
        if (theme !== null) {
          return theme;
        }
      } catch {
        // Ignore in partial test DOMs
      }
    }

    const schemeElements = [
      ...(anchorEl ? [anchorEl] : []),
      doc.documentElement,
      doc.body,
    ].filter((el): el is Element => Boolean(el));

    for (const el of schemeElements) {
      try {
        const scheme = readStyle(el).colorScheme?.toLowerCase() ?? '';
        if (scheme.includes('dark') && !scheme.includes('light')) return 'dark';
        if (scheme.includes('light') && !scheme.includes('dark')) return 'light';
      } catch {
        // Ignore in partial test DOMs
      }
    }

    if (view.matchMedia?.('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
  }

  return 'light';
}

export const detectPageColorScheme = detectPageTheme;
