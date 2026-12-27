import { isValidBase32, normalizeBase32 } from '../crypto/base32';
import { parseOtpAuthUri } from '../otp/uri';
import type { QrCropRect } from '../qr/scanner';

let qrScannerModulePromise: Promise<typeof import('../qr/scanner')> | null = null;

function loadQrScanner(): Promise<typeof import('../qr/scanner')> {
  if (!qrScannerModulePromise) {
    qrScannerModulePromise = import('../qr/scanner').catch((err) => {
      qrScannerModulePromise = null;
      throw err;
    });
  }
  return qrScannerModulePromise;
}
import type { OtpEntryDraft } from '../types';
import { extractEtldPlusOne } from './domainMatcher';

export type QrScanCandidate =
  | {
      tier: 'dom-link' | 'dom-canvas' | 'dom-svg' | 'dom-img' | 'manual-text';
      rawUri?: string;
      draft: OtpEntryDraft;
      sourceElement: Element;
    }
  | {
      tier: 'cors-screenshot';
      rect: QrCropRect;
      sourceElement: Element;
    };

const MANUAL_SECRET_CUE_RE =
  /(setup\s*key|secret\s*key|manual\s*entry|enter\s*(?:this|the)\s*(?:code|key|secret)|manual(?:ly)?\s*(?:enter|add|setup|key)|no\s*qr|can'?t\s*scan|totp|authenticator|two[-_\s]?factor|2fa|секрет(?:ный)?\s*(?:ключ|код)|ключ\s*настройки|код\s*настройки|нет\s*qr|не\s*можете\s*отсканировать|введите\s*(?:этот|данный)?\s*(?:код|ключ)|приложение\s*(?:totp|аутентификации)|(?:код|ключ)\s*вручную)/i;
const QR_2FA_CUE_RE =
  /(qr\s*code|2fa|mfa|totp|two[-_\s]?factor|authenticator|scan\s*(?:the|this)?\s*(?:qr|code)|setup\s*key|secret\s*key|двухфактор|аутентификатор|отсканируйте|qr[-\s]?код)/i;
const BASE32_TOKEN_RE = /\b([A-Z2-7]{4}(?:[\s-]?[A-Z2-7]{4}){3,}[A-Z2-7=]*)\b/gi;
const BASE32_CUE_TEST_RE = /\b[A-Z2-7]{4}(?:[\s-]?[A-Z2-7]{4}){3,}[A-Z2-7=]*\b/i;

export function hasQrOrSecretMutationCue(text: string): boolean {
  return (
    MANUAL_SECRET_CUE_RE.test(text) ||
    QR_2FA_CUE_RE.test(text) ||
    BASE32_CUE_TEST_RE.test(text)
  );
}

function isSquareQrDimension(rect: DOMRect): boolean {
  if (rect.width < 80 || rect.width > 760 || rect.height < 80 || rect.height > 760) {
    return false;
  }
  const ratio = rect.width / rect.height;
  return ratio >= 0.85 && ratio <= 1.15;
}

export function inferIssuerFromDocument(doc: Document = document): string {
  const ogSite = doc.querySelector('meta[property="og:site_name"]')?.getAttribute('content')?.trim();
  if (ogSite) return ogSite;

  const title = (doc.title || '').trim();
  if (title) {
    const cleaned = title
      .split(/[-|—–:]/)[0]
      ?.replace(/\b(2fa|mfa|security|settings|authenticator|two-factor)\b/gi, '')
      .trim();
    if (cleaned && cleaned.length >= 2) return cleaned;
  }

  const host = extractEtldPlusOne(doc.location?.href ?? '');
  return host || 'Unknown Service';
}

function attachCurrentDomain(draft: OtpEntryDraft, doc: Document): OtpEntryDraft {
  const domain = doc.location?.href ? extractEtldPlusOne(doc.location.href) : null;
  if (!domain) return draft;
  const set = new Set(draft.allowedDomains ?? []);
  set.add(domain);
  return { ...draft, allowedDomains: Array.from(set) };
}

function isElementVisibleInViewport(
  el: Element,
  doc: Document,
  rect: DOMRect,
  styleCache?: Map<Element, CSSStyleDeclaration>,
): boolean {
  const view = doc.defaultView ?? (typeof window !== 'undefined' ? window : null);
  const vw = view?.innerWidth || doc.documentElement?.clientWidth || 0;
  const vh = view?.innerHeight || doc.documentElement?.clientHeight || 0;
  if (vw > 0 && vh > 0) {
    if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= vw || rect.top >= vh) {
      return false;
    }
  }

  if (el.getAttribute('aria-hidden') === 'true') return false;

  if (view && typeof view.getComputedStyle === 'function') {
    let current: Element | null = el;
    while (current) {
      if (current.getAttribute('aria-hidden') === 'true') return false;
      let style = styleCache?.get(current);
      if (!style) {
        style = view.getComputedStyle(current);
        styleCache?.set(current, style);
      }
      if (
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        Number.parseFloat(style.opacity || '1') === 0
      ) {
        return false;
      }
      if (current === doc.documentElement) break;
      const nextParent: Element | null = current.parentElement;
      if (!nextParent) {
        const rootNode = current.getRootNode?.();
        if (typeof ShadowRoot !== 'undefined' && rootNode instanceof ShadowRoot) {
          current = rootNode.host;
          continue;
        }
      }
      current = nextParent;
    }
  }

  return true;
}

function isNearQrOr2faCues(el: Element): boolean {
  const attrSignals = [
    el.getAttribute('alt') ?? '',
    el.getAttribute('aria-label') ?? '',
    el.getAttribute('title') ?? '',
  ].join(' ');
  if (QR_2FA_CUE_RE.test(attrSignals)) return true;

  let current: Element | null = el.parentElement;
  for (let depth = 0; depth < 4 && current; depth++) {
    const text = (current.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 800);
    if (QR_2FA_CUE_RE.test(text)) return true;
    current = current.parentElement;
  }

  return false;
}

function isSameOriginUrl(rawSrc: string, doc: Document): boolean {
  if (!rawSrc) return false;
  try {
    const baseHref =
      doc.location?.href || (typeof window !== 'undefined' ? window.location.href : '');
    if (!baseHref || !doc.location?.origin) return false;
    return new URL(rawSrc, baseHref).origin === doc.location.origin;
  } catch {
    return false;
  }
}

function collectManualContextText(el: Element): string {
  const parts: string[] = [];
  let current: Element | null = el.parentElement;
  for (let depth = 0; depth < 3 && current; depth++) {
    if (current.tagName === 'BODY' || current.tagName === 'HTML') break;
    const text = (current.textContent ?? '').replace(/\s+/g, ' ').trim();
    if (text) parts.push(text.slice(0, 600));
    current = current.parentElement;
  }
  return parts.join(' ').slice(0, 900);
}

function findManualBase32InElement(
  el: Element,
  doc: Document,
  view: Window | null,
  styleCache: Map<Element, CSSStyleDeclaration>,
): QrScanCandidate | null {
  const rawText =
    el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement
      ? el.value
      : (el.textContent ?? '');
  const trimmed = rawText.trim();
  if (trimmed.length < 16 || trimmed.length > 400) return null;

  // Pre-filter with Base32 regex before expensive ancestor text concatenation or getComputedStyle
  BASE32_TOKEN_RE.lastIndex = 0;
  if (!BASE32_TOKEN_RE.test(trimmed)) return null;

  const contextText = collectManualContextText(el) || trimmed;
  if (!MANUAL_SECRET_CUE_RE.test(contextText)) return null;

  let isMonoOrCode = el.matches('code, pre, kbd, input, textarea');
  if (!isMonoOrCode && view && typeof view.getComputedStyle === 'function') {
    try {
      let style = styleCache.get(el);
      if (!style) {
        style = view.getComputedStyle(el);
        styleCache.set(el, style);
      }
      const fontFamily = style.fontFamily.toLowerCase();
      isMonoOrCode = /mono|courier|consolas|menlo|fira/.test(fontFamily);
    } catch {
      // Ignore computed style failures in partial test DOMs
    }
  }

  BASE32_TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = BASE32_TOKEN_RE.exec(trimmed)) !== null) {
    const rawToken = match[1];
    if (!rawToken) continue;

    const normalized = normalizeBase32(rawToken);
    if (normalized.length < 16 || !isValidBase32(normalized)) continue;

    // Reject plain English prose false positives
    const isContiguousToken = !/\s/.test(rawToken) && normalized.length >= 16;
    const hasBase32Digit = /[2-7]/.test(rawToken);
    const isAllUppercaseMono =
      isMonoOrCode && rawToken === rawToken.toUpperCase() && /[A-Z]/.test(rawToken);

    if (!isContiguousToken && !hasBase32Digit && !isAllUppercaseMono) {
      continue;
    }

    const issuer = inferIssuerFromDocument(doc);
    return {
      tier: 'manual-text',
      draft: attachCurrentDomain(
        {
          issuer,
          accountName: issuer,
          secretBase32: normalized,
          kind: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        },
        doc,
      ),
      sourceElement: el,
    };
  }

  return null;
}

export function extractManualBase32Fallback(
  doc: Document = document,
  styleCache: Map<Element, CSSStyleDeclaration> = new Map(),
): QrScanCandidate | null {
  const view = doc.defaultView;
  const pass1 = doc.querySelectorAll('code, pre, kbd, input[readonly], textarea[readonly]');
  for (let i = 0; i < pass1.length; i++) {
    const candidate = findManualBase32InElement(pass1[i]!, doc, view, styleCache);
    if (candidate) return candidate;
  }

  // Fast-path bailout: skip full `span, div, p` DOM scan when document has no 2FA/setup-key cues
  const rootText = doc.body?.textContent ?? doc.documentElement?.textContent ?? '';
  if (!MANUAL_SECRET_CUE_RE.test(rootText)) {
    return null;
  }

  const scope: ParentNode = doc.body ?? doc;
  const pass2 = scope.querySelectorAll('span, div, p');
  for (let i = 0; i < pass2.length; i++) {
    const el = pass2[i]!;
    if (el.children.length > 0) continue;
    const candidate = findManualBase32InElement(el, doc, view, styleCache);
    if (candidate) return candidate;
  }

  return null;
}

function pushCorsCandidate(
  acc: QrScanCandidate[],
  el: Element,
  doc: Document,
  rect: DOMRect,
  allowCorsScreenshot: boolean,
  styleCache: Map<Element, CSSStyleDeclaration>,
): void {
  if (!allowCorsScreenshot) return;
  if (!isElementVisibleInViewport(el, doc, rect, styleCache) || !isNearQrOr2faCues(el)) return;
  const dpr = doc.defaultView?.devicePixelRatio || (typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1);
  acc.push({
    tier: 'cors-screenshot',
    rect: {
      left: rect.left,
      top: rect.top,
      width: rect.width,
      height: rect.height,
      devicePixelRatio: dpr,
    },
    sourceElement: el,
  });
}

/**
 * 3-tier QR enrollment scanner:
 * - Tier 1 (DOM): `a[href^="otpauth://"]`, square `<canvas>`, `<svg>`, same-origin / data / blob `<img>`
 * - Tier 2 (CORS/CSP fallback): visible QR-cued element coordinates for `captureVisibleTab` + `OffscreenCanvas`
 * - Tier 3 (Text fallback): manual RFC 4648 Base32 secret near Setup/Secret key labels
 */
export async function scanPageForQrEnrollment(
  doc: Document = document,
  options?: { allowCorsScreenshot?: boolean },
): Promise<QrScanCandidate | null> {
  const allowCorsScreenshot = options?.allowCorsScreenshot === true;
  const corsCandidates: QrScanCandidate[] = [];
  const styleCache = new Map<Element, CSSStyleDeclaration>();

  // Tier 1a: direct otpauth:// link
  const otpLink = doc.querySelector<HTMLAnchorElement>('a[href^="otpauth://"]');
  if (otpLink) {
    try {
      const rawUri = otpLink.href;
      const draft = attachCurrentDomain(parseOtpAuthUri(rawUri), doc);
      return { tier: 'dom-link', rawUri, draft, sourceElement: otpLink };
    } catch {
      // Continue scanning visual elements
    }
  }

  // Tier 1b: <canvas>
  const canvases = doc.querySelectorAll('canvas');
  for (let i = 0; i < canvases.length; i++) {
    const canvas = canvases[i]!;
    const rect = canvas.getBoundingClientRect();
    if (!isSquareQrDimension(rect)) continue;
    try {
      const { decodeQrFromImageSource } = await loadQrScanner();
      const decoded = await decodeQrFromImageSource(canvas);
      const uri = decoded.find((v) => v.toLowerCase().startsWith('otpauth://'));
      if (uri) {
        return {
          tier: 'dom-canvas',
          rawUri: uri,
          draft: attachCurrentDomain(parseOtpAuthUri(uri), doc),
          sourceElement: canvas,
        };
      }
    } catch {
      // Tainted canvas or CSP-blocked WASM falls back to background screenshot capture
      pushCorsCandidate(corsCandidates, canvas, doc, rect, allowCorsScreenshot, styleCache);
    }
  }

  // Tier 1c: <svg>
  const svgs = doc.querySelectorAll('svg');
  for (let i = 0; i < svgs.length; i++) {
    const svg = svgs[i]!;
    const rect = svg.getBoundingClientRect();
    if (!isSquareQrDimension(rect)) continue;
    try {
      const { decodeQrFromSvgElement } = await loadQrScanner();
      const decoded = await decodeQrFromSvgElement(svg);
      const uri = decoded.find((v) => v.toLowerCase().startsWith('otpauth://'));
      if (uri) {
        return {
          tier: 'dom-svg',
          rawUri: uri,
          draft: attachCurrentDomain(parseOtpAuthUri(uri), doc),
          sourceElement: svg,
        };
      }
    } catch {
      // Decorative SVG or CSP-blocked WASM falls back to background screenshot capture when QR-cued
      pushCorsCandidate(corsCandidates, svg, doc, rect, allowCorsScreenshot, styleCache);
    }
  }

  // Tier 1d & Tier 2: <img>
  const imgs = doc.querySelectorAll('img');
  for (let i = 0; i < imgs.length; i++) {
    const img = imgs[i]!;
    if (!img.complete || img.naturalWidth === 0) continue;
    const rawSrc = img.currentSrc || img.src || '';
    if (!rawSrc) continue;
    const rect = img.getBoundingClientRect();
    if (!isSquareQrDimension(rect)) continue;

    const rawSrcLower = rawSrc.toLowerCase();
    const isInlineOrSameOrigin =
      rawSrcLower.startsWith('data:') ||
      rawSrcLower.startsWith('blob:') ||
      isSameOriginUrl(rawSrc, doc);

    if (isInlineOrSameOrigin) {
      try {
        const { decodeQrFromImageSource, decodeQrFromImgElement } = await loadQrScanner();
        let decoded: string[] = [];
        let primaryThrew = false;
        try {
          decoded = await decodeQrFromImageSource(img);
        } catch {
          primaryThrew = true;
          decoded = [];
        }
        let uri = decoded.find((v) => v.toLowerCase().startsWith('otpauth://'));
        if (!uri) {
          if (primaryThrew || rawSrcLower.startsWith('data:') || /\.svg(?:$|\?)/i.test(rawSrcLower)) {
            decoded = await decodeQrFromImgElement(img);
            uri = decoded.find((v) => v.toLowerCase().startsWith('otpauth://'));
          }
        }
        if (uri) {
          return {
            tier: 'dom-img',
            rawUri: uri,
            draft: attachCurrentDomain(parseOtpAuthUri(uri), doc),
            sourceElement: img,
          };
        }
        continue;
      } catch {
        // Fall through to screenshot capture if enabled (e.g. host CSP blocked WASM)
      }
    }

    pushCorsCandidate(corsCandidates, img, doc, rect, allowCorsScreenshot, styleCache);
  }

  if (allowCorsScreenshot && corsCandidates.length > 0) {
    return corsCandidates[0]!;
  }

  // Tier 3: manual Base32 secret fallback
  return extractManualBase32Fallback(doc, styleCache);
}
