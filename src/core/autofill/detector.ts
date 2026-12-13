export type DetectedOtpTarget =
  | {
      kind: 'single';
      input: HTMLInputElement;
      score: number;
      contextText: string;
    }
  | {
      kind: 'segmented';
      inputs: HTMLInputElement[];
      score: number;
      contextText: string;
    };

const POSITIVE_MARKERS = [
  'totp',
  'twofactor',
  'two-factor',
  'two_factor',
  'authenticator',
  'verification_code',
  'verification-code',
  'verification code',
  'security_code',
  'security-code',
  'security code',
  'passcode',
  'one-time',
  'onetime',
  'steam guard',
  'guard code',
  '6-digit',
  'auth code',
  'login code',
  'код подтверждения',
  'код из приложения',
  'код безопасности',
  'проверочный код',
  'двухфактор',
  'аутентификац',
  'одноразов',
  'bestätigungscode',
  'código de verificación',
  '验证码',
];

const SHORT_POSITIVE_RE = /(?:^|[^a-z0-9\u0400-\u04ff])(?:otp|mfa|2fa|2фа)(?:$|[^a-z0-9\u0400-\u04ff])/;

const SECURITY_CODE_MARKERS = [
  'security_code',
  'security-code',
  'security code',
  'код безопасности',
];

const NON_SECURITY_POSITIVE_MARKERS = POSITIVE_MARKERS.filter(
  (m) => !SECURITY_CODE_MARKERS.includes(m),
);

const PAYMENT_KEYWORDS = [
  'cvv',
  'cvc',
  'csc',
  'card',
  'cc-',
  'credit',
  'expir',
  'billing',
  'iban',
];

const ALWAYS_EXCLUDE_MARKERS = [
  'postcode',
  'postal',
  'zip',
  'zipcode',
  'zip_code',
  'promo',
  'coupon',
  'voucher',
  'product',
  'language',
  'reference',
  'username',
  'search',
  'birth',
  ...PAYMENT_KEYWORDS,
];

const SEGMENTED_CONTEXT_EXCLUDE_MARKERS = [
  'postcode',
  'postal',
  'zip',
  'coupon',
  'promo',
  'birth',
  ...PAYMENT_KEYWORDS,
];

const SHORT_EXCLUDE_RE = /(?:^|[^a-z0-9])(?:dob|ssn)(?:$|[^a-z0-9])/;

const CONTACT_EXCLUDE_MARKERS = ['phone', 'telephone', 'mobile', 'email', 'e-mail'];
const CONTACT_PHRASE_EXCLUDE = [
  'phone number',
  'mobile number',
  'email address',
  'номер телефона',
  'адрес почты',
];

const EXPLICIT_AUTH_MARKERS = [
  'totp',
  'authenticator',
  'twofactor',
  'two-factor',
  'two_factor',
  'steam guard',
  'guard code',
  'код из приложения',
  'двухфактор',
  'аутентификац',
];
const SHORT_EXPLICIT_AUTH_RE = /(?:^|[^a-z0-9\u0400-\u04ff])(?:2fa|2фа)(?:$|[^a-z0-9\u0400-\u04ff])/;

const RECOVERY_ONLY_MARKERS = ['recovery', 'backup', 'резервн', 'восстановлен'];

const SKIP_SUBTREE_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);

function collectInputsDeep(root: Document | ShadowRoot | Element): HTMLInputElement[] {
  const inputs: HTMLInputElement[] = [];
  const stack: Array<Document | ShadowRoot | Element> = [root];

  while (stack.length > 0) {
    const node = stack.pop()!;
    if (node instanceof Element) {
      const upperTag = node.tagName.toUpperCase();
      if (upperTag === 'INPUT') {
        inputs.push(node as HTMLInputElement);
        continue;
      }
      if (SKIP_SUBTREE_TAGS.has(upperTag)) {
        continue;
      }
      if (node.shadowRoot) {
        stack.push(node.shadowRoot);
      }
    }
    const children = node.children;
    for (let i = children.length - 1; i >= 0; i--) {
      const child = children[i];
      if (child) stack.push(child);
    }
  }
  return inputs;
}

interface VisibilityCache {
  styles: Map<Element, CSSStyleDeclaration>;
  ancestorHidden: Map<Element, boolean>;
  elements: Map<HTMLInputElement, boolean>;
}

function createVisibilityCache(): VisibilityCache {
  return {
    styles: new Map(),
    ancestorHidden: new Map(),
    elements: new Map(),
  };
}

function getCachedStyle(
  view: Window,
  el: Element,
  styles?: Map<Element, CSSStyleDeclaration>,
): CSSStyleDeclaration {
  if (styles) {
    const cached = styles.get(el);
    if (cached) return cached;
  }
  const style = view.getComputedStyle(el);
  styles?.set(el, style);
  return style;
}

function getInputAttrType(input: HTMLInputElement): string {
  const attr = input.getAttribute('type');
  if (!attr) return 'text';
  const lower = attr.trim().toLowerCase();
  return lower || 'text';
}

function isSupportedCandidateType(type: string): boolean {
  return type === 'text' || type === 'tel' || type === 'number' || type === 'password';
}

export function isElementVisibleOrOverlayOtp(
  el: HTMLInputElement,
  cache?: VisibilityCache,
): boolean {
  const cachedEl = cache?.elements.get(el);
  if (cachedEl !== undefined) return cachedEl;

  const result = computeElementVisibleOrOverlayOtp(el, cache);
  cache?.elements.set(el, result);
  return result;
}

function computeElementVisibleOrOverlayOtp(
  el: HTMLInputElement,
  cache?: VisibilityCache,
): boolean {
  if (el.disabled || el.readOnly) return false;
  if (el.type === 'hidden') return false;
  if (el.getAttribute('aria-hidden') === 'true') return false;

  const maybeCheckVisibility = (
    el as Element & {
      checkVisibility?: (opts?: { checkOpacity?: boolean; checkVisibilityCSS?: boolean }) => boolean;
    }
  ).checkVisibility;
  if (typeof maybeCheckVisibility === 'function') {
    if (maybeCheckVisibility.call(el, { checkOpacity: false, checkVisibilityCSS: true }) === false) {
      return false;
    }
  }

  // Support input-otp style transparent overlay inputs inside an OTP wrapper
  const isOneTimeAttr =
    el.getAttribute('autocomplete')?.toLowerCase().split(/\s+/).includes('one-time-code') ?? false;
  const hasOtpHint =
    isOneTimeAttr ||
    el.getAttribute('data-input-otp') !== null ||
    (el.className ?? '').toLowerCase().includes('otp');

  const view = el.ownerDocument?.defaultView ?? (typeof window !== 'undefined' ? window : null);
  if (view && typeof view.getComputedStyle === 'function') {
    const style = getCachedStyle(view, el, cache?.styles);
    if (style.display === 'none' || style.visibility === 'hidden') {
      return false;
    }
    if (Number.parseFloat(style.opacity || '1') === 0 && !hasOtpHint) {
      return false;
    }

    const docEl = el.ownerDocument?.documentElement;
    const walked: Element[] = [];
    let ancestor: Element | null = el.parentElement;
    let hidden = false;

    while (ancestor) {
      const cachedHidden = cache?.ancestorHidden.get(ancestor);
      if (cachedHidden !== undefined) {
        hidden = cachedHidden;
        break;
      }
      walked.push(ancestor);

      if (ancestor.getAttribute('aria-hidden') === 'true') {
        hidden = true;
        break;
      }
      const ancestorStyle = getCachedStyle(view, ancestor, cache?.styles);
      if (ancestorStyle.display === 'none' || ancestorStyle.visibility === 'hidden') {
        hidden = true;
        break;
      }
      if (ancestor === docEl) break;

      const nextParent: Element | null = ancestor.parentElement;
      if (!nextParent) {
        const rootNode = ancestor.getRootNode?.();
        if (typeof ShadowRoot !== 'undefined' && rootNode instanceof ShadowRoot) {
          ancestor = rootNode.host;
          continue;
        }
      }
      ancestor = nextParent;
    }

    if (cache) {
      for (const node of walked) {
        cache.ancestorHidden.set(node, hidden);
      }
    }
    if (hidden) return false;
  }

  return true;
}

function getLabelTextForInput(input: HTMLInputElement): string {
  const parts: string[] = [];
  const root = input.getRootNode() as Document | ShadowRoot;

  if (input.id && typeof root.querySelector === 'function') {
    const escapedId = typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(input.id) : input.id;
    try {
      const label = root.querySelector(`label[for="${escapedId}"]`);
      if (label?.textContent) parts.push(label.textContent);
    } catch {
      // Ignore malformed id selectors
    }
  }

  const wrappingLabel = input.closest('label');
  if (wrappingLabel?.textContent) {
    parts.push(wrappingLabel.textContent);
  }

  const ariaLabelledBy = input.getAttribute('aria-labelledby');
  if (ariaLabelledBy && typeof root.getElementById === 'function') {
    for (const refId of ariaLabelledBy.split(/\s+/)) {
      const refEl = root.getElementById(refId);
      if (refEl?.textContent) parts.push(refEl.textContent);
    }
  }

  return parts.join(' ');
}

export function extractContextText(el: Element, maxChars = 2000): string {
  const cleanText = (node: Element): string =>
    (node.textContent ?? '').replace(/\s+/g, ' ').trim();

  const semanticContainer = el.closest('form, [role="dialog"]');
  if (semanticContainer) {
    return cleanText(semanticContainer).slice(0, maxChars);
  }

  const ownerDoc = el.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
  // React/Vue OTP modals often use nested <div> wrappers without <form> or role="dialog";
  // walk up from immediate empty input-row wrappers until heading/prompt text is reached.
  let current: Element | null = el.parentElement;
  let fallbackText = '';
  for (let depth = 0; depth < 5 && current; depth++) {
    if (current === ownerDoc?.body || current === ownerDoc?.documentElement) break;
    const text = cleanText(current);
    if (text.length >= 12) {
      return text.slice(0, maxChars);
    }
    if (!fallbackText && text.length > 0) {
      fallbackText = text;
    }
    current = current.parentElement;
  }

  const landmark = el.closest('main, section, article, div');
  const finalText = landmark ? cleanText(landmark) : fallbackText;
  return finalText.slice(0, maxChars);
}

function getInputIdentityText(input: HTMLInputElement): string {
  return [
    input.getAttribute('name') ?? '',
    input.getAttribute('id') ?? '',
    input.getAttribute('data-testid') ?? '',
  ]
    .join(' ')
    .toLowerCase();
}

function getInputPromptText(input: HTMLInputElement): string {
  return [
    input.getAttribute('placeholder') ?? '',
    input.getAttribute('aria-label') ?? '',
  ]
    .join(' ')
    .toLowerCase();
}

function getInputSignalText(input: HTMLInputElement): string {
  return [
    getInputIdentityText(input),
    getInputPromptText(input),
    getLabelTextForInput(input),
  ]
    .join(' ')
    .toLowerCase();
}

function containsAny(haystack: string, needles: string[]): boolean {
  return needles.some((n) => haystack.includes(n));
}

function hasPositiveMarker(text: string): boolean {
  return containsAny(text, POSITIVE_MARKERS) || SHORT_POSITIVE_RE.test(text);
}

function hasNonSecurityPositiveMarker(text: string): boolean {
  return containsAny(text, NON_SECURITY_POSITIVE_MARKERS) || SHORT_POSITIVE_RE.test(text);
}

function hasExplicitAuthMarker(text: string): boolean {
  return containsAny(text, EXPLICIT_AUTH_MARKERS) || SHORT_EXPLICIT_AUTH_RE.test(text);
}

function hasPaymentKeyword(text: string): boolean {
  return containsAny(text, PAYMENT_KEYWORDS);
}

function hasAlwaysExcludeMarker(text: string): boolean {
  return containsAny(text, ALWAYS_EXCLUDE_MARKERS) || SHORT_EXCLUDE_RE.test(text);
}

function hasSegmentedExclusion(text: string): boolean {
  return containsAny(text, SEGMENTED_CONTEXT_EXCLUDE_MARKERS) || SHORT_EXCLUDE_RE.test(text);
}

function isSupportedInputType(input: HTMLInputElement, hasExplicitTotpMarker: boolean): boolean {
  const type = (input.getAttribute('type') ?? 'text').toLowerCase();
  if (type === 'text' || type === 'tel' || type === 'number') return true;
  if (type === 'password' && hasExplicitTotpMarker) return true;
  return false;
}

function scoreSingleInput(input: HTMLInputElement): { score: number; contextText: string } {
  const zero = { score: 0, contextText: '' };
  // Always read autocomplete via getAttribute (happy-dom/browser property vs attr edge cases)
  const autocompleteTokens = (input.getAttribute('autocomplete') ?? '')
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  const hasOneTimeCodeAttr = autocompleteTokens.includes('one-time-code');

  // Reject explicit contact-field or login-password autocomplete attributes early
  const hasNonOtpAutocomplete = autocompleteTokens.some(
    (t) =>
      t === 'email' ||
      t === 'username' ||
      t === 'tel' ||
      t.startsWith('tel-') ||
      t === 'current-password' ||
      t === 'new-password',
  );
  if (hasNonOtpAutocomplete && !hasOneTimeCodeAttr) {
    return zero;
  }

  const identityText = getInputIdentityText(input);
  if (!hasOneTimeCodeAttr && containsAny(identityText, CONTACT_EXCLUDE_MARKERS)) {
    return zero;
  }

  const promptText = getInputPromptText(input);
  const labelText = getLabelTextForInput(input).toLowerCase();
  const signalText = `${identityText} ${promptText} ${labelText}`;

  // Stop-filter exclusions (unless explicitly autocomplete="one-time-code")
  if (!hasOneTimeCodeAttr && hasAlwaysExcludeMarker(signalText)) {
    return zero;
  }

  const inputType = getInputAttrType(input);
  if (
    inputType === 'password' &&
    !hasOneTimeCodeAttr &&
    !hasPositiveMarker(signalText) &&
    (identityText.includes('password') || promptText.includes('password'))
  ) {
    return zero;
  }

  const contextText = extractContextText(input, 2000);
  const contextSnippet = contextText.slice(0, 800).toLowerCase();
  const combinedText = `${signalText} ${contextSnippet}`;

  const hasPositive = hasPositiveMarker(signalText) || hasPositiveMarker(contextSnippet);
  if (!isSupportedInputType(input, hasOneTimeCodeAttr || hasPositive)) {
    return zero;
  }

  // Allow 'phone'/'mobile'/'email' in <label> or context prose when explicit authenticator
  // markers are present, while rejecting explicit contact-only prompts like "phone number".
  const explicitAuth = hasExplicitAuthMarker(combinedText);
  if (!hasOneTimeCodeAttr) {
    if (containsAny(signalText, CONTACT_PHRASE_EXCLUDE)) {
      return zero;
    }
    const promptOrLabel = `${promptText} ${labelText}`;
    if (containsAny(promptOrLabel, CONTACT_EXCLUDE_MARKERS) && !explicitAuth) {
      return zero;
    }
  }

  // Reject ambiguous "security code" when maxLength is 3 or 4 (CVV/CVC) or payment keywords appear
  if (
    !hasOneTimeCodeAttr &&
    containsAny(combinedText, SECURITY_CODE_MARKERS) &&
    !hasNonSecurityPositiveMarker(combinedText) &&
    (input.maxLength === 3 || input.maxLength === 4 || hasPaymentKeyword(combinedText))
  ) {
    return zero;
  }

  // Recovery/backup exclusion: allow ONLY if combined with explicit TOTP/Authenticator markers
  const hasRecovery = containsAny(combinedText, RECOVERY_ONLY_MARKERS);
  const hasAuthenticatorHint =
    explicitAuth ||
    SHORT_POSITIVE_RE.test(combinedText) ||
    combinedText.includes('код подтверждения') ||
    combinedText.includes('одноразов') ||
    hasOneTimeCodeAttr;

  if (hasRecovery && !hasAuthenticatorHint) {
    return zero;
  }

  // Priority 1 (100 points): autocomplete="one-time-code" regardless of maxlength > 8
  if (hasOneTimeCodeAttr) {
    return { score: 100, contextText };
  }

  const inputMode = (input.getAttribute('inputmode') ?? '').toLowerCase();
  const isNumericInput = inputMode === 'numeric' || inputType === 'tel' || inputType === 'number';
  const maxLen = input.maxLength;

  // Priority 3 (70+ points): explicit TOTP/2FA markers
  if (hasPositiveMarker(signalText)) {
    let score = 75;
    if (isNumericInput || maxLen === 6 || maxLen === 8) {
      score += 10;
    }
    return { score, contextText };
  }

  if (hasPositiveMarker(contextSnippet)) {
    if (isNumericInput || (maxLen >= 5 && maxLen <= 8)) {
      return { score: 70, contextText };
    }
  }

  return zero;
}

function isSegmentedPasswordGroupValid(cells: HTMLInputElement[], lowerCtx: string): boolean {
  const widths = cells.map((el) => el.getBoundingClientRect().width);
  if (!widths.every((w) => w <= 72)) return false;

  const nonZeroWidths = widths.filter((w) => w > 0);
  if (nonZeroWidths.length > 0) {
    if (Math.max(...nonZeroWidths) - Math.min(...nonZeroWidths) > 12) return false;
    return true;
  }

  // In jsdom/happy-dom (width === 0), require explicit OTP markers
  return (
    hasPositiveMarker(lowerCtx) ||
    cells.some(
      (el) =>
        (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).includes('one-time-code') ||
        hasPositiveMarker(getInputSignalText(el)),
    )
  );
}

function hasNarrowOrOtpCellGeometry(cells: HTMLInputElement[]): boolean {
  const widths = cells.map((el) => el.getBoundingClientRect().width);
  if (widths.every((w) => w === 0 || w <= 80)) {
    return true;
  }

  return cells.some((el) => {
    const acTokens = (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/);
    const mode = (el.getAttribute('inputmode') ?? '').toLowerCase();
    const aria = (el.getAttribute('aria-label') ?? '').toLowerCase();
    return (
      acTokens.includes('one-time-code') ||
      mode === 'numeric' ||
      mode === 'decimal' ||
      /\b(?:digit|char|character|code|pin|box|cell|символ|цифр)[a-zа-я\s_-]*\d/i.test(aria) ||
      /\d+\s*(?:of|из|\/)\s*\d+/i.test(aria)
    );
  });
}

const NON_TEXT_FORM_TYPES = new Set(['hidden', 'checkbox', 'radio', 'submit', 'button', 'reset']);

function findNearestCellContainer(
  input: HTMLInputElement,
  visibleCandidates: HTMLInputElement[],
  allVisibleFormInputs: HTMLInputElement[],
  seenParents: Set<Element>,
): { parent: Element; cells: HTMLInputElement[] } | null {
  const inputType = getInputAttrType(input);
  let ancestor: Element | null = input.parentElement;
  for (let level = 1; level <= 4 && ancestor; level++) {
    const tag = ancestor.tagName.toLowerCase();
    if (tag === 'form' || tag === 'body' || tag === 'html') break;
    if (seenParents.has(ancestor)) {
      ancestor = ancestor.parentElement;
      continue;
    }

    const cells = visibleCandidates.filter((other) => ancestor!.contains(other));
    if (cells.length >= 4 && cells.length <= 8) {
      let visibleInAncCount = 0;
      for (const other of allVisibleFormInputs) {
        if (ancestor.contains(other)) {
          visibleInAncCount++;
          if (visibleInAncCount > cells.length) break;
        }
      }
      if (visibleInAncCount !== cells.length) {
        ancestor = ancestor.parentElement;
        continue;
      }

      const maxLen1Count = cells.filter((c) => c.getAttribute('maxlength') === '1').length;
      const sameType = cells.every((c) => getInputAttrType(c) === inputType);

      if ((maxLen1Count === cells.length || maxLen1Count === 0) && sameType) {
        return { parent: ancestor, cells };
      }
    }

    ancestor = ancestor.parentElement;
  }
  return null;
}

function findSegmentedGroups(
  allInputs: HTMLInputElement[],
  visibleCandidates: HTMLInputElement[],
  visibilityCache: VisibilityCache,
): {
  targets: DetectedOtpTarget[];
  consumed: Set<HTMLInputElement>;
} {
  const consumed = new Set<HTMLInputElement>();
  const targets: DetectedOtpTarget[] = [];
  if (visibleCandidates.length < 4) {
    return { targets, consumed };
  }

  const allVisibleFormInputs = allInputs.filter((el) => {
    const t = getInputAttrType(el);
    if (NON_TEXT_FORM_TYPES.has(t)) return false;
    return isElementVisibleOrOverlayOtp(el, visibilityCache);
  });

  const groupsByParent = new Map<Element, HTMLInputElement[]>();
  const genericGroupsByParent = new Map<Element, HTMLInputElement[]>();
  const seenParents = new Set<Element>();

  for (const input of visibleCandidates) {
    const found = findNearestCellContainer(
      input,
      visibleCandidates,
      allVisibleFormInputs,
      seenParents,
    );
    if (!found) continue;
    seenParents.add(found.parent);

    const isMaxLen1Group = found.cells.every((c) => c.getAttribute('maxlength') === '1');
    if (isMaxLen1Group) {
      groupsByParent.set(found.parent, found.cells);
    } else {
      genericGroupsByParent.set(found.parent, found.cells);
    }
  }

  for (const [parent, inputs] of groupsByParent.entries()) {
    if (inputs.length < 4 || inputs.length > 8) continue;
    if (inputs.some((el) => consumed.has(el))) continue;
    if (inputs.some((el) => hasAlwaysExcludeMarker(getInputSignalText(el)))) continue;

    const first = inputs[0]!;
    const contextText = extractContextText(parent, 2000);
    const lowerCtx = contextText.toLowerCase();
    if (hasSegmentedExclusion(lowerCtx)) {
      continue;
    }

    const isPasswordGrid = getInputAttrType(first) === 'password';
    if (isPasswordGrid && !isSegmentedPasswordGroupValid(inputs, lowerCtx)) {
      continue;
    }

    const numericSignal = inputs.some((el) => {
      const mode = (el.getAttribute('inputmode') ?? '').toLowerCase();
      const pattern = el.getAttribute('pattern') ?? '';
      const type = getInputAttrType(el);
      return mode === 'numeric' || type === 'tel' || type === 'number' || /\[0-9\]|\\d/.test(pattern);
    });
    const hasOneTimeCodeAttr = inputs.some((el) =>
      (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).includes('one-time-code'),
    );
    const otpSignal =
      numericSignal ||
      hasOneTimeCodeAttr ||
      hasPositiveMarker(lowerCtx) ||
      inputs.some((el) => hasPositiveMarker(getInputSignalText(el)));

    if (!otpSignal) continue;

    for (const el of inputs) consumed.add(el);
    targets.push({
      kind: 'segmented',
      inputs,
      score: 90,
      contextText,
    });
  }

  for (const [parent, inputs] of genericGroupsByParent.entries()) {
    if (inputs.length < 4 || inputs.length > 8) continue;
    if (inputs.some((el) => consumed.has(el))) continue;
    if (
      inputs.some(
        (el) =>
          hasAlwaysExcludeMarker(getInputSignalText(el)) ||
          containsAny(getInputIdentityText(el), CONTACT_EXCLUDE_MARKERS),
      )
    ) {
      continue;
    }

    const contextText = extractContextText(parent, 2000);
    const lowerCtx = contextText.toLowerCase();
    if (hasSegmentedExclusion(lowerCtx)) {
      continue;
    }

    const isPasswordGrid = getInputAttrType(inputs[0]!) === 'password';
    if (isPasswordGrid && !isSegmentedPasswordGroupValid(inputs, lowerCtx)) {
      continue;
    }

    if (!hasNarrowOrOtpCellGeometry(inputs)) {
      continue;
    }

    if (!hasPositiveMarker(lowerCtx) && !inputs.some((el) => hasPositiveMarker(getInputSignalText(el)))) {
      continue;
    }

    for (const el of inputs) consumed.add(el);
    targets.push({
      kind: 'segmented',
      inputs,
      score: 88,
      contextText,
    });
  }

  return { targets, consumed };
}

function hasExplicitAuthenticatorTargetSignal(target: DetectedOtpTarget): boolean {
  const ownSignal =
    target.kind === 'single'
      ? getInputSignalText(target.input)
      : target.inputs.map(getInputSignalText).join(' ');

  if (hasExplicitAuthMarker(ownSignal)) {
    return true;
  }

  // If the input's own label/attributes explicitly indicate SMS/email without authenticator
  // markers, do not promote it via shared form context.
  if (
    containsAny(ownSignal, ['sms', 'смс', 'text message', ...CONTACT_EXCLUDE_MARKERS]) &&
    !hasExplicitAuthMarker(ownSignal)
  ) {
    return false;
  }

  return hasExplicitAuthMarker(target.contextText.toLowerCase());
}

export function detectOtpTargets(root: Document | ShadowRoot | Element = document): DetectedOtpTarget[] {
  const allInputs = collectInputsDeep(root);
  if (allInputs.length === 0) return [];

  // Fast-path: filter by cheap attribute/property checks before calling getComputedStyle
  const prefilteredInputs = allInputs.filter((input) => {
    if (input.disabled || input.readOnly) return false;
    if (input.type === 'hidden') return false;
    if (input.getAttribute('aria-hidden') === 'true') return false;
    return isSupportedCandidateType(getInputAttrType(input));
  });
  if (prefilteredInputs.length === 0) return [];

  const visibilityCache = createVisibilityCache();
  const visibleCandidates = prefilteredInputs.filter((input) =>
    isElementVisibleOrOverlayOtp(input, visibilityCache),
  );
  if (visibleCandidates.length === 0) return [];

  const { targets, consumed } = findSegmentedGroups(allInputs, visibleCandidates, visibilityCache);

  for (const input of visibleCandidates) {
    if (consumed.has(input)) continue;

    const { score, contextText } = scoreSingleInput(input);
    if (score >= 70) {
      targets.push({
        kind: 'single',
        input,
        score,
        contextText,
      });
    }
  }

  targets.sort((a, b) => {
    const aAuth = hasExplicitAuthenticatorTargetSignal(a) ? 1 : 0;
    const bAuth = hasExplicitAuthenticatorTargetSignal(b) ? 1 : 0;
    if (aAuth !== bAuth) return bAuth - aAuth;
    return b.score - a.score;
  });
  return targets;
}
