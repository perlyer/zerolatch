import { extractContextText } from './detector';

export function extractFormContextText(el: Element, maxChars = 2000): string {
  return extractContextText(el, maxChars);
}

function isLoginIdentifierInput(el: HTMLInputElement): boolean {
  if (el.disabled || el.type === 'hidden' || el.type === 'password') return false;
  const autocomplete = (el.getAttribute('autocomplete') ?? '').toLowerCase();
  if (autocomplete.includes('username') || autocomplete.includes('email')) {
    return true;
  }
  if (el.type === 'email') return true;

  const signal = [
    el.name,
    el.id,
    el.placeholder,
    el.getAttribute('aria-label') ?? '',
  ]
    .join(' ')
    .toLowerCase();

  return (
    signal.includes('user') ||
    signal.includes('login') ||
    signal.includes('email') ||
    signal.includes('account') ||
    signal.includes('логин') ||
    signal.includes('почт')
  );
}

function findIdentifierValueInScope(scope: Element | Document): string | null {
  const inputs = Array.from(scope.querySelectorAll('input')).filter(
    (el): el is HTMLInputElement => el instanceof HTMLInputElement,
  );
  for (const input of inputs) {
    if (!isLoginIdentifierInput(input)) continue;
    const val = input.value.trim().toLowerCase();
    if (val.length >= 2 && val.length <= 256) {
      return val;
    }
  }
  return null;
}

/**
 * Listens for step-1 login submissions and next/continue button clicks to record
 * a normalized account identifier hint before navigating to the step-2 2FA screen.
 */
export function attachLoginCorrelator(onLoginHint: (normalizedIdentifier: string) => void): () => void {
  let lastSent = '';

  const maybeEmit = (scope: Element | Document) => {
    const val = findIdentifierValueInScope(scope);
    if (val && val !== lastSent) {
      lastSent = val;
      onLoginHint(val);
    }
  };

  const onSubmit = (event: Event) => {
    const target = event.target;
    if (target instanceof HTMLFormElement) {
      maybeEmit(target);
    }
  };

  const onClick = (event: MouseEvent) => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    const btn = target.closest('button, input[type="submit"], [role="button"]');
    if (!btn) return;
    const form = btn.closest('form') ?? document;
    maybeEmit(form);
  };

  document.addEventListener('submit', onSubmit, true);
  document.addEventListener('click', onClick, true);

  return () => {
    document.removeEventListener('submit', onSubmit, true);
    document.removeEventListener('click', onClick, true);
  };
}
