import { extractEtldPlusOne, extractOrigin } from '../autofill/domainMatcher';

export interface MinimalSender {
  id?: string;
  url?: string;
  origin?: string;
  frameId?: number;
  tab?: { id?: number; url?: string };
}

/**
 * Verifies that a privileged message originates strictly from a trusted extension page
 * (Popup, Options tab, etc.) and never from a web page or content script.
 * Note: extension pages opened as browser tabs (like options.html) DO carry `sender.tab`,
 * so we allow `sender.tab` ONLY when `sender.tab.url` also starts with `extensionOrigin`.
 */
function extractExtensionOrigin(urlStr: string): string | null {
  try {
    const u = new URL(urlStr);
    if (u.protocol !== 'chrome-extension:' && u.protocol !== 'moz-extension:') {
      return null;
    }
    return `${u.protocol}//${u.host}`.toLowerCase();
  } catch {
    return null;
  }
}

export function isTrustedExtensionSender(
  sender: MinimalSender,
  runtimeId: string,
  extensionBaseUrl: string,
): boolean {
  if (!runtimeId || sender.id !== runtimeId) return false;

  const expectedOrigin = extractExtensionOrigin(extensionBaseUrl);
  if (!expectedOrigin) return false;

  if (!sender.url || !sender.url.startsWith(extensionBaseUrl)) return false;
  if (extractExtensionOrigin(sender.url) !== expectedOrigin) return false;

  // Reject non-top frames embedded in extension pages (allow undefined for popup/worker)
  if (typeof sender.frameId === 'number' && sender.frameId !== 0) {
    return false;
  }

  // Reject sandboxed ('null'), empty, or mismatched origins when populated by the browser
  if (sender.origin !== undefined && sender.origin.toLowerCase() !== expectedOrigin) {
    return false;
  }

  if (sender.tab) {
    if (
      !sender.tab.url ||
      !sender.tab.url.startsWith(extensionBaseUrl) ||
      extractExtensionOrigin(sender.tab.url) !== expectedOrigin
    ) {
      return false;
    }
  }

  return true;
}

export function validateContentSender(
  sender: MinimalSender,
  runtimeId: string,
):
  | {
      ok: true;
      tabId: number;
      tabUrl: string;
      origin: string;
      etldPlusOne: string;
    }
  | { ok: false; error: string } {
  if (!runtimeId || sender.id !== runtimeId) {
    return { ok: false, error: 'Untrusted extension sender' };
  }
  const tabId = sender.tab?.id;
  const tabUrl = sender.tab?.url;
  if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0 || !tabUrl) {
    return { ok: false, error: 'Missing sender tab context' };
  }

  const tabOrigin = extractOrigin(tabUrl);
  const etldPlusOne = extractEtldPlusOne(tabUrl);
  if (!tabOrigin || !etldPlusOne) {
    return { ok: false, error: 'Unsupported page scheme or domain (HTTPS or localhost required)' };
  }

  // Strictly reject missing or non-top frames (all content scripts inject with allFrames: false)
  if (sender.frameId !== 0) {
    return { ok: false, error: 'Non-top-frame OTP requests are strictly blocked' };
  }

  // Always verify sender.url origin matches the top-level tab origin
  const frameOrigin = sender.url ? extractOrigin(sender.url) : null;
  if (!frameOrigin || frameOrigin !== tabOrigin) {
    return { ok: false, error: 'Sender URL origin mismatch' };
  }

  // Reject sandboxed ('null') or mismatched sender.origin when populated by Chrome
  if (sender.origin !== undefined && sender.origin.toLowerCase() !== tabOrigin.toLowerCase()) {
    return { ok: false, error: 'Sandboxed or cross-origin sender blocked' };
  }

  return { ok: true, tabId, tabUrl, origin: tabOrigin, etldPlusOne };
}
