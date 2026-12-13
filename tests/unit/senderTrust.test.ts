import { describe, expect, it } from 'vitest';
import {
  isTrustedExtensionSender,
  validateContentSender,
} from '../../src/core/messaging/senderTrust';

const EXT_ID = 'pmefbdkoialjpmmoecaalbnacbgioplp';
const EXT_BASE = `chrome-extension://${EXT_ID}/`;

describe('Service Worker Sender Trust Boundary', () => {
  it('allows popup without sender.tab and options.html opened in a full browser tab', () => {
    expect(
      isTrustedExtensionSender(
        { id: EXT_ID, url: `${EXT_BASE}popup.html`, origin: `chrome-extension://${EXT_ID}` },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(true);

    // options.html runs inside a real browser tab, so Chrome populates sender.tab
    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `${EXT_BASE}options.html`,
          origin: `chrome-extension://${EXT_ID}`,
          tab: { id: 42, url: `${EXT_BASE}options.html` },
        },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(true);
  });

  it('rejects content scripts or external origins from calling privileged extension APIs', () => {
    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: 'https://github.com/login',
          origin: 'https://github.com',
          tab: { id: 10, url: 'https://github.com/login' },
        },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `${EXT_BASE}options.html`,
          tab: { id: 10, url: 'https://evil.example/' },
        },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(false);

    // Rejects subframes, empty/sandboxed origins, malformed base URLs, and host-prefix lookalikes
    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `${EXT_BASE}options.html`,
          frameId: 1,
        },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `${EXT_BASE}popup.html`,
          origin: '',
        },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `${EXT_BASE}popup.html`,
          origin: 'null',
        },
        EXT_ID,
        EXT_BASE,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `chrome-extension://${EXT_ID}.evil.example/popup.html`,
        },
        EXT_ID,
        `chrome-extension://${EXT_ID}`,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: 'https://evil.example/popup.html',
        },
        EXT_ID,
        'https://evil.example/',
      ),
    ).toBe(false);
  });

  it('rejects negative or non-integer tab IDs in content senders', () => {
    expect(
      validateContentSender(
        {
          id: EXT_ID,
          url: 'https://github.com/sessions/two-factor',
          frameId: 0,
          tab: { id: -1, url: 'https://github.com/sessions/two-factor' },
        },
        EXT_ID,
      ).ok,
    ).toBe(false);

    expect(
      validateContentSender(
        {
          id: EXT_ID,
          url: 'https://github.com/sessions/two-factor',
          frameId: 0,
          tab: { id: 1.5, url: 'https://github.com/sessions/two-factor' },
        },
        EXT_ID,
      ).ok,
    ).toBe(false);
  });

  it('permits top-frame HTTPS with matching url and origin, and blocks non-top, missing frameId, or mismatched/sandboxed frames', () => {
    const ok = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://github.com/sessions/two-factor',
        origin: 'HTTPS://GITHUB.COM',
        frameId: 0,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(ok).toEqual({
      ok: true,
      tabId: 7,
      tabUrl: 'https://github.com/sessions/two-factor',
      origin: 'https://github.com',
      etldPlusOne: 'github.com',
    });

    const missingFrameId = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://github.com/sessions/two-factor',
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(missingFrameId.ok).toBe(false);

    const sameOriginIframe = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://github.com/embedded',
        frameId: 2,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(sameOriginIframe.ok).toBe(false);

    const crossOriginIframe = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://tracker.evil.org/frame.html',
        frameId: 3,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(crossOriginIframe.ok).toBe(false);

    const topFrameUrlMismatch = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://tracker.evil.org/frame.html',
        frameId: 0,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(topFrameUrlMismatch.ok).toBe(false);

    const missingSenderUrl = validateContentSender(
      {
        id: EXT_ID,
        frameId: 0,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(missingSenderUrl.ok).toBe(false);

    const sandboxedNullOrigin = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://github.com/sessions/two-factor',
        origin: 'null',
        frameId: 0,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(sandboxedNullOrigin.ok).toBe(false);

    const mismatchedSenderOrigin = validateContentSender(
      {
        id: EXT_ID,
        url: 'https://github.com/sessions/two-factor',
        origin: 'https://evil.org',
        frameId: 0,
        tab: { id: 7, url: 'https://github.com/sessions/two-factor' },
      },
      EXT_ID,
    );
    expect(mismatchedSenderOrigin.ok).toBe(false);
  });
});
