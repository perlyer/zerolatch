// @vitest-environment happy-dom
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as qrScanner from '../../src/core/qr/scanner';
import { scanPageForQrEnrollment } from '../../src/core/autofill/qrEnrollment';

describe('QR Enrollment Scanner', () => {
  beforeEach(() => {
    document.body.innerHTML = '';
    document.title = 'GitHub - Two-factor authentication setup';
    const happyWin = window as unknown as { happyDOM?: { setURL: (url: string) => void } };
    happyWin.happyDOM?.setURL('https://github.com/settings/two_factor_authentication');
  });

  it('extracts Tier 1 otpauth:// link directly from page and records domain', async () => {
    document.body.innerHTML = `
      <a href="otpauth://totp/GitHub:alex%40dev.io?secret=JBSWY3DPEHPK3PXP&issuer=GitHub">
        Can't scan? Use link
      </a>
    `;

    const found = await scanPageForQrEnrollment(document);
    expect(found).not.toBeNull();
    expect(found?.tier).toBe('dom-link');
    if (found && found.tier !== 'cors-screenshot') {
      expect(found.draft.issuer).toBe('GitHub');
      expect(found.draft.accountName).toBe('alex@dev.io');
      expect(found.draft.secretBase32).toBe('JBSWY3DPEHPK3PXP');
    }
  });

  it('extracts Tier 3 manual Base32 setup key when QR is hidden', async () => {
    document.body.innerHTML = `
      <meta property="og:site_name" content="Cloudflare" />
      <div class="manual-box">
        <p>Your Setup key for authenticator app:</p>
        <code>GEZD GNBV GY3T QOJQ GEZD GNBV</code>
      </div>
    `;

    const found = await scanPageForQrEnrollment(document);
    expect(found).not.toBeNull();
    expect(found?.tier).toBe('manual-text');
    if (found && found.tier !== 'cors-screenshot') {
      expect(found.draft.issuer).toBe('Cloudflare');
      expect(found.draft.secretBase32).toBe('GEZDGNBVGY3TQOJQGEZDGNBV');
    }
  });

  it('rejects plain English prose false positives in manual Base32 fallback', async () => {
    document.body.innerHTML = `
      <div class="manual-box">
        <p>Enter this key from your security page with your apps soon when setting up access.</p>
        <div>Some extra text with your apps soon here</div>
      </div>
    `;

    const found = await scanPageForQrEnrollment(document);
    expect(found).toBeNull();
  });

  it('never returns cors-screenshot unless allowCorsScreenshot === true, and requires visible viewport + 2FA cues', async () => {
    document.body.innerHTML = `
      <div class="twofa-setup">
        <p>Scan this QR code with your authenticator app</p>
        <img id="qr-img" src="https://cdn.example.net/qr.png" />
      </div>
    `;
    const img = document.getElementById('qr-img') as HTMLImageElement;
    Object.defineProperty(img, 'complete', { value: true, configurable: true });
    Object.defineProperty(img, 'naturalWidth', { value: 200, configurable: true });
    img.getBoundingClientRect = () =>
      ({ left: 20, top: 20, right: 220, bottom: 220, width: 200, height: 200 }) as DOMRect;

    // Default allowCorsScreenshot = false
    const withoutFlag = await scanPageForQrEnrollment(document);
    expect(withoutFlag).toBeNull();

    // With allowCorsScreenshot = true
    const withFlag = await scanPageForQrEnrollment(document, { allowCorsScreenshot: true });
    expect(withFlag?.tier).toBe('cors-screenshot');
  });

  it('rejects prefix-spoofed origin and skips cors fallback when same-origin decode returns empty', async () => {
    const decodeSpy = vi.spyOn(qrScanner, 'decodeQrFromImageSource').mockResolvedValue([]);

    document.body.innerHTML = `
      <div class="twofa-setup">
        <p>Scan QR code for 2FA</p>
        <img id="same-origin-logo" src="https://github.com/logo.png" />
      </div>
    `;
    const sameImg = document.getElementById('same-origin-logo') as HTMLImageElement;
    Object.defineProperty(sameImg, 'complete', { value: true, configurable: true });
    Object.defineProperty(sameImg, 'naturalWidth', { value: 200, configurable: true });
    sameImg.getBoundingClientRect = () =>
      ({ left: 20, top: 20, right: 220, bottom: 220, width: 200, height: 200 }) as DOMRect;

    const sameOriginRes = await scanPageForQrEnrollment(document, { allowCorsScreenshot: true });
    expect(decodeSpy).toHaveBeenCalledTimes(1);
    expect(sameOriginRes).toBeNull();

    // Origin prefix spoof https://github.com.evil.org must NOT be treated as same-origin
    document.body.innerHTML = `
      <div class="twofa-setup">
        <p>Scan QR code for 2FA</p>
        <img id="spoof-img" src="https://github.com.evil.org/qr.png" />
      </div>
    `;
    const spoofImg = document.getElementById('spoof-img') as HTMLImageElement;
    Object.defineProperty(spoofImg, 'complete', { value: true, configurable: true });
    Object.defineProperty(spoofImg, 'naturalWidth', { value: 200, configurable: true });
    spoofImg.getBoundingClientRect = () =>
      ({ left: 20, top: 20, right: 220, bottom: 220, width: 200, height: 200 }) as DOMRect;

    decodeSpy.mockClear();
    const spoofRes = await scanPageForQrEnrollment(document, { allowCorsScreenshot: true });
    expect(decodeSpy).not.toHaveBeenCalled();
    expect(spoofRes?.tier).toBe('cors-screenshot');

    decodeSpy.mockRestore();
  });
});
