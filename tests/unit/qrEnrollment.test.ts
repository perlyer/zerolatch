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

  it('extracts PyPI Russian and English manual TOTP secrets when QR cannot be decoded directly', async () => {
    const happyWin = window as unknown as { happyDOM?: { setURL: (url: string) => void } };
    happyWin.happyDOM?.setURL('https://pypi.org/manage/account/totp-provision');
    document.title = 'PyPI · Настройка приложения';

    document.body.innerHTML = `
      <div class="totp-provision">
        <p><strong>Нет QR-сканера?</strong> Введите этот код в ваше приложение TOTP: <code>JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP</code></p>
        <button type="button">Копировать</button>
      </div>
    `;

    const ruFound = await scanPageForQrEnrollment(document);
    expect(ruFound?.tier).toBe('manual-text');
    if (ruFound && ruFound.tier !== 'cors-screenshot') {
      expect(ruFound.draft.secretBase32).toBe('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP');
      expect(ruFound.draft.allowedDomains).toContain('pypi.org');
    }

    document.body.innerHTML = `
      <div class="totp-provision">
        <p><strong>No QR scanner?</strong> Enter this code into your TOTP application: <code>GEZDGNBVGY3TQOJQGEZDGNBV</code></p>
      </div>
    `;

    const enFound = await scanPageForQrEnrollment(document);
    expect(enFound?.tier).toBe('manual-text');
    if (enFound && enFound.tier !== 'cors-screenshot') {
      expect(enFound.draft.secretBase32).toBe('GEZDGNBVGY3TQOJQGEZDGNBV');
    }
  });

  it('supports large (~520px) square QRs and rejects oversized (>=800px) elements', async () => {
    const decodeSvgSpy = vi
      .spyOn(qrScanner, 'decodeQrFromSvgElement')
      .mockRejectedValue(new Error('CSP blocked WASM'));

    document.body.innerHTML = `
      <div class="totp-provision">
        <p>Отсканируйте QR-код с помощью приложения аутентификации</p>
        <svg id="large-qr"></svg>
        <svg id="huge-banner"></svg>
      </div>
    `;

    const largeSvg = document.getElementById('large-qr') as unknown as SVGSVGElement;
    largeSvg.getBoundingClientRect = () =>
      ({ left: 20, top: 20, right: 540, bottom: 540, width: 520, height: 520 }) as DOMRect;

    const hugeSvg = document.getElementById('huge-banner') as unknown as SVGSVGElement;
    hugeSvg.getBoundingClientRect = () =>
      ({ left: 0, top: 0, right: 900, bottom: 900, width: 900, height: 900 }) as DOMRect;

    const foundLarge = await scanPageForQrEnrollment(document, { allowCorsScreenshot: true });
    expect(foundLarge?.tier).toBe('cors-screenshot');
    expect(foundLarge?.sourceElement).toBe(largeSvg);

    largeSvg.remove();
    const foundHuge = await scanPageForQrEnrollment(document, { allowCorsScreenshot: true });
    expect(foundHuge).toBeNull();

    decodeSvgSpy.mockRestore();
  });

  it('bails out on normal pages without scanning span/div/p or calling getComputedStyle', async () => {
    const styleSpy = vi.spyOn(window, 'getComputedStyle');
    const qsaSpy = vi.spyOn(document.body, 'querySelectorAll');
    const decodeImgSpy = vi.spyOn(qrScanner, 'decodeQrFromImageSource');
    const decodeSvgSpy = vi.spyOn(qrScanner, 'decodeQrFromSvgElement');

    document.body.innerHTML = `
      <main>
        <h1>User Dashboard</h1>
        <p>Welcome back, here is your recent activity feed.</p>
        <div><span>Item 1 with enough characters to pass length check</span></div>
        <div><span>Another normal paragraph without any cues</span></div>
      </main>
    `;

    const res = await scanPageForQrEnrollment(document);
    expect(res).toBeNull();
    expect(styleSpy).not.toHaveBeenCalled();
    expect(qsaSpy).not.toHaveBeenCalledWith('span, div, p');
    expect(decodeImgSpy).not.toHaveBeenCalled();
    expect(decodeSvgSpy).not.toHaveBeenCalled();

    styleSpy.mockRestore();
    qsaSpy.mockRestore();
    decodeImgSpy.mockRestore();
    decodeSvgSpy.mockRestore();
  });

  it('falls back to cors-screenshot for same-origin <img> when WASM decode throws', async () => {
    const decodeImgSpy = vi
      .spyOn(qrScanner, 'decodeQrFromImageSource')
      .mockRejectedValue(new Error('CSP blocked WASM'));
    const decodeRasterSpy = vi
      .spyOn(qrScanner, 'decodeQrFromImgElement')
      .mockRejectedValue(new Error('CSP blocked WASM'));

    document.body.innerHTML = `
      <div class="twofa-setup">
        <p>Scan this QR code for 2FA setup</p>
        <img id="same-origin-qr" src="https://github.com/2fa/qr.png" />
      </div>
    `;
    const img = document.getElementById('same-origin-qr') as HTMLImageElement;
    Object.defineProperty(img, 'complete', { value: true, configurable: true });
    Object.defineProperty(img, 'naturalWidth', { value: 220, configurable: true });
    img.getBoundingClientRect = () =>
      ({ left: 20, top: 20, right: 240, bottom: 240, width: 220, height: 220 }) as DOMRect;

    const res = await scanPageForQrEnrollment(document, { allowCorsScreenshot: true });
    expect(decodeImgSpy).toHaveBeenCalledTimes(1);
    expect(decodeRasterSpy).toHaveBeenCalledTimes(1);
    expect(res?.tier).toBe('cors-screenshot');
    expect(res?.sourceElement).toBe(img);

    decodeImgSpy.mockRestore();
    decodeRasterSpy.mockRestore();
  });
});
