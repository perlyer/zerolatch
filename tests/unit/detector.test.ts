// @vitest-environment happy-dom
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { detectOtpTargets } from '../../src/core/autofill/detector';

describe('2FA DOM Detector', () => {
  beforeEach(() => {
    document.body.innerHTML = '';
  });

  it('prioritizes autocomplete="one-time-code" via getAttribute even when maxlength > 8', () => {
    document.body.innerHTML = `
      <form>
        <input id="code" type="text" autocomplete="one-time-code" maxlength="16" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.kind).toBe('single');
    expect(targets[0]?.score).toBe(100);
  });

  it('detects a segmented 6-cell OTP grid', () => {
    document.body.innerHTML = `
      <form>
        <p>Enter 6-digit verification code</p>
        <div class="otp-grid">
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
        </div>
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.kind).toBe('segmented');
    if (targets[0]?.kind === 'segmented') {
      expect(targets[0].inputs).toHaveLength(6);
      expect(targets[0].score).toBe(90);
    }
  });

  it('allows combined "Authenticator or backup code" fields while rejecting recovery-only fields', () => {
    document.body.innerHTML = `
      <form id="f1">
        <label for="combined">Authenticator or backup code</label>
        <input id="combined" type="text" name="otp" />
      </form>
      <form id="f2">
        <label for="recoveryOnly">Enter your emergency recovery code</label>
        <input id="recoveryOnly" type="text" name="recovery_code" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    if (targets[0]?.kind === 'single') {
      expect(targets[0].input.id).toBe('combined');
    }
  });

  it('excludes postcode, zip, coupon, and phone inputs', () => {
    document.body.innerHTML = `
      <form>
        <input name="postcode" placeholder="Verification postcode" />
        <input name="zip" aria-label="Security zip" />
        <input name="coupon_code" placeholder="Promo code" />
        <input name="phone_number" placeholder="Phone verification" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(0);
  });

  it('traverses open ShadowRoot trees (LitElement/Authentik-style SSO) and detects Russian markers', () => {
    const host = document.createElement('ak-stage-authenticator');
    const shadow = host.attachShadow({ mode: 'open' });
    shadow.innerHTML = `
      <form>
        <label for="totp-field">Введите код подтверждения</label>
        <input id="totp-field" type="text" inputmode="numeric" maxlength="6" />
      </form>
    `;
    document.body.appendChild(host);

    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.kind).toBe('single');
    if (targets[0]?.kind === 'single') {
      expect(targets[0].input.id).toBe('totp-field');
    }
  });

  it('detects Russian segmented 6-box 2FA screen even without maxlength="1" and with backup code link', () => {
    document.body.innerHTML = `
      <form>
        <p>у вас включена двухфакторная аутентификация, пожалуйста, введите код из приложения для входа в аккаунт</p>
        <div class="code-boxes">
          <input type="text" />
          <input type="text" />
          <input type="text" />
          <input type="text" />
          <input type="text" />
          <input type="text" />
        </div>
        <button type="button">воспользоваться резервным кодом</button>
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.kind).toBe('segmented');
    if (targets[0]?.kind === 'segmented') {
      expect(targets[0].inputs).toHaveLength(6);
    }
  });

  it('allows single Russian app-code input near "резервным кодом" while rejecting pure Russian recovery forms', () => {
    document.body.innerHTML = `
      <form id="app2fa">
        <p>у вас включена двухфакторная аутентификация, введите код из приложения</p>
        <input id="appInput" type="text" inputmode="numeric" />
        <a href="#backup">воспользоваться резервным кодом</a>
      </form>
      <form id="pureRecovery">
        <label for="recInput">Введите резервный код восстановления</label>
        <input id="recInput" type="text" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    if (targets[0]?.kind === 'single') {
      expect(targets[0].input.id).toBe('appInput');
    }
  });

  it('detects 6-box modal without <form> or role="dialog" when prompt lives in ancestor div', () => {
    document.body.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal-card">
          <div class="modal-header"><span>1 / 2</span></div>
          <div class="modal-body">
            <h3>Verify with authenticator app</h3>
            <p>Input the 6-digit code generated by your app.</p>
            <div class="otp-row">
              <input type="text" inputmode="numeric" />
              <input type="text" inputmode="numeric" />
              <input type="text" inputmode="numeric" />
              <input type="text" inputmode="numeric" />
              <input type="text" inputmode="numeric" />
              <input type="text" inputmode="numeric" />
            </div>
            <div><a href="#">Unable to verify?</a></div>
          </div>
        </div>
      </div>
    `;

    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.kind).toBe('segmented');
  });

  it('rejects inputs inside hidden modal/tab ancestors while keeping opacity:0 OTP overlays valid', () => {
    document.body.innerHTML = `
      <div style="display: none">
        <input id="hidden-tab-otp" type="text" autocomplete="one-time-code" />
      </div>
      <div style="visibility: hidden">
        <input id="hidden-vis-otp" type="text" autocomplete="one-time-code" />
      </div>
      <div>
        <input id="overlay-otp" type="text" autocomplete="one-time-code" style="opacity: 0" />
      </div>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    if (targets[0]?.kind === 'single') {
      expect(targets[0].input.id).toBe('overlay-otp');
    }
  });

  it('groups multi-row crypto modals (Email + Authenticator = 12 inputs in one form) and 4-level wrappers separately, preferring authenticator', () => {
    document.body.innerHTML = `
      <form>
        <div class="email-section">
          <p>Email verification code</p>
          <div class="email-grid">
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
          </div>
        </div>
        <div class="totp-section">
          <p>Google Authenticator code</p>
          <div class="totp-grid">
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
            <div class="mui-w1"><div class="mui-w2"><div class="mui-w3"><input maxlength="1" inputmode="numeric" /></div></div></div>
          </div>
        </div>
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(2);
    expect(targets[0]?.kind).toBe('segmented');
    expect(targets[0]?.contextText.toLowerCase()).toContain('authenticator');
  });

  it('supports masked type="password" segmented grids only when narrow/uniform with OTP markers', () => {
    document.body.innerHTML = `
      <form id="masked-otp">
        <p>Enter 6-digit authenticator code</p>
        <div class="grid">
          <input type="password" maxlength="1" />
          <input type="password" maxlength="1" />
          <input type="password" maxlength="1" />
          <input type="password" maxlength="1" />
          <input type="password" maxlength="1" />
          <input type="password" maxlength="1" />
        </div>
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.kind).toBe('segmented');

    // Wide password inputs without narrow geometry must not group
    const inputs = Array.from(document.querySelectorAll('input'));
    for (const inp of inputs) {
      inp.getBoundingClientRect = () => ({ width: 200, height: 40 }) as DOMRect;
    }
    expect(detectOtpTargets(document)).toHaveLength(0);
  });

  it('requires narrow geometry or OTP cell attributes in genericGroupsByParent', () => {
    document.body.innerHTML = `
      <form>
        <p>Enter verification code</p>
        <div class="wide-non-otp">
          <input type="text" />
          <input type="text" />
          <input type="text" />
          <input type="text" />
        </div>
      </form>
    `;
    for (const inp of Array.from(document.querySelectorAll('input'))) {
      inp.getBoundingClientRect = () => ({ width: 220, height: 36 }) as DOMRect;
    }
    expect(detectOtpTargets(document)).toHaveLength(0);

    // Narrow cells (<= 80) pass
    for (const inp of Array.from(document.querySelectorAll('input'))) {
      inp.getBoundingClientRect = () => ({ width: 48, height: 48 }) as DOMRect;
    }
    expect(detectOtpTargets(document)).toHaveLength(1);
  });

  it('uses word-boundary regex for otp/mfa/2fa and rejects payment/CVV/DOB fields while keeping Adobe valid', () => {
    document.body.innerHTML = `
      <form>
        <input id="footprint" type="text" />
        <input id="rootpath" type="text" />
        <input id="slotpicker" type="text" />
        <input id="card_cvv" placeholder="Security code" maxlength="3" />
        <input id="amex_csc" placeholder="Security code" maxlength="4" />
        <input id="dob" placeholder="Security code" />
        <input id="billing_code" placeholder="Billing security code" />
        <input id="adobe_otp" type="text" inputmode="numeric" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    if (targets[0]?.kind === 'single') {
      expect(targets[0].input.id).toBe('adobe_otp');
    }
  });

  it('allows phone/mobile/email in label prose when explicit authenticator markers exist, and detects new i18n markers', () => {
    document.body.innerHTML = `
      <form id="auth-form">
        <label for="auth_app">Enter 2FA code from your authenticator or mobile phone</label>
        <input id="auth_app" type="tel" />
        <input id="steam_code" placeholder="Steam Guard code" type="text" />
        <input id="de_code" placeholder="Bestätigungscode" type="text" />
        <input id="zh_code" placeholder="验证码" type="text" />
      </form>
      <form id="sms-form">
        <label for="sms_only">Enter verification code sent to your phone</label>
        <input id="sms_only" type="text" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    const ids = targets.map((t) => (t.kind === 'single' ? t.input.id : 'segmented'));
    expect(ids).toContain('auth_app');
    expect(ids).toContain('steam_code');
    expect(ids).toContain('de_code');
    expect(ids).toContain('zh_code');
    expect(ids).not.toContain('sms_only');
    // Explicit authenticator target ordered first
    expect(ids[0]).toBe('auth_app');
  });

  it('prefers explicit authenticator target over SMS autocomplete="one-time-code"', () => {
    document.body.innerHTML = `
      <form id="sms-form">
        <label for="sms-otp">SMS verification code</label>
        <input id="sms-otp" type="text" autocomplete="one-time-code" />
      </form>
      <form id="totp-form">
        <label for="totp-otp">Authenticator app code</label>
        <input id="totp-otp" type="text" inputmode="numeric" />
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(2);
    if (targets[0]?.kind === 'single' && targets[1]?.kind === 'single') {
      expect(targets[0].input.id).toBe('totp-otp');
      expect(targets[1].input.id).toBe('sms-otp');
    }
  });

  it('rejects autocomplete="current-password"/"new-password" and password fields inside 2FA-mentioned forms', () => {
    document.body.innerHTML = `
      <form>
        <p>Two-factor authentication is enabled on your account</p>
        <input id="login-pw" type="password" name="password" autocomplete="current-password" maxlength="8" />
        <input id="new-pw" type="password" autocomplete="new-password" inputmode="numeric" />
      </form>
    `;
    expect(detectOtpTargets(document)).toHaveLength(0);
  });

  it('prefers nearest [role="dialog"] over an outer wrapper <form> for context text', () => {
    document.body.innerHTML = `
      <form id="outer-aspnet-form">
        <p>Welcome to the portal dashboard</p>
        <div role="dialog">
          <h2>Authenticator verification</h2>
          <input id="modal-otp" type="text" inputmode="numeric" maxlength="6" />
        </div>
      </form>
    `;
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    expect(targets[0]?.contextText).toContain('Authenticator verification');
    expect(targets[0]?.contextText).not.toContain('portal dashboard');
  });

  it('skips getComputedStyle when no eligible OTP input types exist and caches ancestor styles per pass', () => {
    const styleSpy = vi.spyOn(window, 'getComputedStyle');

    document.body.innerHTML = `
      <form>
        <input type="checkbox" name="remember" />
        <input type="email" name="email" />
        <input type="hidden" name="csrf" value="abc" />
        <input type="submit" value="Continue" />
      </form>
    `;
    expect(detectOtpTargets(document)).toHaveLength(0);
    expect(styleSpy).not.toHaveBeenCalled();

    // Shared wrapper hierarchy across 6 segmented inputs should not re-query ancestors per input
    document.body.innerHTML = `
      <div id="wrap-outer">
        <div id="wrap-inner">
          <form>
            <p>Enter 6-digit authenticator code</p>
            <div class="grid">
              <input maxlength="1" inputmode="numeric" />
              <input maxlength="1" inputmode="numeric" />
              <input maxlength="1" inputmode="numeric" />
              <input maxlength="1" inputmode="numeric" />
              <input maxlength="1" inputmode="numeric" />
              <input maxlength="1" inputmode="numeric" />
            </div>
          </form>
        </div>
      </div>
    `;
    styleSpy.mockClear();
    const targets = detectOtpTargets(document);
    expect(targets).toHaveLength(1);
    const queriedEls = styleSpy.mock.calls.map((call) => call[0]);
    expect(new Set(queriedEls).size).toBe(queriedEls.length);

    styleSpy.mockRestore();
  });
});
