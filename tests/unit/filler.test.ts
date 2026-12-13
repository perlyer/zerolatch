// @vitest-environment happy-dom
import { describe, expect, it, vi } from 'vitest';
import { detectOtpTargets } from '../../src/core/autofill/detector';
import { fillOtpTarget } from '../../src/core/autofill/filler';

describe('2FA Input Filler', () => {
  it('fills React-style controlled single input via native value setter and InputEvent + change', async () => {
    document.body.innerHTML = `
      <form>
        <input id="react-otp" type="text" autocomplete="one-time-code" />
      </form>
    `;
    const input = document.getElementById('react-otp') as HTMLInputElement;
    const onInput = vi.fn();
    const onChange = vi.fn();
    input.addEventListener('input', onInput);
    input.addEventListener('change', onChange);

    const [target] = detectOtpTargets(document);
    expect(target).toBeDefined();

    await fillOtpTarget(target!, '123 456');
    expect(input.value).toBe('123456');
    expect(onInput).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenCalledTimes(1);
  });

  it('fills 6-cell segmented grid sequentially when paste does not auto-populate cells', async () => {
    document.body.innerHTML = `
      <form>
        <div class="grid">
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
        </div>
      </form>
    `;
    const [target] = detectOtpTargets(document);
    expect(target?.kind).toBe('segmented');

    await fillOtpTarget(target!, '654321');
    if (target?.kind === 'segmented') {
      expect(target.inputs.map((i) => i.value).join('')).toBe('654321');
    }
  });

  it('uses paste handler on first segmented cell when framework handles ClipboardEvent', async () => {
    document.body.innerHTML = `
      <form>
        <div class="grid">
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
        </div>
      </form>
    `;
    const inputs = Array.from(document.querySelectorAll('input'));
    const pasteSpy = vi.fn((e: ClipboardEvent) => {
      const text = e.clipboardData?.getData('text/plain') ?? '';
      inputs.forEach((el, idx) => {
        el.value = text[idx] ?? '';
      });
    });
    inputs[0]!.addEventListener('paste', pasteSpy as unknown as EventListener);

    const [target] = detectOtpTargets(document);
    await fillOtpTarget(target!, '987654');
    expect(pasteSpy).toHaveBeenCalledTimes(1);
    expect(inputs.map((i) => i.value).join('')).toBe('987654');
  });

  it('waits ~30ms for async paste handlers and skips fallback when defaultPrevented + value changed', async () => {
    document.body.innerHTML = `
      <form>
        <div class="grid">
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
        </div>
      </form>
    `;
    const inputs = Array.from(document.querySelectorAll('input'));
    const perCellInputSpy = vi.fn();
    inputs[1]!.addEventListener('input', perCellInputSpy);

    inputs[0]!.addEventListener('paste', (e: Event) => {
      e.preventDefault();
      // Simulate async framework update (e.g., setTimeout(0)) filling masked/partial cells
      setTimeout(() => {
        inputs[0]!.value = '•';
        inputs[1]!.value = '•';
      }, 5);
    });

    const [target] = detectOtpTargets(document);
    await fillOtpTarget(target!, '123456');
    expect(inputs[0]!.value).toBe('•');
    expect(inputs[1]!.value).toBe('•');
    expect(perCellInputSpy).not.toHaveBeenCalled();
  });

  it('resets React _valueTracker before dispatching value events', async () => {
    document.body.innerHTML = `
      <form>
        <input id="tracked-otp" type="text" autocomplete="one-time-code" />
      </form>
    `;
    const input = document.getElementById('tracked-otp') as HTMLInputElement & {
      _valueTracker?: { setValue: (v: string) => void };
    };
    const setValueSpy = vi.fn();
    input._valueTracker = { setValue: setValueSpy };

    const [target] = detectOtpTargets(document);
    await fillOtpTarget(target!, '112233');
    expect(setValueSpy).toHaveBeenCalledWith('');
  });

  it('rejects with a clear error when target input is disconnected, disabled, or readOnly', async () => {
    document.body.innerHTML = `
      <form>
        <input id="otp-a" type="text" autocomplete="one-time-code" />
      </form>
    `;
    const input = document.getElementById('otp-a') as HTMLInputElement;
    const [target] = detectOtpTargets(document);
    expect(target).toBeDefined();

    input.disabled = true;
    await expect(fillOtpTarget(target!, '123456')).rejects.toThrow(/disabled/i);

    input.disabled = false;
    input.readOnly = true;
    await expect(fillOtpTarget(target!, '123456')).rejects.toThrow(/read-only/i);

    input.readOnly = false;
    input.remove();
    await expect(fillOtpTarget(target!, '123456')).rejects.toThrow(/disconnected/i);
  });

  it('aborts sequential fallback cleanly if a segmented cell becomes disabled during async paste wait', async () => {
    document.body.innerHTML = `
      <form>
        <div class="grid">
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
          <input maxlength="1" inputmode="numeric" />
        </div>
      </form>
    `;
    const inputs = Array.from(document.querySelectorAll('input'));
    inputs[0]!.addEventListener('paste', () => {
      setTimeout(() => {
        inputs[2]!.disabled = true;
      }, 5);
    });

    const [target] = detectOtpTargets(document);
    await expect(fillOtpTarget(target!, '123456')).rejects.toThrow(/disabled/i);
  });
});
