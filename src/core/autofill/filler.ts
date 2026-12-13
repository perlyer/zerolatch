import type { DetectedOtpTarget } from './detector';

function assertFillableInput(input: HTMLInputElement): void {
  if (!input.isConnected) {
    throw new Error('Cannot fill OTP input: target element is disconnected from the DOM.');
  }
  if (input.disabled) {
    throw new Error('Cannot fill OTP input: target element is disabled.');
  }
  if (input.readOnly) {
    throw new Error('Cannot fill OTP input: target element is read-only.');
  }
}

function setNativeInputValue(input: HTMLInputElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  if (descriptor?.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
}

function resetReactValueTracker(input: HTMLInputElement): void {
  (input as unknown as { _valueTracker?: { setValue: (v: string) => void } })._valueTracker?.setValue(
    '',
  );
}

function dispatchValueEvents(input: HTMLInputElement, data: string): void {
  if (typeof InputEvent !== 'undefined') {
    input.dispatchEvent(
      new InputEvent('input', {
        bubbles: true,
        cancelable: true,
        inputType: 'insertText',
        data,
      }),
    );
  } else {
    input.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
  }
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

function fillSingleInput(input: HTMLInputElement, code: string): void {
  assertFillableInput(input);
  input.focus();
  setNativeInputValue(input, code);
  resetReactValueTracker(input);
  dispatchValueEvents(input, code);
}

function createSyntheticPasteEvent(code: string): Event | null {
  if (typeof ClipboardEvent === 'undefined') return null;
  try {
    const dt = typeof DataTransfer !== 'undefined' ? new DataTransfer() : undefined;
    if (dt) {
      dt.setData('text/plain', code);
      return new ClipboardEvent('paste', {
        bubbles: true,
        cancelable: true,
        clipboardData: dt,
      });
    }
    const ev = new ClipboardEvent('paste', { bubbles: true, cancelable: true });
    Object.defineProperty(ev, 'clipboardData', {
      value: {
        getData: (type: string) => (type === 'text/plain' || type === 'text' ? code : ''),
      },
    });
    return ev;
  } catch {
    return null;
  }
}

async function fillSegmentedInputs(inputs: HTMLInputElement[], code: string): Promise<void> {
  if (inputs.length === 0) return;
  for (const input of inputs) {
    assertFillableInput(input);
  }

  const first = inputs[0]!;
  const initialValues = inputs.map((el) => el.value);
  first.focus();

  const pasteEvent = createSyntheticPasteEvent(code);
  if (pasteEvent) {
    first.dispatchEvent(pasteEvent);
  }

  // Wait ~30ms so framework paste handlers (microtask/rAF/setTimeout(0)) can populate cells
  await new Promise<void>((resolve) => setTimeout(resolve, 30));

  const alreadyFilled = inputs.every((el, idx) => el.value === (code[idx] ?? ''));
  if (alreadyFilled) return;

  const anyValueChanged = inputs.some((el, idx) => el.value !== initialValues[idx]);
  if (pasteEvent?.defaultPrevented && anyValueChanged) return;

  for (let i = 0; i < inputs.length; i++) {
    const cell = inputs[i]!;
    const ch = code[i] ?? '';
    if (!ch) break;
    assertFillableInput(cell);
    cell.focus();
    setNativeInputValue(cell, ch);
    resetReactValueTracker(cell);
    dispatchValueEvents(cell, ch);
  }
}

export async function fillOtpTarget(target: DetectedOtpTarget, code: string): Promise<void> {
  const cleanCode = code.replace(/\s+/g, '');
  if (target.kind === 'single') {
    fillSingleInput(target.input, cleanCode);
    return;
  }
  await fillSegmentedInputs(target.inputs, cleanCode);
}
