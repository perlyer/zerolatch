// @vitest-environment happy-dom
import { describe, expect, it, vi } from 'vitest';
import {
  detectPageColorScheme,
  detectPageTheme,
  parseOklchLightness,
  parseRgbLuminance,
} from '../../src/core/autofill/pageTheme';

describe('pageTheme', () => {
  it('parses opaque rgb/rgba luminance and ignores transparent colors', () => {
    expect(parseRgbLuminance('rgba(0, 0, 0, 0)')).toBeNull();
    expect(parseRgbLuminance('transparent')).toBeNull();
    expect(parseRgbLuminance('rgb(9, 10, 13)')).toBeLessThan(0.1);
    expect(parseRgbLuminance('rgb(255, 255, 255)')).toBeCloseTo(1, 3);
  });

  it('detects dark background on host page body', () => {
    document.body.style.backgroundColor = 'rgb(13, 17, 23)';
    expect(detectPageColorScheme(document)).toBe('dark');
    document.body.style.backgroundColor = '';
  });

  it('detects light background on host page body', () => {
    document.body.style.backgroundColor = 'rgb(246, 247, 249)';
    expect(detectPageColorScheme(document)).toBe('light');
    document.body.style.backgroundColor = '';
  });

  it('falls back to explicit CSS color-scheme when background is transparent', () => {
    document.body.style.backgroundColor = 'transparent';
    document.documentElement.style.backgroundColor = 'transparent';
    document.documentElement.style.colorScheme = 'dark';
    expect(detectPageColorScheme(document)).toBe('dark');

    document.documentElement.style.colorScheme = 'light';
    expect(detectPageColorScheme(document)).toBe('light');

    document.body.style.backgroundColor = '';
    document.documentElement.style.backgroundColor = '';
    document.documentElement.style.colorScheme = '';
  });

  it('walks anchorEl ancestors first for SPA root theming and parses oklch()', () => {
    expect(parseOklchLightness('oklch(0.2 0.02 250)')).toBeCloseTo(0.2, 3);
    expect(parseOklchLightness('oklch(85% 0.01 90 / 0.9)')).toBeCloseTo(0.85, 3);
    expect(parseOklchLightness('oklch(0.2 0.02 250 / 0)')).toBeNull();

    document.body.style.backgroundColor = 'rgb(255, 255, 255)';
    document.body.innerHTML = `
      <div id="app" style="background-color: rgb(13, 17, 23)">
        <div class="card"><input id="otp" /></div>
      </div>
    `;
    const input = document.getElementById('otp');
    expect(detectPageTheme(document, input)).toBe('dark');

    const app = document.getElementById('app')!;
    const origGetComputedStyle = window.getComputedStyle.bind(window);
    const spy = vi.spyOn(window, 'getComputedStyle').mockImplementation((el: Element) => {
      if (el === app) {
        return { backgroundColor: 'oklch(0.21 0.03 260)', colorScheme: '' } as CSSStyleDeclaration;
      }
      return origGetComputedStyle(el);
    });
    expect(detectPageTheme(document, input)).toBe('dark');

    spy.mockImplementation((el: Element) => {
      if (el === app) {
        return { backgroundColor: 'oklch(0.92 0.01 90)', colorScheme: '' } as CSSStyleDeclaration;
      }
      return origGetComputedStyle(el);
    });
    expect(detectPageTheme(document, input)).toBe('light');

    spy.mockRestore();
    document.body.innerHTML = '';
    document.body.style.backgroundColor = '';
  });

  it('parses whitespace-padded rgb/rgba percentage alpha and caches getComputedStyle per element', () => {
    expect(parseRgbLuminance('  rgba(12, 16, 22, 85%)  ')).toBeLessThan(0.1);
    expect(parseRgbLuminance('rgb(255 255 255 / 10%)')).toBeNull();

    document.body.style.backgroundColor = 'transparent';
    document.documentElement.style.backgroundColor = 'transparent';
    document.documentElement.style.colorScheme = 'dark';

    const styleSpy = vi.spyOn(window, 'getComputedStyle');
    expect(detectPageTheme(document)).toBe('dark');
    const queried = styleSpy.mock.calls.map((c) => c[0]);
    expect(new Set(queried).size).toBe(queried.length);

    styleSpy.mockRestore();
    document.body.style.backgroundColor = '';
    document.documentElement.style.backgroundColor = '';
    document.documentElement.style.colorScheme = '';
  });
});
