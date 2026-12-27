import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { clearTotpKeyCache, generateHotp, generateTotp } from '../../src/core/otp/totp';
import type { OtpEntry } from '../../src/core/types';

type ClockListener = () => void;

const listeners = new Set<ClockListener>();
let currentSec = Math.floor(Date.now() / 1000);
let timerId: number | undefined;

function scheduleNextBoundaryTick(): void {
  if (timerId !== undefined || listeners.size === 0 || typeof window === 'undefined') return;
  const now = Date.now();
  const msUntilNextSec = 1000 - (now % 1000);
  timerId = window.setTimeout(() => {
    timerId = undefined;
    const nextSec = Math.floor(Date.now() / 1000);
    if (nextSec !== currentSec) {
      currentSec = nextSec;
      for (const listener of listeners) {
        listener();
      }
    }
    if (listeners.size > 0) {
      scheduleNextBoundaryTick();
    }
  }, msUntilNextSec + 10);
}

function subscribeClock(listener: ClockListener): () => void {
  if (listeners.size === 0) {
    currentSec = Math.floor(Date.now() / 1000);
  }
  listeners.add(listener);
  scheduleNextBoundaryTick();

  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timerId !== undefined && typeof window !== 'undefined') {
      window.clearTimeout(timerId);
      timerId = undefined;
    }
  };
}

function getClockSnapshot(): number {
  return currentSec;
}

/**
 * Subscribes to 1-second wall-clock boundary ticks without polling at 250ms.
 * When `enabled` is false, subscribes to a static snapshot so no timers run.
 */
export function useClockSecond(enabled: boolean): number {
  return useSyncExternalStore(
    enabled ? subscribeClock : subscribeNoop,
    enabled ? getClockSnapshot : getStaticSnapshot,
  );
}

function subscribeNoop(): () => void {
  return () => {};
}

function getStaticSnapshot(): number {
  return 0;
}

interface CachedEntryCodes {
  signature: string;
  baseSignature: string;
  windowIndex: number;
  code: string;
  nextCode: string;
}

interface OtpCodesState {
  codesById: Record<string, string>;
  nextCodesById: Record<string, string>;
}

function getBaseSignature(entry: OtpEntry): string {
  const safePeriod = entry.period > 0 ? entry.period : 30;
  return entry.kind === 'hotp'
    ? `hotp:${entry.secretBase32}:${entry.counter ?? 0}:${entry.algorithm}:${entry.digits}`
    : `${entry.kind}:${entry.secretBase32}:${entry.algorithm}:${entry.digits}:${safePeriod}`;
}

function getWindowIndexForSecond(entry: OtpEntry, sec: number): number {
  if (entry.kind === 'hotp') return 0;
  const safePeriod = entry.period > 0 ? entry.period : 30;
  return Math.floor(sec / safePeriod);
}

/**
 * Computes OTP codes only when an entry is added/changed or its TOTP period window flips.
 * Avoids redundant WebCrypto calls and React state updates on intermediate 1-second ticks.
 */
export function useOtpCodes(entries: readonly OtpEntry[], enabled: boolean): OtpCodesState {
  const [state, setState] = useState<OtpCodesState>({ codesById: {}, nextCodesById: {} });
  const cacheRef = useRef<Map<string, CachedEntryCodes>>(new Map());
  const generationRef = useRef(0);
  const entriesRef = useRef(entries);
  entriesRef.current = entries;

  useEffect(() => {
    if (!enabled) {
      cacheRef.current.clear();
      clearTotpKeyCache();
      setState((prev) =>
        Object.keys(prev.codesById).length === 0 ? prev : { codesById: {}, nextCodesById: {} },
      );
      return;
    }

    let unmounted = false;

    const syncCodesForSecond = (sec: number) => {
      const activeList = entriesRef.current;
      const cache = cacheRef.current;
      const activeIds = new Set(activeList.map((e) => e.id));

      let pruned = false;
      for (const cachedId of cache.keys()) {
        if (!activeIds.has(cachedId)) {
          cache.delete(cachedId);
          pruned = true;
        }
      }

      const dirtyEntries: Array<{
        entry: OtpEntry;
        baseSignature: string;
        windowIndex: number;
        signature: string;
        promotedCode: string | null;
      }> = [];

      for (const entry of activeList) {
        const baseSignature = getBaseSignature(entry);
        const windowIndex = getWindowIndexForSecond(entry, sec);
        const signature = `${baseSignature}:${windowIndex}`;
        const prev = cache.get(entry.id);
        if (prev && prev.signature === signature) {
          continue;
        }
        const canPromoteNext =
          entry.kind !== 'hotp' &&
          prev !== undefined &&
          prev.baseSignature === baseSignature &&
          prev.windowIndex + 1 === windowIndex &&
          prev.nextCode.length > 0;

        dirtyEntries.push({
          entry,
          baseSignature,
          windowIndex,
          signature,
          promotedCode: canPromoteNext ? prev.nextCode : null,
        });
      }

      if (dirtyEntries.length === 0) {
        if (pruned) {
          const nextCodes: Record<string, string> = {};
          const nextFutureCodes: Record<string, string> = {};
          for (const entry of activeList) {
            const cached = cache.get(entry.id);
            if (cached) {
              nextCodes[entry.id] = cached.code;
              nextFutureCodes[entry.id] = cached.nextCode;
            }
          }
          setState({ codesById: nextCodes, nextCodesById: nextFutureCodes });
        }
        return;
      }

      const gen = ++generationRef.current;
      const unixMs = sec * 1000;

      void Promise.all(
        dirtyEntries.map(async (item) => {
          const { entry, baseSignature, windowIndex, signature, promotedCode } = item;
          try {
            if (entry.kind === 'hotp') {
              const code = await generateHotp(entry.secretBase32, entry.counter ?? 0, {
                algorithm: entry.algorithm,
                digits: entry.digits,
                kind: 'hotp',
              });
              return { id: entry.id, baseSignature, windowIndex, signature, code, nextCode: code };
            }

            const safePeriod = entry.period > 0 ? entry.period : 30;
            const opts = {
              algorithm: entry.algorithm,
              digits: entry.digits,
              period: safePeriod,
              kind: entry.kind,
            };

            if (promotedCode !== null) {
              const nextCode = await generateTotp(
                entry.secretBase32,
                opts,
                unixMs + safePeriod * 1000,
              );
              return {
                id: entry.id,
                baseSignature,
                windowIndex,
                signature,
                code: promotedCode,
                nextCode,
              };
            }

            const [code, nextCode] = await Promise.all([
              generateTotp(entry.secretBase32, opts, unixMs),
              generateTotp(entry.secretBase32, opts, unixMs + safePeriod * 1000),
            ]);
            return { id: entry.id, baseSignature, windowIndex, signature, code, nextCode };
          } catch {
            return null;
          }
        }),
      ).then((results) => {
        if (unmounted || gen !== generationRef.current) return;

        for (const res of results) {
          if (res) {
            cache.set(res.id, {
              signature: res.signature,
              baseSignature: res.baseSignature,
              windowIndex: res.windowIndex,
              code: res.code,
              nextCode: res.nextCode,
            });
          }
        }

        const codesById: Record<string, string> = {};
        const nextCodesById: Record<string, string> = {};
        for (const entry of entriesRef.current) {
          const cached = cache.get(entry.id);
          if (cached) {
            codesById[entry.id] = cached.code;
            nextCodesById[entry.id] = cached.nextCode;
          }
        }
        setState({ codesById, nextCodesById });
      });
    };

    syncCodesForSecond(Math.floor(Date.now() / 1000));
    const unsubscribe = subscribeClock(() => {
      syncCodesForSecond(currentSec);
    });

    return () => {
      unmounted = true;
      unsubscribe();
    };
  }, [entries, enabled]);

  return state;
}
