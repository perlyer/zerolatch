import { createRoot, type Root } from 'react-dom/client';
import { BRAND } from '../../src/config/brand';
import { type DetectedOtpTarget, detectOtpTargets } from '../../src/core/autofill/detector';
import { fillOtpTarget } from '../../src/core/autofill/filler';
import { attachLoginCorrelator } from '../../src/core/autofill/loginCorrelator';
import { detectPageTheme } from '../../src/core/autofill/pageTheme';
import {
  extractManualBase32Fallback,
  scanPageForQrEnrollment,
} from '../../src/core/autofill/qrEnrollment';
import type {
  BgToContentMessage,
  CapturedQrPreviewResponse,
  ContentToBgMessage,
  DomainCandidatesResponse,
  EnrollQrEntryResponse,
  RequestedOtpCodeResponse,
} from '../../src/core/messaging/protocol';
import type { AutofillCandidate, LanguagePreference, OtpEntryDraft } from '../../src/core/types';
import { AutofillWidget } from './AutofillWidget';
import { QrEnrollmentToast } from './QrEnrollmentToast';
import { ShadowPortalProvider } from './ShadowPortalContext';
import './style.css';

interface BgResponse<T> {
  ok: boolean;
  data?: T;
  error?: string;
}

async function sendToBackground<T>(msg: ContentToBgMessage): Promise<T> {
  const resp = (await chrome.runtime.sendMessage(msg)) as BgResponse<T>;
  if (!resp || !resp.ok || resp.data === undefined) {
    throw new Error(resp?.error || 'Background communication failed');
  }
  return resp.data;
}

function getTargetAnchorEl(target: DetectedOtpTarget): HTMLInputElement {
  return target.kind === 'single' ? target.input : target.inputs[0]!;
}

function isElementInTarget(el: Element, target: DetectedOtpTarget): boolean {
  return target.kind === 'single'
    ? target.input === el
    : target.inputs.includes(el as HTMLInputElement);
}

function isSameTarget(a: DetectedOtpTarget, b: DetectedOtpTarget): boolean {
  return getTargetAnchorEl(a) === getTargetAnchorEl(b);
}

interface OverlayState {
  autofill?: {
    target: DetectedOtpTarget;
    anchorEl: HTMLInputElement;
    locked: boolean;
    etldPlusOne: string | null;
    isOriginApproved: boolean;
    candidates: AutofillCandidate[];
    language?: LanguagePreference;
    anchorRect: { top: number; left: number; width: number; height: number } | null;
  };
  qrToast?: {
    draft: OtpEntryDraft;
    isDuplicate: boolean;
    existingEntryId?: string;
    existingIssuer?: string;
    existingAccountName?: string;
    spaces: Array<{ id: string; label: string; colorTag: string }>;
    vaultLocked: boolean;
    language?: LanguagePreference;
  };
}

function OverlayApp({
  state,
  portalContainer,
  onTargetFilled,
  onClearAutofill,
  onClearQr,
}: {
  state: OverlayState;
  portalContainer: HTMLElement;
  onTargetFilled: (target: DetectedOtpTarget) => void;
  onClearAutofill: () => void;
  onClearQr: () => void;
}) {
  const handleSelectCandidate = async (candidate: AutofillCandidate) => {
    if (!state.autofill) throw new Error('No active target');
    const target = state.autofill.target;
    const otp = await sendToBackground<RequestedOtpCodeResponse>({
      type: 'REQUEST_OTP_CODE',
      entryId: candidate.id,
    });
    if (otp.waitMs > 0) {
      await new Promise((r) => setTimeout(r, Math.min(otp.waitMs + 40, 2100)));
    }
    await fillOtpTarget(target, otp.code);
    onTargetFilled(target);
    return { code: otp.code, isNextWindow: otp.isNextWindow, waitMs: otp.waitMs };
  };

  const handleApproveOrigin = async () => {
    await sendToBackground({ type: 'OPEN_APPROVE_ORIGIN_TAB' });
  };

  const handleSaveAndVerify = async (editedDraft: OtpEntryDraft, spaceId: string) => {
    const enrolled = await sendToBackground<EnrollQrEntryResponse>({
      type: 'ENROLL_QR_ENTRY',
      draft: editedDraft,
      spaceId,
    });
    if (!enrolled.ok || !enrolled.code) {
      throw new Error(enrolled.error || 'Failed to enroll 2FA secret');
    }
    const waitMs = enrolled.waitMs ?? 0;
    if (waitMs > 0) {
      await new Promise((r) => setTimeout(r, Math.min(waitMs + 40, 2100)));
    }
    const targets = detectOtpTargets(document);
    const primaryTarget = targets[0];
    if (primaryTarget) {
      await fillOtpTarget(primaryTarget, enrolled.code);
    }
    return { code: enrolled.code, isNextWindow: Boolean(enrolled.isNextWindow) };
  };

  if (!state.autofill && !state.qrToast) return null;

  return (
    <ShadowPortalProvider value={portalContainer}>
      {state.autofill && (
        <AutofillWidget
          locked={state.autofill.locked}
          etldPlusOne={state.autofill.etldPlusOne}
          isOriginApproved={state.autofill.isOriginApproved}
          candidates={state.autofill.candidates}
          anchorRect={state.autofill.anchorRect}
          anchorEl={state.autofill.anchorEl}
          language={state.autofill.language}
          onSelectCandidate={handleSelectCandidate}
          onApproveOrigin={handleApproveOrigin}
          onRequestUnlock={() =>
            void sendToBackground({ type: 'OPEN_UNLOCK_PROMPT' }).catch(() => undefined)
          }
          onDismiss={onClearAutofill}
        />
      )}
      {state.qrToast && (
        <QrEnrollmentToast
          key={state.qrToast.draft.secretBase32}
          draft={state.qrToast.draft}
          isDuplicate={state.qrToast.isDuplicate}
          existingEntryId={state.qrToast.existingEntryId}
          existingIssuer={state.qrToast.existingIssuer}
          existingAccountName={state.qrToast.existingAccountName}
          spaces={state.qrToast.spaces}
          vaultLocked={state.qrToast.vaultLocked}
          language={state.qrToast.language}
          onSaveAndVerify={handleSaveAndVerify}
          onRequestUnlock={() =>
            void sendToBackground({ type: 'OPEN_UNLOCK_PROMPT' }).catch(() => undefined)
          }
          onDismiss={onClearQr}
        />
      )}
    </ShadowPortalProvider>
  );
}

export default defineContentScript({
  matches: ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*'],
  registration: 'runtime',
  cssInjectionMode: 'ui',
  async main(ctx) {
    let shadowUi: Awaited<ReturnType<typeof createShadowRootUi<Root>>> | null = null;
    let currentState: OverlayState = {};
    let reactRoot: Root | null = null;
    let portalTarget: HTMLElement | null = null;
    const dismissedSecrets = new Set<string>();
    let dismissedAutofillTargets = new WeakSet<Element>();
    let lastUrl = window.location.href;
    let scanInFlight = false;
    let pendingManualScan = false;
    let focusScanSeq = 0;

    const markTargetDismissed = (target: DetectedOtpTarget) => {
      dismissedAutofillTargets.add(getTargetAnchorEl(target));
      if (target.kind === 'segmented') {
        for (const input of target.inputs) {
          dismissedAutofillTargets.add(input);
        }
      }
    };

    const isTargetDismissed = (target: DetectedOtpTarget): boolean => {
      if (dismissedAutofillTargets.has(getTargetAnchorEl(target))) return true;
      if (target.kind === 'segmented') {
        return target.inputs.some((input) => dismissedAutofillTargets.has(input));
      }
      return false;
    };

    const renderState = async (next: OverlayState) => {
      currentState = next;
      const hasContent = Boolean(next.autofill || next.qrToast);
      if (!hasContent) {
        if (shadowUi) {
          shadowUi.remove();
          shadowUi = null;
          reactRoot = null;
          portalTarget = null;
        }
        return;
      }

      if (!shadowUi) {
        shadowUi = await createShadowRootUi(ctx, {
          name: BRAND.shadowHostTag,
          position: 'overlay',
          mode: 'closed',
          isolateEvents: true,
          onMount: (container) => {
            portalTarget = container;
            const root = createRoot(container);
            reactRoot = root;
            return root;
          },
          onRemove: (root) => {
            root?.unmount();
          },
        });
        shadowUi.mount();
      }

      if (reactRoot && portalTarget) {
        const pageTheme = detectPageTheme(document, currentState.autofill?.anchorEl ?? null);
        portalTarget.classList.toggle('zl-theme-dark', pageTheme === 'dark');
        portalTarget.classList.toggle('zl-theme-light', pageTheme === 'light');
        reactRoot.render(
          <OverlayApp
            state={currentState}
            portalContainer={portalTarget}
            onTargetFilled={markTargetDismissed}
            onClearAutofill={() => {
              if (currentState.autofill) {
                markTargetDismissed(currentState.autofill.target);
              }
              void renderState({ ...currentState, autofill: undefined });
            }}
            onClearQr={() => {
              if (currentState.qrToast) {
                dismissedSecrets.add(currentState.qrToast.draft.secretBase32);
              }
              void renderState({ ...currentState, qrToast: undefined });
            }}
          />,
        );
      }
    };

    const buildAutofillState = async (
      target: DetectedOtpTarget,
      mode: 'auto' | 'manual',
    ): Promise<OverlayState['autofill']> => {
      const anchorEl = getTargetAnchorEl(target);
      const domainResp = await sendToBackground<DomainCandidatesResponse>({
        type: 'GET_DOMAIN_CANDIDATES',
        pageContextText: target.contextText,
      });

      // Render widget when manual trigger, candidates exist, or vault is locked on an approved origin
      if (
        mode === 'manual' ||
        domainResp.candidates.length > 0 ||
        (domainResp.locked && domainResp.isOriginApproved)
      ) {
        const rect = anchorEl.getBoundingClientRect();
        return {
          target,
          anchorEl,
          locked: domainResp.locked,
          etldPlusOne: domainResp.etldPlusOne,
          isOriginApproved: domainResp.isOriginApproved,
          candidates: domainResp.candidates,
          language: domainResp.language,
          anchorRect: {
            top: rect.top,
            left: rect.left,
            width: rect.width,
            height: rect.height,
          },
        };
      }
      return undefined;
    };

    const runDetection = async (mode: 'auto' | 'manual') => {
      if (scanInFlight) {
        if (mode === 'manual') pendingManualScan = true;
        return;
      }
      scanInFlight = true;
      try {
        if (lastUrl !== window.location.href) {
          lastUrl = window.location.href;
          dismissedAutofillTargets = new WeakSet<Element>();
        }
        if (mode === 'manual') {
          dismissedAutofillTargets = new WeakSet<Element>();
        }

        const targets = detectOtpTargets(document);
        const activeEl = document.activeElement;
        const primaryTarget =
          (activeEl instanceof Element
            ? targets.find((t) => isElementInTarget(activeEl, t))
            : undefined) ?? targets[0];

        const activeAutofill = currentState.autofill;
        const activeStillOpenSameTarget =
          mode === 'auto' &&
          activeAutofill &&
          activeAutofill.anchorEl.isConnected &&
          primaryTarget &&
          isSameTarget(primaryTarget, activeAutofill.target);

        let nextAutofill: OverlayState['autofill'];
        if (activeStillOpenSameTarget) {
          nextAutofill = activeAutofill;
        } else if (primaryTarget && (mode === 'manual' || !isTargetDismissed(primaryTarget))) {
          nextAutofill = await buildAutofillState(primaryTarget, mode);
        } else {
          nextAutofill = undefined;
        }

        // Render AutofillWidget immediately once GET_DOMAIN_CANDIDATES resolves
        if (nextAutofill !== activeAutofill) {
          await renderState({ ...currentState, autofill: nextAutofill });
        }

        // Run QR detection asynchronously so slow/failing QR checks never delay or hide autofill
        let nextQrToast: OverlayState['qrToast'];
        try {
          const qrCandidate = await scanPageForQrEnrollment(document, {
            allowCorsScreenshot: mode === 'manual',
          });
          if (qrCandidate) {
            let preview: CapturedQrPreviewResponse | null = null;
            if (qrCandidate.tier === 'cors-screenshot') {
              preview = await sendToBackground<CapturedQrPreviewResponse>({
                type: 'CAPTURE_QR_REGION',
                rect: qrCandidate.rect,
              });
              if (!preview?.found) {
                const manualFallback = extractManualBase32Fallback(document);
                if (manualFallback && manualFallback.tier === 'manual-text') {
                  preview = await sendToBackground<CapturedQrPreviewResponse>({
                    type: 'CHECK_QR_DRAFT_STATUS',
                    draft: manualFallback.draft,
                  });
                }
              }
            } else {
              preview = await sendToBackground<CapturedQrPreviewResponse>({
                type: 'CHECK_QR_DRAFT_STATUS',
                draft: qrCandidate.draft,
              });
            }

            if (preview?.found && preview.draft) {
              if (mode === 'manual' || !dismissedSecrets.has(preview.draft.secretBase32)) {
                nextQrToast = {
                  draft: preview.draft,
                  isDuplicate: Boolean(preview.isDuplicate),
                  existingEntryId: preview.existingEntryId,
                  existingIssuer: preview.existingIssuer,
                  existingAccountName: preview.existingAccountName,
                  spaces: preview.spaces ?? [],
                  vaultLocked: preview.error === 'VAULT_LOCKED',
                  language: preview.language,
                };
              }
            }
          }
        } catch {
          // Ignore QR scan errors so autofill remains responsive
        }

        await renderState({ ...currentState, qrToast: nextQrToast });
      } catch {
        // Ignore transient navigation/unload errors
      } finally {
        scanInFlight = false;
        if (pendingManualScan) {
          pendingManualScan = false;
          void runDetection('manual');
        }
      }
    };

    // Register message listener synchronously BEFORE any await so cold-tab scans are never missed
    const onRuntimeMessage = (rawMsg: unknown) => {
      const msg = rawMsg as BgToContentMessage;
      if (msg?.type === 'ZEROLATCH_SCAN_NOW') {
        void runDetection(msg.mode);
      }
    };
    chrome.runtime.onMessage.addListener(onRuntimeMessage);
    ctx.onInvalidated(() => {
      chrome.runtime.onMessage.removeListener(onRuntimeMessage);
    });

    const onFocusIn = (e: FocusEvent) => {
      const targetEl = e.target;
      if (!(targetEl instanceof HTMLInputElement)) return;
      if (shadowUi?.shadowHost?.contains(targetEl)) return;

      if (lastUrl !== window.location.href) {
        lastUrl = window.location.href;
        dismissedAutofillTargets = new WeakSet<Element>();
      }

      const targets = detectOtpTargets(document);
      const matchedTarget = targets.find((t) => isElementInTarget(targetEl, t));
      if (!matchedTarget) return;

      if (currentState.autofill && isSameTarget(matchedTarget, currentState.autofill.target)) {
        return;
      }

      if (isTargetDismissed(matchedTarget)) {
        return;
      }

      // Focusing another OTP target clears prior target dismissals
      dismissedAutofillTargets = new WeakSet<Element>();

      const seq = ++focusScanSeq;
      void (async () => {
        try {
          const nextAutofill = await buildAutofillState(matchedTarget, 'auto');
          if (seq !== focusScanSeq) return;
          if (!getTargetAnchorEl(matchedTarget).isConnected) return;
          await renderState({ ...currentState, autofill: nextAutofill });
        } catch {
          // Ignore transient navigation/unload errors
        }
      })();
    };
    document.addEventListener('focusin', onFocusIn);
    ctx.onInvalidated(() => {
      document.removeEventListener('focusin', onFocusIn);
    });

    const detachCorrelator = attachLoginCorrelator((normalizedIdentifier) => {
      void sendToBackground({
        type: 'RECORD_LOGIN_HINT',
        normalizedIdentifier,
      }).catch(() => undefined);
    });
    ctx.onInvalidated(detachCorrelator);

    const isZeroLatchNode = (node: Node): boolean => {
      const host = shadowUi?.shadowHost ?? null;
      if (host && (node === host || host.contains(node))) return true;
      if (node instanceof Element) {
        const tag = node.tagName.toLowerCase();
        if (tag === BRAND.shadowHostTag.toLowerCase()) return true;
        if (tag === 'style' && node.hasAttribute('wxt-shadow-root-document-styles')) return true;
      }
      return false;
    };

    // Observe SPA transitions with 300ms debounce ONLY if origin is approved
    let observer: MutationObserver | null = null;
    try {
      const approval = await sendToBackground<{ approved: boolean }>({
        type: 'CHECK_ORIGIN_APPROVAL',
      });
      if (approval.approved) {
        let debounceTimer: number | undefined;
        observer = new MutationObserver((records) => {
          const host = shadowUi?.shadowHost ?? null;
          const hasExternalMutation = records.some((record) => {
            if (host && (record.target === host || host.contains(record.target))) return false;
            const changedNodes = [
              ...Array.from(record.addedNodes),
              ...Array.from(record.removedNodes),
            ];
            return changedNodes.some((node) => !isZeroLatchNode(node));
          });
          if (!hasExternalMutation) return;

          if (debounceTimer) window.clearTimeout(debounceTimer);
          debounceTimer = window.setTimeout(() => {
            void runDetection('auto');
          }, 300);
        });
        observer.observe(document.documentElement, { childList: true, subtree: true });
        ctx.onInvalidated(() => {
          if (debounceTimer) window.clearTimeout(debounceTimer);
          observer?.disconnect();
        });
        void runDetection('auto');
      }
    } catch {
      // Ignore if check fails
    }
  },
});
