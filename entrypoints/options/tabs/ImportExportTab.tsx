import { Camera, CheckCircle2, Download, FileUp, QrCode, Upload, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { translateError } from '../../../src/core/i18n';
import {
  detectImportFormat,
  importFromContent,
  requiresDecryptionPassword,
} from '../../../src/core/importers';
import { GoogleMigrationBatchAssembler } from '../../../src/core/importers/googleMigration';
import type { VaultSnapshotResponse } from '../../../src/core/messaging/protocol';
import {
  type DeduplicationSummary,
  previewDeduplication,
} from '../../../src/core/otp/deduplicator';
import { parseOtpAuthUri } from '../../../src/core/otp/uri';
import { decodeQrFromBlob, decodeQrFromImageSource } from '../../../src/core/qr/scanner';
import type { EncryptedVaultEnvelope, OtpEntryDraft } from '../../../src/core/types';
import { sendExtensionMessage } from '../../../src/ui/client';
import { InfoTooltip } from '../../../src/ui/components/InfoTooltip';
import { Select } from '../../../src/ui/components/Select';
import { useToast } from '../../../src/ui/components/Toast';
import { useI18n } from '../../../src/ui/useI18n';

export function ImportExportTab({
  snapshot,
  onRefresh,
}: {
  snapshot: VaultSnapshotResponse;
  onRefresh: () => Promise<void>;
}) {
  const { pushToast } = useToast();
  const { t } = useI18n(snapshot.settings.language);
  const activeSpaces = snapshot.payload.spaces.filter((s) => !s.deletedAt);
  const [targetSpaceId, setTargetSpaceId] = useState(activeSpaces[0]?.id ?? '');
  const [enrichExisting, setEnrichExisting] = useState(true);
  const [filePassword, setFilePassword] = useState('');
  const [rawText, setRawText] = useState('');
  const [pendingFileContent, setPendingFileContent] = useState<{
    text: string;
    name: string;
  } | null>(null);
  const [preview, setPreview] = useState<DeduplicationSummary | null>(null);
  const [batchProgress, setBatchProgress] = useState<{ scanned: number; total: number } | null>(
    null,
  );
  const [cameraActive, setCameraActive] = useState(false);
  const [busy, setBusy] = useState(false);

  const batchAssemblerRef = useRef(new GoogleMigrationBatchAssembler());
  const standaloneQrDraftsRef = useRef<OtpEntryDraft[]>([]);
  const videoRef = useRef<HTMLVideoElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const scanningFrameRef = useRef(false);
  const revokeTimersRef = useRef<number[]>([]);

  useEffect(() => {
    if (activeSpaces.length > 0 && !activeSpaces.some((s) => s.id === targetSpaceId)) {
      setTargetSpaceId(activeSpaces[0]!.id);
    }
  }, [activeSpaces, targetSpaceId]);

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    scanningFrameRef.current = false;
    streamRef.current?.getTracks().forEach((tr) => tr.stop());
    streamRef.current = null;
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    if (!cameraActive || !videoRef.current || !streamRef.current) return;
    videoRef.current.srcObject = streamRef.current;
    void videoRef.current.play().catch(() => undefined);
  }, [cameraActive]);

  useEffect(() => {
    const revokeTimers = revokeTimersRef.current;
    return () => {
      stopCamera();
      for (const timer of revokeTimers) {
        window.clearTimeout(timer);
      }
      revokeTimers.length = 0;
    };
  }, [stopCamera]);

  const updatePreviewFromDrafts = useCallback(
    (drafts: OtpEntryDraft[]) => {
      const nextPreview = previewDeduplication(snapshot.payload.entries, drafts);
      setPreview(nextPreview);
    },
    [snapshot.payload.entries],
  );

  const resetPreview = useCallback(() => {
    batchAssemblerRef.current.reset();
    standaloneQrDraftsRef.current = [];
    setBatchProgress(null);
    setPreview(null);
    setPendingFileContent(null);
    setFilePassword('');
    setRawText('');
  }, []);

  const handleQrStrings = useCallback(
    (values: string[]) => {
      let sawStandardOtpAuth = false;
      for (const val of values) {
        if (val.toLowerCase().startsWith('otpauth-migration://')) {
          const res = batchAssemblerRef.current.addUri(val);
          setBatchProgress({ scanned: res.scannedCount, total: res.batchSize });
        } else if (val.toLowerCase().startsWith('otpauth://')) {
          sawStandardOtpAuth = true;
          standaloneQrDraftsRef.current.push(parseOtpAuthUri(val));
        }
      }
      const combined = [
        ...batchAssemblerRef.current.getAllEntries(),
        ...standaloneQrDraftsRef.current,
      ];
      if (combined.length > 0) {
        updatePreviewFromDrafts(combined);
      }
      return {
        sawStandardOtpAuth,
        isMigrationComplete: batchAssemblerRef.current.getStatus().isComplete,
      };
    },
    [updatePreviewFromDrafts],
  );

  const handleQrStringsRef = useRef(handleQrStrings);
  handleQrStringsRef.current = handleQrStrings;

  const handleQrImageFiles = async (files: File[]) => {
    if (files.length === 0 || busy) return;
    setPendingFileContent(null);
    setBusy(true);
    try {
      for (const file of files) {
        const decoded = await decodeQrFromBlob(file);
        if (decoded.length === 0) {
          pushToast('warning', file.name);
          continue;
        }
        handleQrStrings(decoded);
      }
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const startCamera = async () => {
    stopCamera();
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      streamRef.current = stream;
      setCameraActive(true);

      scanTimerRef.current = window.setInterval(async () => {
        if (!videoRef.current || !streamRef.current) {
          stopCamera();
          return;
        }
        if (scanningFrameRef.current) return;
        scanningFrameRef.current = true;
        try {
          const found = await decodeQrFromImageSource(videoRef.current);
          if (found.length > 0) {
            const { sawStandardOtpAuth, isMigrationComplete } =
              handleQrStringsRef.current(found);
            if (sawStandardOtpAuth || isMigrationComplete) {
              stopCamera();
            }
          }
        } catch {
          // Continue scanning
        } finally {
          scanningFrameRef.current = false;
        }
      }, 400);
    } catch (err) {
      stopCamera();
      pushToast('error', translateError(t, err));
    }
  };

  const tryDecryptOrImportContent = async (
    text: string,
    filename: string,
    password: string,
  ): Promise<boolean> => {
    const format = detectImportFormat(text, filename);
    const needsPwd = requiresDecryptionPassword(text, format);
    if (needsPwd && !password) {
      setPendingFileContent({ text, name: filename });
      pushToast('warning', t.options.filePasswordPlaceholder);
      return false;
    }

    const res = await importFromContent(text, {
      format,
      filename,
      password: password || undefined,
    });
    batchAssemblerRef.current.reset();
    standaloneQrDraftsRef.current = [];
    setBatchProgress(null);
    setPendingFileContent(null);
    updatePreviewFromDrafts(res.entries);
    pushToast(
      'success',
      format === 'zerolatch-envelope'
        ? `${t.options.restoreBackupPreview}: ${res.entries.length}`
        : `${res.format}: ${res.entries.length}`,
    );
    return true;
  };

  const handleFileUpload = async (file: File | undefined) => {
    if (!file || busy) return;
    setBusy(true);
    let text = '';
    try {
      text = await file.text();
      await tryDecryptOrImportContent(text, file.name, filePassword);
    } catch (err) {
      try {
        const format = text ? detectImportFormat(text, file.name) : null;
        if (format && requiresDecryptionPassword(text, format)) {
          setPendingFileContent({ text, name: file.name });
        } else {
          setPendingFileContent(null);
        }
      } catch {
        setPendingFileContent(null);
      }
      pushToast('warning', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const retryPendingWithPassword = async () => {
    if (!pendingFileContent || busy) return;
    setBusy(true);
    try {
      await tryDecryptOrImportContent(
        pendingFileContent.text,
        pendingFileContent.name,
        filePassword,
      );
    } catch (err) {
      try {
        if (detectImportFormat(pendingFileContent.text, pendingFileContent.name) === 'zerolatch-envelope') {
          pushToast('error', t.auth.restoreWrongPassword);
          return;
        }
      } catch {
        // Fall through to generic translated error
      }
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleParseRawText = async () => {
    if (!rawText.trim() || busy) return;
    setPendingFileContent(null);
    setBusy(true);
    try {
      if (rawText.trim().toLowerCase().startsWith('otpauth-migration://')) {
        handleQrStrings(
          rawText
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean),
        );
      } else {
        const res = await importFromContent(rawText, { password: filePassword || undefined });
        updatePreviewFromDrafts(res.entries);
      }
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const commitImport = async () => {
    if (!preview || busy) return;
    const validSpaceId = activeSpaces.some((s) => s.id === targetSpaceId)
      ? targetSpaceId
      : activeSpaces[0]?.id;
    if (!validSpaceId) {
      pushToast('error', t.errors.spaceNotFound);
      return;
    }

    setBusy(true);
    try {
      const selectedDrafts = preview.items.map((item) => item.draft);
      const res = await sendExtensionMessage<{
        addedCount?: number;
        enrichedCount?: number;
        skippedCount?: number;
      } | void>({
        type: 'IMPORT_DRAFTS',
        drafts: selectedDrafts,
        targetSpaceId: validSpaceId,
        enrichExisting,
      });

      const added =
        res && typeof res === 'object' && typeof res.addedCount === 'number'
          ? res.addedCount
          : preview.newCount;
      const enriched =
        res && typeof res === 'object' && typeof res.enrichedCount === 'number'
          ? res.enrichedCount
          : 0;
      const skipped =
        res && typeof res === 'object' && typeof res.skippedCount === 'number'
          ? res.skippedCount
          : preview.duplicateCount;

      resetPreview();
      pushToast(
        'success',
        t.options.importResultToast
          .replace('{added}', String(added))
          .replace('{enriched}', String(enriched))
          .replace('{skipped}', String(skipped)),
      );
      await onRefresh();
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const exportEncryptedBackup = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const envelope = await sendExtensionMessage<EncryptedVaultEnvelope>({
        type: 'EXPORT_ENCRYPTED_ENVELOPE',
      });
      const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `zerolatch-backup-v2-${new Date().toISOString().slice(0, 10)}.enc.json`;
      a.click();
      const timer = window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      revokeTimersRef.current.push(timer);
      pushToast('success', t.options.exportBackup);
    } catch (err) {
      pushToast('error', translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-1.5">
            <h2 className="text-base font-semibold">{t.options.importTitle}</h2>
            <InfoTooltip text={t.options.importTooltip} />
          </div>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.options.importSubtitle}</p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={() => void exportEncryptedBackup()}
          className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-2 text-xs font-medium hover:bg-[var(--zl-surface-hover)] disabled:opacity-60"
        >
          <Download className="h-3.5 w-3.5" strokeWidth={1.5} />
          {t.options.exportBackup}
        </button>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <section className="flex flex-col justify-between rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
          <div>
            <div className="flex items-center gap-2">
              <QrCode className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
              <h3 className="text-sm font-semibold">{t.options.googleQrTitle}</h3>
            </div>
            <p className="mt-1 text-xs text-[var(--zl-text-muted)]">
              {t.options.googleQrSubtitle}
            </p>
          </div>

          <div className="mt-4 flex flex-wrap gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)]">
              <Upload className="h-3.5 w-3.5" strokeWidth={1.5} />
              {t.options.uploadQr}
              <input
                type="file"
                accept="image/*"
                multiple
                disabled={busy}
                className="hidden"
                onChange={(e) => {
                  const files = e.target.files ? Array.from(e.target.files) : [];
                  e.target.value = '';
                  void handleQrImageFiles(files);
                }}
              />
            </label>

            {!cameraActive ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => void startCamera()}
                className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium hover:bg-[var(--zl-surface-hover)] disabled:opacity-60"
              >
                <Camera className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.options.camera}
              </button>
            ) : (
              <button
                type="button"
                onClick={stopCamera}
                style={{
                  backgroundColor: 'var(--zl-danger-bg)',
                  borderColor: 'var(--zl-danger-border)',
                  color: 'var(--zl-danger)',
                }}
                className="rounded-[8px] border px-3 py-2 text-xs font-medium"
              >
                {t.options.stopCamera}
              </button>
            )}
          </div>

          {batchProgress && (
            <div
              style={{
                backgroundColor: 'var(--zl-success-bg)',
                borderColor: 'var(--zl-success-border)',
                color: 'var(--zl-success)',
              }}
              className="mt-3 rounded-[8px] border px-2.5 py-1.5 text-xs font-medium"
            >
              {t.options.qrBatchProgress
                .replace('{scanned}', String(batchProgress.scanned))
                .replace('{total}', String(batchProgress.total))}
            </div>
          )}

          {cameraActive && (
            <video
              ref={videoRef}
              muted
              playsInline
              className="mt-3 h-44 w-full rounded-[8px] border border-[var(--zl-border)] bg-black object-cover"
            />
          )}
        </section>

        <section className="flex flex-col justify-between rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
          <div>
            <div className="flex items-center gap-2">
              <FileUp className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
              <h3 className="text-sm font-semibold">{t.options.filesTitle}</h3>
            </div>
            <p className="mt-1 text-xs text-[var(--zl-text-muted)]">{t.options.filesSubtitle}</p>
          </div>

          <div className="mt-4 flex flex-col gap-2">
            <input
              type="password"
              value={filePassword}
              onChange={(e) => setFilePassword(e.target.value)}
              placeholder={t.options.filePasswordPlaceholder}
              aria-label={t.options.filePasswordPlaceholder}
              className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
            />
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium hover:bg-[var(--zl-surface-hover)]">
                <FileUp className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.options.chooseFile}
                <input
                  type="file"
                  accept=".json,.enc.json,.2fas,.txt"
                  disabled={busy}
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    e.target.value = '';
                    void handleFileUpload(file);
                  }}
                />
              </label>
              {pendingFileContent && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void retryPendingWithPassword()}
                  className="rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
                >
                  {t.options.decryptFile}
                </button>
              )}
            </div>
          </div>
        </section>
      </div>

      <section className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            type="text"
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            placeholder={t.options.pasteUriPlaceholder}
            aria-label={t.options.pasteUriPlaceholder}
            className="zl-tabular flex-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
          />
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleParseRawText()}
            className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3.5 py-2 text-xs font-medium hover:bg-[var(--zl-surface-hover)] disabled:opacity-60"
          >
            {t.options.parseBtn}
          </button>
        </div>
      </section>

      {preview && (
        <section className="rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold">
                {t.options.previewTitle} ({preview.newCount} / {preview.duplicateCount})
              </h3>
              <label className="mt-1 inline-flex items-center gap-2 text-xs text-[var(--zl-text-muted)]">
                <input
                  type="checkbox"
                  checked={enrichExisting}
                  onChange={(e) => setEnrichExisting(e.target.checked)}
                />
                {t.options.enrichLabel} ({preview.enrichableCount})
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={targetSpaceId}
                onChange={(e) => setTargetSpaceId(e.target.value)}
                wrapperClassName="min-w-[130px]"
              >
                {activeSpaces.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </Select>
              <button
                type="button"
                disabled={busy}
                onClick={resetPreview}
                className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-2 text-xs font-medium text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] disabled:opacity-60"
              >
                <X className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.common.clear}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void commitImport()}
                className="inline-flex items-center gap-1.5 rounded-[8px] bg-[var(--zl-accent)] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)] disabled:opacity-60"
              >
                <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                {busy ? t.common.saving : t.options.importAction}
              </button>
            </div>
          </div>

          <div className="mt-3 max-h-56 overflow-x-auto overflow-y-auto rounded-[8px] border border-[var(--zl-border)]">
            <table className="w-full text-left text-xs">
              <thead className="bg-[var(--zl-bg)] text-[var(--zl-text-muted)]">
                <tr>
                  <th className="px-3 py-2">{t.popup.issuerLabel}</th>
                  <th className="px-3 py-2">{t.popup.accountLabel}</th>
                  <th className="px-3 py-2">{t.common.status}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--zl-border)]">
                {preview.items.map((item) => (
                  <tr key={item.index}>
                    <td className="px-3 py-2 font-medium">{item.draft.issuer}</td>
                    <td className="px-3 py-2 text-[var(--zl-text-muted)]">{item.draft.accountName}</td>
                    <td className="px-3 py-2">
                      {item.status === 'new' ? (
                        <span
                          style={{
                            backgroundColor: 'var(--zl-success-bg)',
                            borderColor: 'var(--zl-success-border)',
                            color: 'var(--zl-success)',
                          }}
                          className="rounded-[6px] border px-2 py-0.5 text-[10px] font-medium"
                        >
                          {t.options.newBadge}
                        </span>
                      ) : (
                        <span
                          style={{
                            backgroundColor: 'var(--zl-warning-bg)',
                            borderColor: 'var(--zl-warning-border)',
                            color: 'var(--zl-warning)',
                          }}
                          className="rounded-[6px] border px-2 py-0.5 text-[10px] font-medium"
                        >
                          {t.options.duplicateBadge}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
