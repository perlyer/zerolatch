import * as Dialog from '@radix-ui/react-dialog';
import {
  ChevronDown,
  Cloud,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  Plus,
  RefreshCw,
  ScanLine,
  Search,
  Settings,
  Upload,
  X,
} from 'lucide-react';
import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BRAND } from '../../src/config/brand';
import {
  doesEntryMatchPage,
  extractEtldPlusOne,
  extractOrigin,
  suggestDomainsForIssuer,
} from '../../src/core/autofill/domainMatcher';
import { isValidBase32, normalizeBase32 } from '../../src/core/crypto/base32';
import { isValidEncryptedVaultEnvelopeV2 } from '../../src/core/crypto/envelope';
import { calibrateArgon2id } from '../../src/core/crypto/kdf';
import { type TranslationDict, translateError } from '../../src/core/i18n';
import type {
  VaultSnapshotResponse,
  VaultStatusResponse,
} from '../../src/core/messaging/protocol';
import { clearTotpKeyCache, getTotpWindowInfo } from '../../src/core/otp/totp';
import { parseOtpAuthUri } from '../../src/core/otp/uri';
import type {
  KdfProfileName,
  OtpAlgorithm,
  OtpEntry,
  OtpEntryDraft,
  OtpKind,
  ZeroLatchSettings,
} from '../../src/core/types';
import { sendExtensionMessage } from '../../src/ui/client';
import { GitHubPill } from '../../src/ui/components/GitHubPill';
import { QrCodeModal } from '../../src/ui/components/QrCodeModal';
import { Select } from '../../src/ui/components/Select';
import { ZeroLatchLogo } from '../../src/ui/components/ZeroLatchLogo';
import { evaluatePasswordStrength } from '../../src/ui/passwordStrength';
import { useI18n } from '../../src/ui/useI18n';
import { useTheme } from '../../src/ui/useTheme';
import { useOtpCodes } from './clock';
import { EntryRow } from './EntryRow';

function isValidVaultEnvelopeJson(raw: string): boolean {
  try {
    return isValidEncryptedVaultEnvelopeV2(JSON.parse(raw));
  } catch {
    return false;
  }
}

function parseTagsInput(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(',')
        .map((tag) => tag.trim())
        .filter(Boolean),
    ),
  );
}

function parseDigitsSelect(raw: string, kind: OtpKind): 5 | 6 | 7 | 8 {
  if (kind === 'steam') return 5;
  const n = Number.parseInt(raw, 10);
  return n === 5 || n === 6 || n === 7 || n === 8 ? n : 6;
}

function parsePeriodInput(raw: string): number {
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 && n <= 86400 ? n : 30;
}

function parseCounterInput(raw: string): number {
  const n = Number.parseInt(raw, 10);
  return Number.isInteger(n) && n >= 0 ? n : 0;
}

function EntryAdvancedFields({
  open,
  onToggle,
  kind,
  onKindChange,
  algorithm,
  onAlgorithmChange,
  digits,
  onDigitsChange,
  period,
  onPeriodChange,
  counter,
  onCounterChange,
  tags,
  onTagsChange,
  t,
}: {
  open: boolean;
  onToggle: () => void;
  kind: OtpKind;
  onKindChange: (kind: OtpKind) => void;
  algorithm: OtpAlgorithm;
  onAlgorithmChange: (alg: OtpAlgorithm) => void;
  digits: 5 | 6 | 7 | 8;
  onDigitsChange: (d: 5 | 6 | 7 | 8) => void;
  period: string;
  onPeriodChange: (v: string) => void;
  counter: string;
  onCounterChange: (v: string) => void;
  tags: string;
  onTagsChange: (v: string) => void;
  t: TranslationDict;
}) {
  return (
    <div className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)]">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-center justify-between px-2.5 py-1.5 text-[11px] font-medium text-[var(--zl-text-muted)] transition hover:text-[var(--zl-text)]"
      >
        <span>{t.popup.advancedOptions}</span>
        <ChevronDown
          className={`h-3.5 w-3.5 transition-transform duration-150 ${open ? 'rotate-180' : ''}`}
          strokeWidth={1.5}
        />
      </button>
      {open && (
        <div className="grid grid-cols-2 gap-2 border-t border-[var(--zl-border)] p-2.5">
          <label className="flex flex-col gap-1">
            <span className="text-[10px] font-medium text-[var(--zl-text-muted)]">
              {t.popup.typeLabel}
            </span>
            <Select
              value={kind}
              onChange={(e) => {
                const next = e.target.value as OtpKind;
                onKindChange(next);
                if (next === 'steam') onDigitsChange(5);
                else if (digits === 5) onDigitsChange(6);
              }}
              className="!bg-[var(--zl-surface)] !py-1 !pr-7 !pl-2"
            >
              <option value="totp">TOTP</option>
              <option value="hotp">HOTP</option>
              <option value="steam">Steam</option>
            </Select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[10px] font-medium text-[var(--zl-text-muted)]">
              {t.popup.algorithmLabel}
            </span>
            <Select
              value={algorithm}
              onChange={(e) => onAlgorithmChange(e.target.value as OtpAlgorithm)}
              className="!bg-[var(--zl-surface)] !py-1 !pr-7 !pl-2"
            >
              <option value="SHA1">SHA-1</option>
              <option value="SHA256">SHA-256</option>
              <option value="SHA512">SHA-512</option>
            </Select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[10px] font-medium text-[var(--zl-text-muted)]">
              {t.popup.digitsLabel}
            </span>
            <Select
              value={String(kind === 'steam' ? 5 : digits)}
              disabled={kind === 'steam'}
              onChange={(e) => onDigitsChange(parseDigitsSelect(e.target.value, kind))}
              className="!bg-[var(--zl-surface)] !py-1 !pr-7 !pl-2 disabled:opacity-60"
            >
              <option value="5">5</option>
              <option value="6">6</option>
              <option value="7">7</option>
              <option value="8">8</option>
            </Select>
          </label>
          {kind === 'hotp' ? (
            <label className="flex flex-col gap-1">
              <span className="text-[10px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.counterLabel}
              </span>
              <input
                type="number"
                min={0}
                value={counter}
                onChange={(e) => onCounterChange(e.target.value)}
                className="zl-tabular rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2 py-1 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>
          ) : (
            <label className="flex flex-col gap-1">
              <span className="text-[10px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.periodLabel}
              </span>
              <input
                type="number"
                min={1}
                max={86400}
                value={period}
                onChange={(e) => onPeriodChange(e.target.value)}
                className="zl-tabular rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2 py-1 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>
          )}
          <label className="col-span-2 flex flex-col gap-1">
            <span className="text-[10px] font-medium text-[var(--zl-text-muted)]">
              {t.popup.tagsLabel}
            </span>
            <input
              type="text"
              value={tags}
              onChange={(e) => onTagsChange(e.target.value)}
              placeholder="work, cloud"
              className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-2 py-1 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
            />
          </label>
        </div>
      )}
    </div>
  );
}

const AddEntryDialog = memo(function AddEntryDialog({
  open,
  onOpenChange,
  spaces,
  activeTabDomain,
  t,
  onAdded,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  spaces: Array<{ id: string; label: string; colorTag: string }>;
  activeTabDomain: string | null;
  t: TranslationDict;
  onAdded: () => Promise<void>;
}) {
  const [uriInput, setUriInput] = useState('');
  const [issuer, setIssuer] = useState('');
  const [accountName, setAccountName] = useState('');
  const [secret, setSecret] = useState('');
  const [domains, setDomains] = useState('');
  const [spaceId, setSpaceId] = useState(spaces[0]?.id ?? '');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [kind, setKind] = useState<OtpKind>('totp');
  const [algorithm, setAlgorithm] = useState<OtpAlgorithm>('SHA1');
  const [digits, setDigits] = useState<5 | 6 | 7 | 8>(6);
  const [period, setPeriod] = useState('30');
  const [counter, setCounter] = useState('0');
  const [tags, setTags] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      setUriInput('');
      setIssuer('');
      setAccountName('');
      setSecret('');
      setDomains('');
      setSpaceId(spaces[0]?.id ?? '');
      setAdvancedOpen(false);
      setKind('totp');
      setAlgorithm('SHA1');
      setDigits(6);
      setPeriod('30');
      setCounter('0');
      setTags('');
      setError(null);
    }
    wasOpenRef.current = open;
  }, [open, spaces]);

  useEffect(() => {
    if (open && spaces.length > 0 && !spaces.some((s) => s.id === spaceId)) {
      setSpaceId(spaces[0]!.id);
    }
  }, [open, spaces, spaceId]);

  const handleParseUri = (val: string) => {
    setUriInput(val);
    if (val.trim().toLowerCase().startsWith('otpauth://')) {
      try {
        const parsed = parseOtpAuthUri(val);
        setIssuer(parsed.issuer);
        setAccountName(parsed.accountName);
        setSecret(parsed.secretBase32);
        setKind(parsed.kind);
        setAlgorithm(parsed.algorithm);
        setDigits(parsed.digits);
        setPeriod(String(parsed.period));
        setCounter(String(parsed.counter ?? 0));
        const suggested = suggestDomainsForIssuer(parsed.issuer);
        if (suggested.length > 0 && !domains) {
          setDomains(suggested.join(', '));
        }
        setError(null);
      } catch (err) {
        setError(translateError(t, err));
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const normSecret = normalizeBase32(secret);
    if (!isValidBase32(normSecret) || normSecret.length < 8) {
      setError(t.popup.invalidSecret);
      return;
    }

    const validSpaceId = spaces.some((s) => s.id === spaceId) ? spaceId : spaces[0]?.id;
    if (!validSpaceId) {
      setError(t.errors.spaceNotFound);
      return;
    }

    setSaving(true);
    try {
      const draft: OtpEntryDraft = {
        issuer: issuer.trim() || t.popup.unknownService,
        accountName: accountName.trim() || issuer.trim() || t.popup.defaultAccount,
        secretBase32: normSecret,
        kind,
        algorithm,
        digits: kind === 'steam' ? 5 : digits,
        period: parsePeriodInput(period),
        ...(kind === 'hotp' ? { counter: parseCounterInput(counter) } : {}),
        allowedDomains: domains
          .split(/[,\s]+/)
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean),
        tags: parseTagsInput(tags),
      };

      await sendExtensionMessage({
        type: 'ADD_ENTRY',
        draft,
        spaceId: validSpaceId,
      });
      await onAdded();
      setUriInput('');
      setIssuer('');
      setAccountName('');
      setSecret('');
      setDomains('');
      onOpenChange(false);
    } catch (err) {
      setError(translateError(t, err));
    } finally {
      setSaving(false);
    }
  };

  const handleScanTab = async () => {
    setError(null);
    setSaving(true);
    try {
      await sendExtensionMessage({ type: 'TRIGGER_ACTIVE_TAB_SCAN' });
      onOpenChange(false);
      window.close();
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (/cannot access|scripting|restricted|no active/i.test(msg)) {
        setError(t.popup.scanQrNoTab);
      } else {
        setError(translateError(t, err));
      }
    } finally {
      setSaving(false);
    }
  };

  const domainTokens = domains
    .split(/[,\s]+/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);

  return (
    <Dialog.Root open={open} onOpenChange={(next) => !saving && onOpenChange(next)}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-40 bg-black/60 backdrop-blur-xs" />
        <Dialog.Content
          aria-describedby={undefined}
          className="zl-dialog-in fixed top-1/2 left-1/2 z-50 max-h-[calc(100vh-24px)] w-[354px] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl"
        >
          <div className="flex items-center justify-between">
            <Dialog.Title className="text-sm font-semibold">{t.popup.addDialogTitle}</Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                disabled={saving}
                className="rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] disabled:opacity-50"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="mt-3 flex flex-col gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.uriLabel}
              </span>
              <input
                type="text"
                value={uriInput}
                onChange={(e) => handleParseUri(e.target.value)}
                placeholder="otpauth://totp/GitHub:user@mail.com?secret=..."
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.issuerLabel}
                </span>
                <input
                  type="text"
                  required
                  value={issuer}
                  onChange={(e) => setIssuer(e.target.value)}
                  placeholder="GitHub"
                  className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                />
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.accountLabel}
                </span>
                <input
                  type="text"
                  value={accountName}
                  onChange={(e) => setAccountName(e.target.value)}
                  placeholder="alex@company.dev"
                  className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                />
              </label>
            </div>

            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.secretLabel}
              </span>
              <input
                type="text"
                required
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="JBSWY3DPEHPK3PXP"
                className="zl-tabular rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.popup.domainLabel}
                  </span>
                  <input
                    type="text"
                    value={domains}
                    onChange={(e) => setDomains(e.target.value)}
                    placeholder="github.com"
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs text-[var(--zl-text)] focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                </label>
                {activeTabDomain && !domainTokens.includes(activeTabDomain.toLowerCase()) && (
                  <button
                    type="button"
                    onClick={() =>
                      setDomains((prev) =>
                        prev.trim() ? `${prev.trim()}, ${activeTabDomain}` : activeTabDomain,
                      )
                    }
                    title={activeTabDomain}
                    className="max-w-full w-fit truncate rounded-[6px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2 py-0.5 text-[10px] font-medium text-[var(--zl-accent)] transition hover:bg-[var(--zl-surface-hover)] active:scale-95"
                  >
                    + {activeTabDomain}
                  </button>
                )}
              </div>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.spaceLabel}
                </span>
                <Select
                  value={spaceId}
                  onChange={(e) => setSpaceId(e.target.value)}
                  className="!py-1.5 !pr-7 !pl-2"
                >
                  {spaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </Select>
              </label>
            </div>

            <EntryAdvancedFields
              open={advancedOpen}
              onToggle={() => setAdvancedOpen((v) => !v)}
              kind={kind}
              onKindChange={setKind}
              algorithm={algorithm}
              onAlgorithmChange={setAlgorithm}
              digits={digits}
              onDigitsChange={setDigits}
              period={period}
              onPeriodChange={setPeriod}
              counter={counter}
              onCounterChange={setCounter}
              tags={tags}
              onTagsChange={setTags}
              t={t}
            />

            {error && (
              <p
                style={{
                  backgroundColor: 'var(--zl-danger-bg)',
                  borderColor: 'var(--zl-danger-border)',
                  color: 'var(--zl-danger)',
                }}
                className="rounded-[8px] border px-2.5 py-1.5 text-[11px]"
              >
                {error}
              </p>
            )}

            <div className="mt-1 flex items-center gap-2">
              <button
                type="submit"
                disabled={saving}
                className="flex-1 rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                {saving ? t.common.saving : t.common.save}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleScanTab()}
                className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                <ScanLine className="h-3.5 w-3.5" strokeWidth={1.5} />
                {t.popup.scanQrBtn}
              </button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
});

const EditEntryDialog = memo(function EditEntryDialog({
  entry,
  onClose,
  spaces,
  activeTabDomain,
  t,
  onSaved,
}: {
  entry: OtpEntry | null;
  onClose: () => void;
  spaces: Array<{ id: string; label: string; colorTag: string }>;
  activeTabDomain: string | null;
  t: TranslationDict;
  onSaved: () => Promise<void>;
}) {
  const [issuer, setIssuer] = useState('');
  const [accountName, setAccountName] = useState('');
  const [domains, setDomains] = useState('');
  const [spaceId, setSpaceId] = useState('');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [kind, setKind] = useState<OtpKind>('totp');
  const [algorithm, setAlgorithm] = useState<OtpAlgorithm>('SHA1');
  const [digits, setDigits] = useState<5 | 6 | 7 | 8>(6);
  const [period, setPeriod] = useState('30');
  const [counter, setCounter] = useState('0');
  const [tags, setTags] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (entry) {
      setIssuer(entry.issuer);
      setAccountName(entry.accountName);
      setDomains(entry.allowedDomains.join(', '));
      setSpaceId(
        spaces.some((s) => s.id === entry.spaceId) ? entry.spaceId : (spaces[0]?.id ?? entry.spaceId),
      );
      setAdvancedOpen(false);
      setKind(entry.kind);
      setAlgorithm(entry.algorithm);
      setDigits(entry.digits);
      setPeriod(String(entry.period));
      setCounter(String(entry.counter ?? 0));
      setTags(entry.tags.join(', '));
      setError(null);
    }
  }, [entry, spaces]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!entry) return;
    setError(null);
    setSaving(true);
    try {
      const validSpaceId = spaces.some((s) => s.id === spaceId) ? spaceId : entry.spaceId;
      await sendExtensionMessage({
        type: 'UPDATE_ENTRY',
        entry: {
          ...entry,
          issuer: issuer.trim() || entry.issuer,
          accountName: accountName.trim() || entry.accountName,
          kind,
          algorithm,
          digits: kind === 'steam' ? 5 : digits,
          period: parsePeriodInput(period),
          ...(kind === 'hotp' ? { counter: parseCounterInput(counter) } : { counter: undefined }),
          allowedDomains: domains
            .split(/[,\s]+/)
            .map((d) => d.trim().toLowerCase())
            .filter(Boolean),
          tags: parseTagsInput(tags),
          spaceId: validSpaceId,
        },
      });
      await onSaved();
      onClose();
    } catch (err) {
      setError(translateError(t, err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog.Root open={Boolean(entry)} onOpenChange={(open) => !open && !saving && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-40 bg-black/60 backdrop-blur-xs" />
        <Dialog.Content
          aria-describedby={undefined}
          className="zl-dialog-in fixed top-1/2 left-1/2 z-50 max-h-[calc(100vh-24px)] w-[354px] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl"
        >
          <div className="flex items-center justify-between">
            <Dialog.Title className="text-sm font-semibold">{t.popup.editDialogTitle}</Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                disabled={saving}
                className="rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] disabled:opacity-50"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <form onSubmit={(e) => void handleSave(e)} className="mt-3 flex flex-col gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.issuerLabel}
              </span>
              <input
                type="text"
                required
                value={issuer}
                onChange={(e) => setIssuer(e.target.value)}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                {t.popup.accountLabel}
              </span>
              <input
                type="text"
                value={accountName}
                onChange={(e) => setAccountName(e.target.value)}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-2">
              <div className="flex min-w-0 flex-col gap-1">
                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.popup.domainLabel}
                  </span>
                  <input
                    type="text"
                    value={domains}
                    onChange={(e) => setDomains(e.target.value)}
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2.5 py-1.5 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                </label>
                {activeTabDomain &&
                  !domains
                    .split(/[,\s]+/)
                    .map((d) => d.trim().toLowerCase())
                    .includes(activeTabDomain.toLowerCase()) && (
                    <button
                      type="button"
                      onClick={() =>
                        setDomains((prev) =>
                          prev.trim() ? `${prev.trim()}, ${activeTabDomain}` : activeTabDomain,
                        )
                      }
                      title={activeTabDomain}
                      className="max-w-full w-fit truncate rounded-[6px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-2 py-0.5 text-[10px] font-medium text-[var(--zl-accent)] transition hover:bg-[var(--zl-surface-hover)] active:scale-95"
                    >
                      + {activeTabDomain}
                    </button>
                  )}
              </div>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.popup.spaceLabel}
                </span>
                <Select
                  value={spaceId}
                  onChange={(e) => setSpaceId(e.target.value)}
                  className="!py-1.5 !pr-7 !pl-2"
                >
                  {spaces.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </Select>
              </label>
            </div>

            <EntryAdvancedFields
              open={advancedOpen}
              onToggle={() => setAdvancedOpen((v) => !v)}
              kind={kind}
              onKindChange={setKind}
              algorithm={algorithm}
              onAlgorithmChange={setAlgorithm}
              digits={digits}
              onDigitsChange={setDigits}
              period={period}
              onPeriodChange={setPeriod}
              counter={counter}
              onCounterChange={setCounter}
              tags={tags}
              onTagsChange={setTags}
              t={t}
            />

            {error && (
              <p
                style={{
                  backgroundColor: 'var(--zl-danger-bg)',
                  borderColor: 'var(--zl-danger-border)',
                  color: 'var(--zl-danger)',
                }}
                className="rounded-[8px] border px-2.5 py-1.5 text-[11px]"
              >
                {error}
              </p>
            )}

            <EntryAdvancedFields
              open={advancedOpen}
              onToggle={() => setAdvancedOpen((v) => !v)}
              kind={kind}
              onKindChange={setKind}
              algorithm={algorithm}
              onAlgorithmChange={setAlgorithm}
              digits={digits}
              onDigitsChange={setDigits}
              period={period}
              onPeriodChange={setPeriod}
              counter={counter}
              onCounterChange={setCounter}
              tags={tags}
              onTagsChange={setTags}
              t={t}
            />

            <button
              type="submit"
              disabled={saving}
              className="mt-1 rounded-[8px] bg-[var(--zl-accent)] px-3 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
            >
              {saving ? t.common.saving : t.common.save}
            </button>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
});

const DeleteConfirmDialog = memo(function DeleteConfirmDialog({
  entry,
  onClose,
  t,
  onDeleted,
}: {
  entry: OtpEntry | null;
  onClose: () => void;
  t: TranslationDict;
  onDeleted: () => Promise<void>;
}) {
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (entry) setError(null);
  }, [entry]);

  const handleConfirm = async () => {
    if (!entry) return;
    setError(null);
    setDeleting(true);
    try {
      await sendExtensionMessage({
        type: 'DELETE_ENTRY',
        entryId: entry.id,
      });
      await onDeleted();
      onClose();
    } catch (err) {
      setError(translateError(t, err));
    } finally {
      setDeleting(false);
    }
  };

  const displayName = entry
    ? entry.accountName
      ? `${entry.issuer} · ${entry.accountName}`
      : entry.issuer
    : '';

  return (
    <Dialog.Root open={Boolean(entry)} onOpenChange={(open) => !open && !deleting && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="zl-overlay-in fixed inset-0 z-40 bg-black/60 backdrop-blur-xs" />
        <Dialog.Content
          aria-describedby={undefined}
          className="zl-dialog-in fixed top-1/2 left-1/2 z-50 max-h-[calc(100vh-24px)] w-[332px] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 text-[var(--zl-text)] shadow-2xl"
        >
          <div className="flex items-start justify-between gap-2">
            <Dialog.Title className="text-sm font-semibold">
              {t.popup.deleteConfirmTitle}
            </Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                disabled={deleting}
                className="shrink-0 rounded-[8px] p-1 text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]"
                aria-label={t.common.close}
              >
                <X className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </Dialog.Close>
          </div>

          <p className="mt-2 break-words text-xs text-[var(--zl-text-muted)]">
            {t.popup.deleteConfirmDesc.replace('{name}', displayName)}
          </p>

          {error && (
            <p
              style={{
                backgroundColor: 'var(--zl-danger-bg)',
                borderColor: 'var(--zl-danger-border)',
                color: 'var(--zl-danger)',
              }}
              className="mt-2.5 rounded-[8px] border px-2.5 py-1.5 text-[11px]"
            >
              {error}
            </p>
          )}

          <div className="mt-4 flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={deleting}
              onClick={onClose}
              className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-1.5 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] disabled:opacity-60"
            >
              {t.common.cancel}
            </button>
            <button
              type="button"
              disabled={deleting}
              onClick={() => void handleConfirm()}
              style={{
                backgroundColor: 'var(--zl-danger)',
              }}
              className="rounded-[8px] px-3 py-1.5 text-xs font-semibold text-white transition hover:opacity-90 active:scale-[0.985] disabled:opacity-60"
            >
              {t.common.delete}
            </button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
});

export default function App() {
  const [status, setStatus] = useState<VaultStatusResponse | null>(null);
  const [snapshot, setSnapshot] = useState<VaultSnapshotResponse | null>(null);
  const [settings, setSettings] = useState<ZeroLatchSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [activeTabUrl, setActiveTabUrl] = useState<string>('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authErrorTick, setAuthErrorTick] = useState(0);
  const [busy, setBusy] = useState(false);

  // Restore .enc.json onboarding state
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreFileName, setRestoreFileName] = useState('');
  const [restoreJson, setRestoreJson] = useState('');
  const [restorePassword, setRestorePassword] = useState('');
  const [showRestorePassword, setShowRestorePassword] = useState(false);

  const [selectedSpaceId, setSelectedSpaceId] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [qrEntry, setQrEntry] = useState<OtpEntry | null>(null);
  const [editEntry, setEditEntry] = useState<OtpEntry | null>(null);
  const [deleteEntry, setDeleteEntry] = useState<OtpEntry | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [hotpBusyId, setHotpBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const searchInputRef = useRef<HTMLInputElement>(null);
  const copiedTimerRef = useRef<number | undefined>(undefined);
  const clipboardTimerRef = useRef<number | undefined>(undefined);
  const autoScannedRef = useRef(false);
  const selectionSourceRef = useRef<'keyboard' | 'mouse'>('mouse');
  const rowRefs = useRef<Array<HTMLDivElement | null>>([]);

  useTheme(settings?.theme ?? 'system');
  const { t } = useI18n(settings?.language ?? 'auto');
  const tRef = useRef(t);
  tRef.current = t;

  const handleCloseQr = useCallback(() => setQrEntry(null), []);
  const handleCloseEdit = useCallback(() => setEditEntry(null), []);
  const handleCloseDelete = useCallback(() => setDeleteEntry(null), []);

  const refreshState = useCallback(async () => {
    try {
      setLoadError(null);
      const [st, cfg] = await Promise.all([
        sendExtensionMessage<VaultStatusResponse>({ type: 'GET_VAULT_STATUS' }),
        sendExtensionMessage<ZeroLatchSettings>({ type: 'GET_SETTINGS' }),
      ]);
      const snap =
        st.initialized && !st.locked
          ? await sendExtensionMessage<VaultSnapshotResponse>({ type: 'GET_VAULT_SNAPSHOT' })
          : null;
      setStatus(st);
      setSettings(cfg);
      setSnapshot(snap);
    } catch (err) {
      const dict = tRef.current;
      setLoadError(err instanceof Error ? translateError(dict, err) : dict.common.connectionFailed);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    void refreshState();
    chrome.tabs
      .query({ active: true, currentWindow: true })
      .then(([tab]) => {
        if (!cancelled && tab?.url) setActiveTabUrl(tab.url);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [refreshState]);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== undefined) window.clearTimeout(copiedTimerRef.current);
      if (clipboardTimerRef.current !== undefined) window.clearTimeout(clipboardTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (typeof chrome === 'undefined' || !chrome.storage?.onChanged) return;
    const watchedKeys = new Set<string>([
      BRAND.sessionDekKey,
      BRAND.vaultKey,
      BRAND.settingsKey,
      BRAND.syncMetaKey,
    ]);
    const onStorageChanged = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName !== 'session' && areaName !== 'local') return;
      if (Object.keys(changes).some((k) => watchedKeys.has(k))) {
        void refreshState();
      }
    };
    chrome.storage.onChanged.addListener(onStorageChanged);
    return () => chrome.storage.onChanged.removeListener(onStorageChanged);
  }, [refreshState]);

  useEffect(() => {
    if (!snapshot || autoScannedRef.current) return;
    if (!extractOrigin(activeTabUrl)) return;
    autoScannedRef.current = true;
    void sendExtensionMessage({ type: 'TRIGGER_ACTIVE_TAB_SCAN' }).catch(() => undefined);
  }, [snapshot, activeTabUrl]);

  const unlockedEntries = useMemo(
    () => (snapshot ? snapshot.payload.entries.filter((e) => !e.deletedAt) : []),
    [snapshot],
  );

  const matchedIds = useMemo(() => {
    const matched = new Set<string>();
    if (!activeTabUrl) return matched;
    for (const entry of unlockedEntries) {
      if (doesEntryMatchPage(activeTabUrl, entry)) {
        matched.add(entry.id);
      }
    }
    return matched;
  }, [unlockedEntries, activeTabUrl]);

  const activeEntries = useMemo(() => {
    if (!snapshot) return [];
    const bySpace =
      selectedSpaceId === 'all'
        ? unlockedEntries
        : unlockedEntries.filter((e) => e.spaceId === selectedSpaceId);

    const q = search.trim().toLowerCase();
    const filtered = q
      ? bySpace.filter(
          (e) =>
            e.issuer.toLowerCase().includes(q) ||
            e.accountName.toLowerCase().includes(q) ||
            e.allowedDomains.some((d) => d.includes(q)),
        )
      : bySpace;

    return [...filtered].sort((a, b) => {
      const aMatch = matchedIds.has(a.id);
      const bMatch = matchedIds.has(b.id);
      if (aMatch !== bMatch) return aMatch ? -1 : 1;
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      return a.issuer.localeCompare(b.issuer);
    });
  }, [snapshot, unlockedEntries, selectedSpaceId, search, matchedIds]);

  const { codesById, nextCodesById } = useOtpCodes(unlockedEntries, Boolean(snapshot));
  const codesRef = useRef(codesById);
  codesRef.current = codesById;
  const nextCodesRef = useRef(nextCodesById);
  nextCodesRef.current = nextCodesById;
  const clipboardClearSeconds = settings?.clipboardClearSeconds ?? 30;

  useEffect(() => {
    setSelectedIndex((prev) =>
      activeEntries.length === 0 ? 0 : Math.min(prev, activeEntries.length - 1),
    );
    rowRefs.current.length = activeEntries.length;
  }, [activeEntries.length]);

  useEffect(() => {
    if (selectionSourceRef.current === 'keyboard') {
      rowRefs.current[selectedIndex]?.scrollIntoView({ block: 'nearest' });
      selectionSourceRef.current = 'mouse';
    }
  }, [selectedIndex]);

  const registerRowRef = useCallback((index: number, el: HTMLDivElement | null) => {
    rowRefs.current[index] = el;
  }, []);

  const handleSelectIndexFromMouse = useCallback((index: number) => {
    selectionSourceRef.current = 'mouse';
    setSelectedIndex(index);
  }, []);

  const copyCodeSafely = useCallback(
    async (entry: OtpEntry) => {
      const now = Date.now();
      const win = getTotpWindowInfo(entry.period, now);
      const code =
        entry.kind !== 'hotp' && win.shouldUseNextWindow
          ? (nextCodesRef.current[entry.id] ?? codesRef.current[entry.id])
          : codesRef.current[entry.id];
      if (!code) return;
      try {
        await navigator.clipboard.writeText(code);
        setActionError(null);
        setCopiedId(entry.id);
        if (copiedTimerRef.current !== undefined) window.clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = window.setTimeout(() => {
          copiedTimerRef.current = undefined;
          setCopiedId((cur) => (cur === entry.id ? null : cur));
        }, 1600);

        if (clipboardTimerRef.current !== undefined) window.clearTimeout(clipboardTimerRef.current);
        const clearMs = clipboardClearSeconds * 1000;
        if (clearMs > 0) {
          clipboardTimerRef.current = window.setTimeout(() => {
            clipboardTimerRef.current = undefined;
            void navigator.clipboard
              .readText()
              .then((currentClip) => {
                if (currentClip === code) {
                  return navigator.clipboard.writeText('');
                }
              })
              .catch(() => undefined);
          }, clearMs);
        }
      } catch (err) {
        setActionError(translateError(tRef.current, err));
      }
    },
    [clipboardClearSeconds],
  );

  const handleCopyEntry = useCallback(
    (entry: OtpEntry) => {
      void copyCodeSafely(entry);
    },
    [copyCodeSafely],
  );

  const handleAutofillEntry = useCallback(
    async (entry: OtpEntry) => {
      try {
        setActionError(null);
        setActionNotice(null);
        const res = await sendExtensionMessage<{ filled: boolean; code: string }>({
          type: 'AUTOFILL_ACTIVE_TAB_ENTRY',
          entryId: entry.id,
        });
        if (entry.kind === 'hotp') {
          await refreshState();
        }
        if (res.filled) {
          window.close();
          return;
        }
        await navigator.clipboard.writeText(res.code);
        setCopiedId(entry.id);
        setActionNotice(tRef.current.popup.autofillFallbackCopied);
        if (copiedTimerRef.current !== undefined) window.clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = window.setTimeout(() => {
          copiedTimerRef.current = undefined;
          setCopiedId((cur) => (cur === entry.id ? null : cur));
        }, 1600);
      } catch (err) {
        setActionError(translateError(tRef.current, err));
      }
    },
    [refreshState],
  );

  const handleTriggerAutofill = useCallback(
    (entry: OtpEntry) => {
      void handleAutofillEntry(entry);
    },
    [handleAutofillEntry],
  );

  useEffect(() => {
    if (!snapshot || addOpen || qrEntry || editEntry || deleteEntry) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const activeEl = document.activeElement;
      if (e.key === 'Escape' && activeEl === searchInputRef.current && search) {
        e.preventDefault();
        setSearch('');
        setSelectedIndex(0);
        return;
      }
      if (activeEntries.length === 0) return;
      const isNavFocus = activeEl === document.body || activeEl === searchInputRef.current;

      if (e.key === 'ArrowDown' && isNavFocus) {
        e.preventDefault();
        selectionSourceRef.current = 'keyboard';
        setSelectedIndex((prev) => (prev + 1) % activeEntries.length);
      } else if (e.key === 'ArrowUp' && isNavFocus) {
        e.preventDefault();
        selectionSourceRef.current = 'keyboard';
        setSelectedIndex((prev) => (prev - 1 + activeEntries.length) % activeEntries.length);
      } else if (e.key === 'Enter' && isNavFocus) {
        const entry = activeEntries[selectedIndex];
        if (entry) {
          e.preventDefault();
          if (e.shiftKey && matchedIds.has(entry.id)) {
            void handleAutofillEntry(entry);
          } else {
            void copyCodeSafely(entry);
          }
        }
      } else if ((e.key === 'q' || e.key === 'Q') && activeEl === document.body) {
        const entry = activeEntries[selectedIndex];
        if (entry) {
          e.preventDefault();
          setQrEntry(entry);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    snapshot,
    addOpen,
    qrEntry,
    editEntry,
    deleteEntry,
    activeEntries,
    selectedIndex,
    search,
    matchedIds,
    copyCodeSafely,
    handleAutofillEntry,
  ]);

  const failAuth = (message: string) => {
    setAuthError(message);
    setAuthErrorTick((n) => n + 1);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (password.length < 8) {
      failAuth(t.auth.min8Chars);
      return;
    }
    if (password !== confirmPassword) {
      failAuth(t.auth.passwordMismatch);
      return;
    }
    setBusy(true);
    try {
      const calibratedProfile: KdfProfileName = await calibrateArgon2id();
      await sendExtensionMessage({
        type: 'CREATE_VAULT',
        password,
        kdfProfile: calibratedProfile,
      });
      setPassword('');
      setConfirmPassword('');
      await refreshState();
    } catch (err) {
      failAuth(translateError(t, err));
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreFile = async (file: File | undefined) => {
    if (!file) return;
    setAuthError(null);
    try {
      const text = await file.text();
      if (!isValidVaultEnvelopeJson(text)) {
        setRestoreJson('');
        setRestoreFileName('');
        failAuth(t.auth.restoreCorruptFile);
        return;
      }
      setRestoreJson(text);
      setRestoreFileName(file.name);
    } catch {
      setRestoreJson('');
      setRestoreFileName('');
      failAuth(t.auth.restoreCorruptFile);
    }
  };

  const handleRestoreVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (!restoreJson || !isValidVaultEnvelopeJson(restoreJson)) {
      failAuth(t.auth.restoreCorruptFile);
      return;
    }
    if (!restorePassword) {
      failAuth(t.auth.restoreWrongPassword);
      return;
    }
    setBusy(true);
    try {
      await sendExtensionMessage({
        type: 'RESTORE_VAULT_ENVELOPE',
        envelopeJson: restoreJson,
        password: restorePassword,
      });
      setRestoreJson('');
      setRestoreFileName('');
      setRestorePassword('');
      await refreshState();
    } catch (err) {
      const msg = err instanceof Error ? err.message.toLowerCase() : '';
      if (msg.includes('password') || msg.includes('unlock') || msg.includes('decrypt')) {
        failAuth(t.auth.restoreWrongPassword);
      } else if (
        msg.includes('json') ||
        msg.includes('envelope') ||
        msg.includes('version') ||
        msg.includes('nonce') ||
        msg.includes('corrupt')
      ) {
        failAuth(t.auth.restoreCorruptFile);
      } else {
        failAuth(translateError(t, err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setBusy(true);
    try {
      const res = await sendExtensionMessage<{ ok: boolean; resumedPendingTab?: boolean }>({
        type: 'UNLOCK_VAULT_PASSWORD',
        password,
      });
      setPassword('');
      if (res?.resumedPendingTab) {
        window.close();
        return;
      }
      await refreshState();
    } catch {
      failAuth(t.auth.wrongPassword);
    } finally {
      setBusy(false);
    }
  };

  const togglePrivacyBlur = async () => {
    try {
      setActionError(null);
      const next = !(settings?.privacyBlur ?? false);
      const updated = await sendExtensionMessage<ZeroLatchSettings>({
        type: 'UPDATE_SETTINGS',
        patch: { privacyBlur: next },
      });
      setSettings(updated);
    } catch (err) {
      setActionError(translateError(t, err));
    }
  };

  const toggleFavorite = useCallback(
    async (entry: OtpEntry) => {
      try {
        setActionError(null);
        await sendExtensionMessage({
          type: 'UPDATE_ENTRY',
          entry: { ...entry, favorite: !entry.favorite },
        });
        await refreshState();
      } catch (err) {
        setActionError(translateError(tRef.current, err));
      }
    },
    [refreshState],
  );

  const handleToggleFavorite = useCallback(
    (entry: OtpEntry) => {
      void toggleFavorite(entry);
    },
    [toggleFavorite],
  );

  const handleSyncNow = async () => {
    if (syncing) return;
    setSyncing(true);
    setActionError(null);
    try {
      await sendExtensionMessage({ type: 'SYNC_NOW' });
      await refreshState();
    } catch (err) {
      setActionError(translateError(t, err));
    } finally {
      setSyncing(false);
    }
  };

  const hotpBusyRef = useRef<string | null>(null);
  hotpBusyRef.current = hotpBusyId;

  const handleNextHotp = useCallback(
    async (entryId: string) => {
      if (hotpBusyRef.current) return;
      setHotpBusyId(entryId);
      setActionError(null);
      try {
        await sendExtensionMessage({ type: 'GENERATE_CODE_FOR_ENTRY', entryId });
        await refreshState();
      } catch (err) {
        setActionError(translateError(tRef.current, err));
      } finally {
        setHotpBusyId(null);
      }
    },
    [refreshState],
  );

  const handleTriggerNextHotp = useCallback(
    (entryId: string) => {
      void handleNextHotp(entryId);
    },
    [handleNextHotp],
  );

  const handleLockVault = useCallback(async () => {
    try {
      setActionError(null);
      clearTotpKeyCache();
      await sendExtensionMessage({ type: 'LOCK_VAULT' });
      await refreshState();
    } catch (err) {
      setActionError(translateError(tRef.current, err));
    }
  }, [refreshState]);

  const activeSpaces = useMemo(
    () => (snapshot ? snapshot.payload.spaces.filter((s) => !s.deletedAt) : []),
    [snapshot],
  );

  const spaceCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const entry of unlockedEntries) {
      counts.set(entry.spaceId, (counts.get(entry.spaceId) ?? 0) + 1);
    }
    return counts;
  }, [unlockedEntries]);

  const spacesById = useMemo(
    () => new Map(activeSpaces.map((s) => [s.id, s])),
    [activeSpaces],
  );

  const activeTabDomain = useMemo(
    () => (activeTabUrl ? extractEtldPlusOne(activeTabUrl) : null),
    [activeTabUrl],
  );

  const activeTabOrigin = useMemo(
    () => (activeTabUrl ? extractOrigin(activeTabUrl) : null),
    [activeTabUrl],
  );

  const canEnableActiveOrigin = Boolean(activeTabOrigin && activeTabOrigin.startsWith('https://'));
  const isActiveOriginApproved = Boolean(
    settings?.autoDetectAllSites ||
      (activeTabOrigin && settings?.approvedOrigins.includes(activeTabOrigin)),
  );

  const handleEnableCurrentSiteAutoDetect = async () => {
    if (!activeTabOrigin || !canEnableActiveOrigin) return;
    try {
      setActionError(null);
      setActionNotice(null);
      const granted = await chrome.permissions.request({
        origins: [`${activeTabOrigin}/*`],
      });
      if (!granted) return;
      await sendExtensionMessage({
        type: 'REGISTER_ORIGIN_SCRIPT',
        origin: activeTabOrigin,
      });
      await sendExtensionMessage({ type: 'TRIGGER_ACTIVE_TAB_SCAN' }).catch(() => undefined);
      await refreshState();
    } catch (err) {
      setActionError(translateError(t, err));
    }
  };

  const openOptions = () => {
    void chrome.runtime.openOptionsPage();
  };

  const openPasskeyUnlock = () => {
    if (typeof chrome !== 'undefined' && chrome.tabs?.create && chrome.runtime?.getURL) {
      void chrome.tabs.create({ url: chrome.runtime.getURL('options.html?unlock=passkey') });
      return;
    }
    openOptions();
  };

  const openImportOptions = () => {
    const url = chrome.runtime.getURL('options.html#import');
    void chrome.tabs.create({ url });
  };

  if (loadError) {
    return (
      <div className="flex h-[560px] flex-col items-center justify-center gap-3 bg-[var(--zl-bg)] px-6 text-center text-[var(--zl-text)]">
        <ZeroLatchLogo size={40} />
        <p className="text-xs text-[var(--zl-danger)]">{loadError}</p>
        <button
          type="button"
          onClick={() => void refreshState()}
          className="rounded-[8px] bg-[var(--zl-accent)] px-3 py-1.5 text-xs font-semibold text-white transition active:scale-[0.985]"
        >
          {t.common.retry}
        </button>
      </div>
    );
  }

  if (!status) {
    return (
      <div
        aria-label={t.common.loading}
        className="flex h-[560px] items-center justify-center bg-[var(--zl-bg)]"
      >
        <ZeroLatchLogo size={36} className="animate-pulse" />
      </div>
    );
  }

  // --- Onboarding (Centered Hero Card) ---
  if (!status.initialized) {
    const strength = evaluatePasswordStrength(password);
    const strengthColor =
      strength === 3
        ? 'var(--zl-success)'
        : strength === 2
          ? 'var(--zl-warning)'
          : 'var(--zl-danger)';
    const strengthText =
      strength === 3
        ? t.auth.strengthStrong
        : strength === 2
          ? t.auth.strengthFair
          : t.auth.strengthWeak;

    return (
      <div className="flex h-[560px] flex-col bg-[var(--zl-bg)] text-[var(--zl-text)]">
        <div className="zl-fade-up flex flex-1 flex-col items-center justify-center overflow-y-auto px-5 py-4">
          <ZeroLatchLogo size={48} />
          <h1 className="mt-3 text-base font-semibold tracking-tight">{t.auth.createTitle}</h1>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.auth.createSubtitle}</p>

          {!restoreOpen ? (
            <form
              onSubmit={(e) => void handleCreateVault(e)}
              className="mt-5 w-full rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 shadow-sm"
            >
              <div className="flex flex-col gap-3">
                <label className="flex flex-col gap-1">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                      {t.auth.masterPassword}
                    </span>
                    {password.length > 0 && (
                      <span style={{ color: strengthColor }} className="text-[10px] font-medium">
                        {strengthText}
                      </span>
                    )}
                  </div>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      autoFocus
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={t.auth.min8Chars}
                      className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                      aria-label={showPassword ? t.qrModal.hide : t.qrModal.show}
                    >
                      {showPassword ? (
                        <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                      ) : (
                        <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                      )}
                    </button>
                  </div>
                  <div className="mt-0.5 grid grid-cols-3 gap-1">
                    {[1, 2, 3].map((step) => (
                      <div
                        key={step}
                        className="h-1 rounded-full transition-colors"
                        style={{
                          backgroundColor:
                            strength >= step ? strengthColor : 'var(--zl-border)',
                        }}
                      />
                    ))}
                  </div>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.auth.confirmPassword}
                  </span>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                </label>

                {authError && (
                  <p
                    key={authErrorTick}
                    style={{
                      backgroundColor: 'var(--zl-danger-bg)',
                      borderColor: 'var(--zl-danger-border)',
                      color: 'var(--zl-danger)',
                    }}
                    className="zl-shake rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                  >
                    {authError}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="mt-1 rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
                >
                  {busy ? t.auth.creatingCta : t.auth.createCta}
                </button>
              </div>
            </form>
          ) : (
            <form
              onSubmit={(e) => void handleRestoreVault(e)}
              className="mt-5 w-full rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 shadow-sm"
            >
              <div className="flex flex-col gap-3">
                <div className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.auth.restoreFileLabel}
                  </span>
                  <label className="inline-flex cursor-pointer items-center justify-between gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)]">
                    <span className="truncate">
                      {restoreFileName || t.auth.restoreChooseFile}
                    </span>
                    <Upload className="h-3.5 w-3.5 shrink-0 text-[var(--zl-accent)]" strokeWidth={1.5} />
                    <input
                      type="file"
                      accept=".json,.enc.json,application/json"
                      className="hidden"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        e.target.value = '';
                        void handleRestoreFile(file);
                      }}
                    />
                  </label>
                </div>

                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                    {t.auth.restorePasswordLabel}
                  </span>
                  <div className="relative">
                    <input
                      type={showRestorePassword ? 'text' : 'password'}
                      required
                      value={restorePassword}
                      onChange={(e) => setRestorePassword(e.target.value)}
                      className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowRestorePassword((v) => !v)}
                      className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                      aria-label={showRestorePassword ? t.qrModal.hide : t.qrModal.show}
                    >
                      {showRestorePassword ? (
                        <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                      ) : (
                        <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                      )}
                    </button>
                  </div>
                </label>

                {authError && (
                  <p
                    key={authErrorTick}
                    style={{
                      backgroundColor: 'var(--zl-danger-bg)',
                      borderColor: 'var(--zl-danger-border)',
                      color: 'var(--zl-danger)',
                    }}
                    className="zl-shake rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                  >
                    {authError}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={busy || !restoreJson}
                  className="mt-1 rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
                >
                  {busy ? t.auth.restoringCta : t.auth.restoreCta}
                </button>
              </div>
            </form>
          )}

          <button
            type="button"
            onClick={() => {
              setRestoreOpen((v) => !v);
              setAuthError(null);
            }}
            className="mt-3 text-xs font-medium text-[var(--zl-accent)] hover:underline"
          >
            {restoreOpen ? t.common.back : t.auth.restoreToggle}
          </button>
        </div>

        <footer className="flex items-center justify-between border-t border-[var(--zl-border)] bg-[var(--zl-surface)] px-4 py-2.5">
          <span className="zl-tabular text-[11px] text-[var(--zl-text-muted)]">
            v{BRAND.version} · {t.auth.footerKdf}
          </span>
          <GitHubPill />
        </footer>
      </div>
    );
  }

  // --- Locked Screen (Centered Hero Card) ---
  if (status.locked || !snapshot) {
    return (
      <div className="flex h-[560px] flex-col bg-[var(--zl-bg)] text-[var(--zl-text)]">
        <div className="flex items-center justify-end px-3.5 pt-3">
          <button
            type="button"
            onClick={openOptions}
            className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-95"
            title={t.common.settings}
          >
            <Settings className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>

        <div className="zl-fade-up flex flex-1 flex-col items-center justify-center px-5 pb-4">
          <ZeroLatchLogo size={48} />
          <h1 className="mt-3 text-base font-semibold tracking-tight">{t.auth.lockedTitle}</h1>
          <p className="mt-0.5 text-xs text-[var(--zl-text-muted)]">{t.auth.lockedSubtitle}</p>

          <form
            onSubmit={(e) => void handleUnlock(e)}
            className="mt-5 w-full rounded-[12px] border border-[var(--zl-border)] bg-[var(--zl-surface)] p-4 shadow-sm"
          >
            <div className="flex flex-col gap-3">
              <label className="flex flex-col gap-1">
                <span className="text-[11px] font-medium text-[var(--zl-text-muted)]">
                  {t.auth.masterPassword}
                </span>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    autoFocus
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] py-2 pr-9 pl-3 text-xs focus:border-[var(--zl-accent)] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]"
                    aria-label={showPassword ? t.qrModal.hide : t.qrModal.show}
                  >
                    {showPassword ? (
                      <EyeOff className="h-3.5 w-3.5" strokeWidth={1.5} />
                    ) : (
                      <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
                    )}
                  </button>
                </div>
              </label>

              {authError && (
                <p
                  key={authErrorTick}
                  style={{
                    backgroundColor: 'var(--zl-danger-bg)',
                    borderColor: 'var(--zl-danger-border)',
                    color: 'var(--zl-danger)',
                  }}
                  className="zl-shake rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                >
                  {authError}
                </p>
              )}

              <button
                type="submit"
                disabled={busy}
                className="rounded-[8px] bg-[var(--zl-accent)] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[var(--zl-accent-hover)] active:scale-[0.985] disabled:opacity-60"
              >
                {busy ? t.common.unlocking : t.common.unlock}
              </button>

              {status.hasPrfSlot && (
                <>
                  <div className="border-t border-[var(--zl-border)]" />
                  <button
                    type="button"
                    onClick={openPasskeyUnlock}
                    className="flex w-full items-center justify-center gap-2 rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-3 py-2 text-xs font-medium text-[var(--zl-text)] transition hover:bg-[var(--zl-surface-hover)] active:scale-[0.985]"
                  >
                    <Fingerprint className="h-4 w-4 text-[var(--zl-accent)]" strokeWidth={1.5} />
                    {t.auth.passkeyTab}
                  </button>
                </>
              )}
            </div>
          </form>
        </div>

        <footer className="flex items-center justify-between border-t border-[var(--zl-border)] bg-[var(--zl-surface)] px-4 py-2.5">
          <span className="zl-tabular text-[11px] text-[var(--zl-text-muted)]">
            v{BRAND.version} · {t.auth.footerRam}
          </span>
          <GitHubPill />
        </footer>
      </div>
    );
  }

  const privacyBlur = settings?.privacyBlur ?? false;

  return (
    <div className="flex h-[560px] flex-col bg-[var(--zl-bg)] text-[var(--zl-text)]">
      {/* Header */}
      <header className="flex items-center justify-between gap-2 border-b border-[var(--zl-border)] bg-[var(--zl-surface)] px-3.5 py-2.5">
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          <div className="shrink-0">
            <ZeroLatchLogo size={28} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-semibold tracking-tight">{BRAND.name}</span>
              {snapshot.syncStatus.connectedAccounts.length > 0 && (
                <button
                  type="button"
                  disabled={syncing || snapshot.syncStatus.status === 'syncing'}
                  onClick={() => void handleSyncNow()}
                  style={{
                    backgroundColor: 'var(--zl-success-bg)',
                    borderColor: 'var(--zl-success-border)',
                    color: 'var(--zl-success)',
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border px-1.5 py-0.5 text-[10px] font-medium transition hover:opacity-85 disabled:opacity-60"
                >
                  {syncing || snapshot.syncStatus.status === 'syncing' ? (
                    <RefreshCw className="h-2.5 w-2.5 animate-spin" strokeWidth={1.5} />
                  ) : (
                    <Cloud className="h-2.5 w-2.5" strokeWidth={1.5} />
                  )}
                  {t.common.sync}
                </button>
              )}
            </div>
            {activeTabDomain && (
              <div className="flex min-w-0 items-center gap-1.5">
                {isActiveOriginApproved && (
                  <span
                    className="h-1.5 w-1.5 shrink-0 rounded-full"
                    style={{ backgroundColor: 'var(--zl-success)' }}
                    title={t.popup.autoDetectActive}
                  />
                )}
                <p
                  className="truncate text-[10px] text-[var(--zl-text-muted)]"
                  title={isActiveOriginApproved ? t.popup.autoDetectActive : activeTabDomain}
                >
                  {activeTabDomain}
                </p>
                {canEnableActiveOrigin && !isActiveOriginApproved && (
                  <button
                    type="button"
                    onClick={() => void handleEnableCurrentSiteAutoDetect()}
                    className="shrink-0 whitespace-nowrap rounded-[4px] border border-[var(--zl-border)] bg-[var(--zl-bg)] px-1.5 py-0 text-[9px] font-medium text-[var(--zl-accent)] transition hover:bg-[var(--zl-surface-hover)] active:scale-95"
                  >
                    + {t.popup.enableAutoDetectShort}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            onClick={() => void togglePrivacyBlur()}
            className={`rounded-[8px] p-1.5 transition hover:bg-[var(--zl-surface-hover)] active:scale-95 ${
              privacyBlur
                ? 'text-[var(--zl-accent)]'
                : 'text-[var(--zl-text-muted)] hover:text-[var(--zl-text)]'
            }`}
            title={privacyBlur ? t.popup.privacyBlurOff : t.popup.privacyBlurOn}
            aria-label={privacyBlur ? t.popup.privacyBlurOff : t.popup.privacyBlurOn}
            aria-pressed={privacyBlur}
          >
            {privacyBlur ? (
              <EyeOff className="h-4 w-4" strokeWidth={1.5} />
            ) : (
              <Eye className="h-4 w-4" strokeWidth={1.5} />
            )}
          </button>
          <button
            type="button"
            onClick={() => setAddOpen(true)}
            className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-95"
            title={t.common.add}
            aria-label={t.common.add}
          >
            <Plus className="h-4 w-4" strokeWidth={1.5} />
          </button>
          <button
            type="button"
            onClick={() => void handleLockVault()}
            className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-warning)] active:scale-95"
            title={t.common.lock}
            aria-label={t.common.lock}
          >
            <Lock className="h-4 w-4" strokeWidth={1.5} />
          </button>
          <button
            type="button"
            onClick={openOptions}
            className="rounded-[8px] p-1.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-95"
            title={t.common.settings}
            aria-label={t.common.settings}
          >
            <Settings className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>
      </header>

      {actionError && (
        <div
          style={{
            backgroundColor: 'var(--zl-danger-bg)',
            borderColor: 'var(--zl-danger-border)',
            color: 'var(--zl-danger)',
          }}
          className="mx-3.5 mt-2 flex items-center justify-between gap-2 rounded-[8px] border px-2.5 py-1.5 text-[11px]"
        >
          <span className="truncate">{actionError}</span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            aria-label={t.common.close}
            className="shrink-0 rounded-[4px] p-0.5 hover:bg-black/10"
          >
            <X className="h-3 w-3" strokeWidth={1.5} />
          </button>
        </div>
      )}

      {actionNotice && (
        <div
          style={{
            backgroundColor: 'var(--zl-warning-bg)',
            borderColor: 'var(--zl-warning-border)',
            color: 'var(--zl-warning)',
          }}
          className="mx-3.5 mt-2 flex items-center justify-between gap-2 rounded-[8px] border px-2.5 py-1.5 text-[11px]"
        >
          <span className="truncate">{actionNotice}</span>
          <button
            type="button"
            onClick={() => setActionNotice(null)}
            aria-label={t.common.close}
            className="shrink-0 rounded-[4px] p-0.5 hover:bg-black/10"
          >
            <X className="h-3 w-3" strokeWidth={1.5} />
          </button>
        </div>
      )}

      {/* Space pills & Search */}
      <div className="flex flex-col gap-2 border-b border-[var(--zl-border)] px-3.5 py-2.5">
        <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
          <button
            type="button"
            aria-pressed={selectedSpaceId === 'all'}
            onClick={() => {
              setSelectedSpaceId('all');
              setSelectedIndex(0);
            }}
            className={`shrink-0 rounded-[8px] border px-2.5 py-1 text-[11px] font-medium transition active:scale-95 ${
              selectedSpaceId === 'all'
                ? 'border-[var(--zl-accent)] bg-[var(--zl-accent)] text-white'
                : 'border-[var(--zl-border)] bg-[var(--zl-surface)] text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]'
            }`}
          >
            {t.common.all} ({unlockedEntries.length})
          </button>
          {activeSpaces.map((sp) => (
            <button
              key={sp.id}
              type="button"
              aria-pressed={selectedSpaceId === sp.id}
              onClick={() => {
                setSelectedSpaceId(sp.id);
                setSelectedIndex(0);
              }}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-[8px] border px-2.5 py-1 text-[11px] font-medium transition active:scale-95 ${
                selectedSpaceId === sp.id
                  ? 'border-[var(--zl-accent)] bg-[var(--zl-accent)] text-white'
                  : 'border-[var(--zl-border)] bg-[var(--zl-surface)] text-[var(--zl-text-muted)] hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)]'
              }`}
            >
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{
                  backgroundColor: selectedSpaceId === sp.id ? '#ffffff' : sp.colorTag,
                }}
              />
              <span>{sp.label}</span>
              <span className="zl-tabular opacity-75">{spaceCounts.get(sp.id) ?? 0}</span>
            </button>
          ))}
        </div>

        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--zl-text-muted)]"
            strokeWidth={1.5}
          />
          <input
            ref={searchInputRef}
            type="text"
            autoFocus
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder={t.popup.searchPlaceholder}
            className={`w-full rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] py-1.5 pl-8 text-xs text-[var(--zl-text)] placeholder:text-[var(--zl-text-muted)] transition-[border-color,box-shadow] duration-150 focus:border-[var(--zl-accent)] focus:shadow-[0_0_0_3px_var(--zl-accent-glow)] focus:outline-none ${
              search ? 'pr-7' : 'pr-3'
            }`}
          />
          {search && (
            <button
              type="button"
              onClick={() => {
                setSearch('');
                setSelectedIndex(0);
                searchInputRef.current?.focus();
              }}
              aria-label={t.common.close}
              className="zl-pop absolute top-1/2 right-2 -translate-y-1/2 rounded-[4px] p-0.5 text-[var(--zl-text-muted)] transition hover:bg-[var(--zl-surface-hover)] hover:text-[var(--zl-text)] active:scale-90"
            >
              <X className="h-3 w-3" strokeWidth={1.75} />
            </button>
          )}
        </div>
      </div>

      {/* Entry List */}
      <main className="flex-1 overflow-y-auto p-2.5">
        {activeEntries.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 text-center">
            <p className="text-xs font-medium text-[var(--zl-text-muted)]">
              {search ? t.popup.emptySearch : t.popup.emptyVault}
            </p>
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                onClick={() => setAddOpen(true)}
                className="rounded-[8px] bg-[var(--zl-accent)] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[var(--zl-accent-hover)]"
              >
                {t.popup.addKey}
              </button>
              <button
                type="button"
                onClick={openImportOptions}
                className="rounded-[8px] border border-[var(--zl-border)] bg-[var(--zl-surface)] px-3 py-1.5 text-xs font-medium text-[var(--zl-text)] hover:bg-[var(--zl-surface-hover)]"
              >
                {t.popup.importBtn}
              </button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-1.5" role="listbox" aria-label={t.popup.searchPlaceholder}>
            {activeEntries.map((entry, idx) => (
              <EntryRow
                key={entry.id}
                entry={entry}
                index={idx}
                code={codesById[entry.id] ?? '------'}
                nextCode={nextCodesById[entry.id]}
                isSiteMatch={matchedIds.has(entry.id)}
                spaceColorTag={spacesById.get(entry.spaceId)?.colorTag}
                isSelected={idx === selectedIndex}
                isCopied={copiedId === entry.id}
                isHotpBusy={hotpBusyId === entry.id}
                privacyBlur={privacyBlur}
                t={t}
                onSelectIndex={handleSelectIndexFromMouse}
                onCopy={handleCopyEntry}
                onAutofill={handleTriggerAutofill}
                onToggleFavorite={handleToggleFavorite}
                onEdit={setEditEntry}
                onDelete={setDeleteEntry}
                onShowQr={setQrEntry}
                onNextHotp={handleTriggerNextHotp}
                registerRowRef={registerRowRef}
              />
            ))}
          </div>
        )}
      </main>

      <AddEntryDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        spaces={activeSpaces}
        activeTabDomain={activeTabDomain}
        t={t}
        onAdded={refreshState}
      />

      <EditEntryDialog
        entry={editEntry}
        onClose={handleCloseEdit}
        spaces={activeSpaces}
        activeTabDomain={activeTabDomain}
        t={t}
        onSaved={refreshState}
      />

      <DeleteConfirmDialog
        entry={deleteEntry}
        onClose={handleCloseDelete}
        t={t}
        onDeleted={refreshState}
      />

      <QrCodeModal entry={qrEntry} onClose={handleCloseQr} t={t} />
    </div>
  );
}
