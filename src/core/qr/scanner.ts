import type { BarcodeDetector as BarcodeDetectorInstance } from 'barcode-detector/ponyfill';

export type QrImageSource = Parameters<BarcodeDetectorInstance['detect']>[0];

let moduleConfigured = false;
let detectorPromise: Promise<BarcodeDetectorInstance> | null = null;
let ponyfillPromise: Promise<typeof import('barcode-detector/ponyfill')> | null = null;

function loadBarcodeDetectorPonyfill(): Promise<typeof import('barcode-detector/ponyfill')> {
  if (!ponyfillPromise) {
    ponyfillPromise = import('barcode-detector/ponyfill').catch((err) => {
      ponyfillPromise = null;
      throw err;
    });
  }
  return ponyfillPromise;
}

function resolveLocalWasmUrl(): string {
  if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
    return chrome.runtime.getURL('/wasm/zxing_reader.wasm');
  }
  return '/wasm/zxing_reader.wasm';
}

export async function ensureLocalQrWasm(wasmUrl = resolveLocalWasmUrl()): Promise<void> {
  if (moduleConfigured) return;
  const { prepareZXingModule } = await loadBarcodeDetectorPonyfill();
  prepareZXingModule({
    overrides: {
      locateFile: (path: string) => {
        if (path.endsWith('.wasm')) {
          return wasmUrl;
        }
        return path;
      },
    },
  });
  moduleConfigured = true;
}

async function getQrDetector(): Promise<BarcodeDetectorInstance> {
  if (!detectorPromise) {
    detectorPromise = (async () => {
      const { BarcodeDetector } = await loadBarcodeDetectorPonyfill();
      await ensureLocalQrWasm();
      return new BarcodeDetector({ formats: ['qr_code'] });
    })().catch((err) => {
      detectorPromise = null;
      throw err;
    });
  }
  return detectorPromise;
}

export async function decodeQrFromImageSource(
  source: QrImageSource,
): Promise<string[]> {
  const detector = await getQrDetector();
  const results = await detector.detect(source);
  return results
    .map((r) => r.rawValue.trim())
    .filter((value) => value.length > 0);
}

/**
 * Rasterizes an `<img>` onto an opaque white `<canvas>` and decodes it
 * (fixes SVG data URLs and transparent-background QR codes).
 */
export async function decodeQrFromImgElement(img: HTMLImageElement): Promise<string[]> {
  const rect = img.getBoundingClientRect();
  const width = Math.max(240, Math.min(800, Math.round(img.naturalWidth || rect.width || 300)));
  const height = Math.max(240, Math.min(800, Math.round(img.naturalHeight || rect.height || 300)));

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) return [];
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, width, height);
  ctx.drawImage(img, 0, 0, width, height);
  return await decodeQrFromImageSource(canvas);
}

export async function decodeQrFromBlob(blob: Blob): Promise<string[]> {
  const bitmap = await createImageBitmap(blob);
  try {
    return await decodeQrFromImageSource(bitmap);
  } finally {
    bitmap.close();
  }
}

export async function decodeQrFromSvgElement(svg: SVGSVGElement): Promise<string[]> {
  const rect = svg.getBoundingClientRect();
  const width = Math.max(200, Math.round(rect.width || 240));
  const height = Math.max(200, Math.round(rect.height || 240));

  const clone = svg.cloneNode(true) as SVGSVGElement;
  if (!clone.getAttribute('xmlns')) {
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  }
  clone.setAttribute('width', String(width));
  clone.setAttribute('height', String(height));

  const serializer = new XMLSerializer();
  const svgStr = serializer.serializeToString(clone);
  const blob = new Blob([svgStr], { type: 'image/svg+xml;charset=utf-8' });
  const objectUrl = URL.createObjectURL(blob);

  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Failed to rasterize SVG QR code'));
      el.src = objectUrl;
    });

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    if (!ctx) return [];
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);
    return await decodeQrFromImageSource(canvas);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export interface QrCropRect {
  left: number;
  top: number;
  width: number;
  height: number;
  devicePixelRatio: number;
}

/**
 * Decodes a QR code from a tab screenshot data URL strictly in RAM via OffscreenCanvas.
 * Never persists the screenshot or cropped image to disk.
 */
export async function decodeQrFromDataUrlRegion(
  screenshotDataUrl: string,
  rect: QrCropRect,
): Promise<string[]> {
  const response = await fetch(screenshotDataUrl);
  const blob = await response.blob();
  const fullBitmap = await createImageBitmap(blob);

  try {
    const dpr = rect.devicePixelRatio > 0 ? rect.devicePixelRatio : 1;
    const pad = Math.round(16 * dpr);

    const sx = Math.max(0, Math.floor(rect.left * dpr) - pad);
    const sy = Math.max(0, Math.floor(rect.top * dpr) - pad);
    const sw = Math.min(fullBitmap.width - sx, Math.ceil(rect.width * dpr) + pad * 2);
    const sh = Math.min(fullBitmap.height - sy, Math.ceil(rect.height * dpr) + pad * 2);

    if (sw <= 16 || sh <= 16) return [];

    const canvas = new OffscreenCanvas(sw, sh);
    const ctx = canvas.getContext('2d');
    if (!ctx) return [];

    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, sw, sh);
    ctx.drawImage(fullBitmap, sx, sy, sw, sh, 0, 0, sw, sh);

    const croppedBitmap = await createImageBitmap(canvas);
    try {
      return await decodeQrFromImageSource(croppedBitmap);
    } finally {
      croppedBitmap.close();
    }
  } finally {
    fullBitmap.close();
  }
}
