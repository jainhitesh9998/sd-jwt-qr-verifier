// QR reading (zxing-wasm) and JPEG 2000 decoding (OpenJPEG). Both WebAssembly binaries are
// inlined and passed in directly, so nothing is ever fetched. This module runs in the worker,
// or on the main thread when a worker is not available.

import { prepareZXingModule, readBarcodes, type ReaderOptions } from 'zxing-wasm/reader';
import zxingWasm from 'zxing-wasm/reader/zxing_reader.wasm';
import openjpegFactory, { type OpenJpegModule } from '@cornerstonejs/codec-openjpeg/decodewasmjs';
import openjpegWasm from '@cornerstonejs/codec-openjpeg/decodewasm';
import { MAX_IMAGE_SIDE } from '../core/limits.ts';

function base64ToBuffer(b64: string): ArrayBuffer {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

const quiet = (): void => {};

let zxingReady: Promise<unknown> | undefined;
function zxing(): Promise<unknown> {
  if (!zxingReady) {
    zxingReady = prepareZXingModule({
      overrides: { wasmBinary: base64ToBuffer(zxingWasm), print: quiet, printErr: quiet } as never,
      fireImmediately: true,
    });
  }
  return zxingReady;
}

let openjpegReady: Promise<OpenJpegModule> | undefined;
function openjpeg(): Promise<OpenJpegModule> {
  if (!openjpegReady) openjpegReady = openjpegFactory({ wasmBinary: base64ToBuffer(openjpegWasm), print: quiet, printErr: quiet });
  return openjpegReady;
}

export function warmUp(): void {
  void zxing();
}

/** One way of looking at a picture: a crop (fractions of the image), a size limit and options. */
export interface Attempt {
  crop: [number, number, number, number];
  maxSide: number;
  binarizer?: 'LocalAverage' | 'GlobalHistogram';
  invert?: boolean;
}

const FULL: [number, number, number, number] = [0, 0, 1, 1];

/** Attempts for a still photo, cheapest and most likely first. */
export function photoPlan(width: number, height: number): Attempt[] {
  const side = Math.max(width, height);
  const plan: Attempt[] = [{ crop: FULL, maxSide: Math.min(side, 1600) }];
  if (side < 700) plan.push({ crop: FULL, maxSide: side * 2 });
  if (side > 1600) plan.push({ crop: FULL, maxSide: Math.min(side, 2600) });
  for (const crop of [
    [0.15, 0.15, 0.7, 0.7],
    [0.4, 0, 0.6, 1],
    [0, 0, 0.6, 1],
    [0, 0, 1, 0.6],
    [0, 0.4, 1, 0.6],
  ] as [number, number, number, number][]) {
    plan.push({ crop, maxSide: 2000 });
  }
  plan.push({ crop: FULL, maxSide: Math.min(side, 1600), binarizer: 'GlobalHistogram' });
  if (side > 1000) plan.push({ crop: FULL, maxSide: 1000 });
  plan.push({ crop: FULL, maxSide: Math.min(side, 2000), invert: true });
  return plan;
}

/** A camera frame (already cropped to the guide square, or the whole frame). */
export function framePlan(): Attempt[] {
  return [{ crop: FULL, maxSide: 1440 }];
}

export interface Pixels {
  width: number;
  height: number;
  data: Uint8ClampedArray;
}

/** Draws the attempt's view of a source onto a canvas and returns its pixels. */
export function renderAttempt(
  source: CanvasImageSource,
  width: number,
  height: number,
  a: Attempt,
  makeCanvas: (w: number, h: number) => OffscreenCanvas | HTMLCanvasElement,
): Pixels {
  const sx = Math.round(a.crop[0] * width);
  const sy = Math.round(a.crop[1] * height);
  const sw = Math.max(1, Math.round(a.crop[2] * width));
  const sh = Math.max(1, Math.round(a.crop[3] * height));
  const scale = a.maxSide / Math.max(sw, sh);
  const dw = Math.max(1, Math.round(sw * scale));
  const dh = Math.max(1, Math.round(sh * scale));
  const canvas = makeCanvas(dw, dh);
  const ctx = canvas.getContext('2d', { willReadFrequently: true }) as CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D | null;
  if (!ctx) throw new Error('no 2D canvas');
  ctx.imageSmoothingEnabled = scale < 1;
  ctx.imageSmoothingQuality = 'high';
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, dw, dh);
  ctx.drawImage(source, sx, sy, sw, sh, 0, 0, dw, dh);
  const img = ctx.getImageData(0, 0, dw, dh);
  return { width: dw, height: dh, data: img.data };
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

/** Reads one QR code from pixels; returns its text or null. */
export async function readQr(px: Pixels, a: Attempt): Promise<string | null> {
  await zxing();
  const options: ReaderOptions = {
    formats: ['QRCode'],
    tryHarder: true,
    tryRotate: true,
    tryInvert: !!a.invert,
    tryDownscale: true,
    maxNumberOfSymbols: 1,
    binarizer: a.binarizer ?? 'LocalAverage',
    textMode: 'Plain',
  };
  const image = new ImageData(px.data as Uint8ClampedArray<ArrayBuffer>, px.width, px.height);
  const results = await readBarcodes(image, options);
  const hit = results.find((r) => r.isValid);
  if (!hit) return null;
  try {
    return utf8.decode(hit.bytes);
  } catch {
    return hit.text;
  }
}

export interface DecodedImage {
  width: number;
  height: number;
  rgba: Uint8ClampedArray<ArrayBuffer>;
}

/** Decodes a JP2 file or JPEG 2000 codestream to RGBA. Sizes were checked from its headers. */
export async function decodeJ2k(bytes: Uint8Array, expectWidth: number, expectHeight: number): Promise<DecodedImage> {
  const m = await openjpeg();
  const d = new m.J2KDecoder();
  try {
    d.getEncodedBuffer(bytes.length).set(bytes);
    d.decode();
    const fi = d.getFrameInfo();
    const { width, height, componentCount: n, bitsPerSample: bps } = fi;
    if (width !== expectWidth || height !== expectHeight || width > MAX_IMAGE_SIDE || height > MAX_IMAGE_SIDE) throw new Error('unexpected image size');
    if (n < 1 || n > 4 || bps < 1 || bps > 16) throw new Error('unsupported image layout');
    const wide = bps > 8;
    const src = d.getDecodedBuffer();
    const count = width * height;
    if (src.length !== count * n * (wide ? 2 : 1)) throw new Error('unexpected decoded size');
    const sample = (i: number): number => {
      let v = wide ? src[i * 2] | (src[i * 2 + 1] << 8) : src[i];
      if (fi.isSigned) {
        const half = 1 << (bps - 1);
        v = ((v << (32 - bps)) >> (32 - bps)) + half;
      }
      return bps > 8 ? v >> (bps - 8) : bps < 8 ? Math.round((v * 255) / ((1 << bps) - 1)) : v;
    };
    const sycc = d.getColorSpace() === 3 && n >= 3;
    const out = new Uint8ClampedArray(count * 4);
    for (let p = 0; p < count; p++) {
      const o = p * 4;
      if (n <= 2) {
        const g = sample(p * n);
        out[o] = g;
        out[o + 1] = g;
        out[o + 2] = g;
        out[o + 3] = n === 2 ? sample(p * n + 1) : 255;
      } else {
        let r = sample(p * n);
        let g = sample(p * n + 1);
        let b = sample(p * n + 2);
        if (sycc) {
          const y = r;
          const cb = g - 128;
          const cr = b - 128;
          r = y + 1.402 * cr;
          g = y - 0.344136 * cb - 0.714136 * cr;
          b = y + 1.772 * cb;
        }
        out[o] = r;
        out[o + 1] = g;
        out[o + 2] = b;
        out[o + 3] = n === 4 ? sample(p * n + 3) : 255;
      }
    }
    return { width, height, rgba: out };
  } finally {
    d.delete();
  }
}
