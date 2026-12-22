// QR fixtures: byte-mode QR codes as PNG, a whole-card "photo" with rotation and tilt, and a
// Y4M video for Chrome's fake camera.

import QRCode from 'qrcode';
import { PNG } from 'pngjs';

export interface QrMatrix {
  size: number;
  version: number;
  dark: (x: number, y: number) => boolean;
}

export function qrMatrix(text: string, version: number | undefined = 38, ecl: 'L' | 'M' | 'Q' | 'H' = 'M'): QrMatrix {
  const qr = QRCode.create([{ data: Buffer.from(text, 'utf8'), mode: 'byte' }], { version, errorCorrectionLevel: ecl });
  const size = qr.modules.size;
  return { size, version: qr.version, dark: (x, y) => qr.modules.get(y, x) === 1 };
}

export interface Raster {
  width: number;
  height: number;
  /** greyscale, 0 black .. 255 white */
  data: Uint8Array;
}

export function rasteriseQr(m: QrMatrix, scale: number, margin = 4): Raster {
  const width = (m.size + margin * 2) * scale;
  const data = new Uint8Array(width * width).fill(255);
  for (let y = 0; y < m.size; y++) {
    for (let x = 0; x < m.size; x++) {
      if (!m.dark(x, y)) continue;
      for (let dy = 0; dy < scale; dy++) {
        const row = ((y + margin) * scale + dy) * width + (x + margin) * scale;
        data.fill(0, row, row + scale);
      }
    }
  }
  return { width, height: width, data };
}

export function pngFromGrey(r: Raster): Uint8Array {
  const png = new PNG({ width: r.width, height: r.height });
  for (let i = 0; i < r.width * r.height; i++) {
    const v = r.data[i];
    png.data[i * 4] = v;
    png.data[i * 4 + 1] = v;
    png.data[i * 4 + 2] = v;
    png.data[i * 4 + 3] = 255;
  }
  return new Uint8Array(PNG.sync.write(png));
}

export function qrPng(text: string, scale = 4, version: number | undefined = 38, ecl: 'L' | 'M' | 'Q' | 'H' = 'M'): Uint8Array {
  return pngFromGrey(rasteriseQr(qrMatrix(text, version, ecl), scale));
}

/**
 * A photo of a whole card: grey table, white card, QR on the card's right side, the card
 * rotated by `degrees` and slightly sheared, sampled bilinearly into a large image.
 */
export function cardPhoto(text: string, opts: { degrees?: number; shear?: number; width?: number; height?: number; scale?: number } = {}): Uint8Array {
  const W = opts.width ?? 2400;
  const H = opts.height ?? 1700;
  const qr = rasteriseQr(qrMatrix(text), opts.scale ?? 5, 2);
  const cardW = Math.round(qr.width * 1.75);
  const cardH = Math.round(qr.height * 1.12);
  const card = new Uint8Array(cardW * cardH).fill(250);
  // a few grey bars where printed text would be, and the QR on the right
  for (let i = 0; i < 6; i++) {
    const y0 = Math.round(cardH * (0.15 + i * 0.12));
    for (let y = y0; y < y0 + Math.round(cardH * 0.04); y++) card.fill(150, y * cardW + Math.round(cardW * 0.05), y * cardW + Math.round(cardW * 0.35));
  }
  const ox = cardW - qr.width - Math.round(cardW * 0.03);
  const oy = Math.round((cardH - qr.height) / 2);
  for (let y = 0; y < qr.height; y++) card.set(qr.data.subarray(y * qr.width, (y + 1) * qr.width), (oy + y) * cardW + ox);

  const a = ((opts.degrees ?? 12) * Math.PI) / 180;
  const sh = opts.shear ?? 0.06;
  const cos = Math.cos(a);
  const sin = Math.sin(a);
  const cx = W / 2;
  const cy = H / 2;
  const png = new PNG({ width: W, height: H });
  const sample = (x: number, y: number): number => {
    const x0 = Math.floor(x);
    const y0 = Math.floor(y);
    if (x0 < 0 || y0 < 0 || x0 + 1 >= cardW || y0 + 1 >= cardH) return -1;
    const fx = x - x0;
    const fy = y - y0;
    const p = (xx: number, yy: number): number => card[yy * cardW + xx];
    return (p(x0, y0) * (1 - fx) + p(x0 + 1, y0) * fx) * (1 - fy) + (p(x0, y0 + 1) * (1 - fx) + p(x0 + 1, y0 + 1) * fx) * fy;
  };
  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      // inverse of: shear, then rotate, around the image centre
      const dx = x - cx;
      const dy = y - cy;
      const rx = cos * dx + sin * dy;
      const ry = -sin * dx + cos * dy;
      const ux = rx - sh * ry;
      const v = sample(ux + cardW / 2, ry + cardH / 2);
      const i = (y * W + x) * 4;
      const grey = v < 0 ? 120 + ((x * 7 + y * 3) % 9) : v;
      png.data[i] = grey;
      png.data[i + 1] = grey;
      png.data[i + 2] = v < 0 ? grey + 6 : grey;
      png.data[i + 3] = 255;
    }
  }
  return new Uint8Array(PNG.sync.write(png));
}

/** A short Y4M (4:2:0) video showing the QR centred, for --use-file-for-fake-video-capture. */
export function y4mVideo(text: string, width = 1920, height = 1080, frames = 4): Buffer {
  const qr = rasteriseQr(qrMatrix(text), Math.floor((height * 0.9) / (qrMatrix(text).size + 8)));
  const y = new Uint8Array(width * height).fill(200);
  const ox = Math.floor((width - qr.width) / 2);
  const oy = Math.floor((height - qr.height) / 2);
  for (let r = 0; r < qr.height; r++) y.set(qr.data.subarray(r * qr.width, (r + 1) * qr.width), (oy + r) * width + ox);
  const chroma = new Uint8Array((width / 2) * (height / 2)).fill(128);
  const header = Buffer.from(`YUV4MPEG2 W${width} H${height} F10:1 Ip A1:1 C420jpeg\n`);
  const parts: Buffer[] = [header];
  for (let f = 0; f < frames; f++) parts.push(Buffer.from('FRAME\n'), Buffer.from(y), Buffer.from(chroma), Buffer.from(chroma));
  return Buffer.concat(parts);
}
