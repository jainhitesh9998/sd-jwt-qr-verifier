// Generated image fixtures: plain gradients (never faces), encoded as PNG, JPEG 2000
// codestream, JP2 file, and wrapped in ISO/IEC 39794-5 and 19794-5 records.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { PNG } from 'pngjs';

const require = createRequire(import.meta.url);

interface J2KEncoder {
  getDecodedBuffer(info: object): Uint8Array;
  setQuality(lossless: boolean, quality: number): void;
  setCompressionRatio(layer: number, ratio: number): void;
  setDecompositions(n: number): void;
  encode(): void;
  getEncodedBuffer(): Uint8Array;
  delete(): void;
}
interface J2KDecoder {
  getEncodedBuffer(n: number): Uint8Array;
  decode(): void;
  getDecodedBuffer(): Uint8Array;
  getFrameInfo(): { width: number; height: number; componentCount: number; bitsPerSample: number };
  delete(): void;
}
interface OpenJpegModule {
  J2KEncoder: new () => J2KEncoder;
  J2KDecoder: new () => J2KDecoder;
}

let modulePromise: Promise<OpenJpegModule> | undefined;
export function openjpeg(): Promise<OpenJpegModule> {
  if (!modulePromise) {
    const dir = require.resolve('@cornerstonejs/codec-openjpeg').replace(/openjpegjs\.js$/, '');
    const factory = require(`${dir}openjpegwasm.js`) as (o: object) => Promise<OpenJpegModule>;
    modulePromise = factory({ wasmBinary: readFileSync(`${dir}openjpegwasm.wasm`), print: () => {}, printErr: () => {} });
  }
  return modulePromise;
}

/** A plain diagonal gradient, greyscale or RGB, as interleaved samples. */
export function gradient(width: number, height: number, components: 1 | 3): Uint8Array {
  const out = new Uint8Array(width * height * components);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const v = Math.round(((x / (width - 1)) * 0.6 + (y / (height - 1)) * 0.4) * 255);
      for (let c = 0; c < components; c++) out[(y * width + x) * components + c] = c === 0 ? v : c === 1 ? 255 - v : 128;
    }
  }
  return out;
}

export async function encodeJ2k(width: number, height: number, components: 1 | 3, ratio = 12): Promise<Uint8Array> {
  const m = await openjpeg();
  const enc = new m.J2KEncoder();
  const raw = enc.getDecodedBuffer({ width, height, bitsPerSample: 8, componentCount: components, isSigned: false, isUsingColorTransform: components === 3 });
  raw.set(gradient(width, height, components));
  enc.setQuality(false, 0);
  enc.setCompressionRatio(0, ratio);
  enc.setDecompositions(3);
  enc.encode();
  const out = enc.getEncodedBuffer().slice();
  enc.delete();
  return out;
}

function u32(n: number): number[] {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}
function u16(n: number): number[] {
  return [(n >>> 8) & 255, n & 255];
}
function box(type: string, body: ArrayLike<number>): Uint8Array {
  const out = new Uint8Array(8 + body.length);
  out.set(u32(8 + body.length), 0);
  out.set([...type].map((c) => c.charCodeAt(0)), 4);
  out.set(body, 8);
  return out;
}
function concat(...parts: ArrayLike<number>[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** Wraps a codestream in a minimal JP2 file (signature, ftyp, jp2h with ihdr and colr, jp2c). */
export function jp2File(codestream: Uint8Array, width: number, height: number, components: 1 | 3): Uint8Array {
  const sig = box('jP  ', [0x0d, 0x0a, 0x87, 0x0a]);
  const ftyp = box('ftyp', [...'jp2 '].map((c) => c.charCodeAt(0)).concat([0, 0, 0, 0], [...'jp2 '].map((c) => c.charCodeAt(0))));
  const ihdr = box('ihdr', [...u32(height), ...u32(width), ...u16(components), 7, 7, 0, 0]);
  const colr = box('colr', [1, 0, 0, ...u32(components === 1 ? 17 : 16)]);
  const jp2h = box('jp2h', concat(ihdr, colr));
  return concat(sig, ftyp, jp2h, box('jp2c', codestream));
}

function derLen(n: number): number[] {
  if (n < 0x80) return [n];
  if (n < 0x100) return [0x81, n];
  if (n < 0x10000) return [0x82, n >> 8, n & 255];
  return [0x83, n >> 16, (n >> 8) & 255, n & 255];
}
export function tlv(tag: number, body: ArrayLike<number>): Uint8Array {
  return concat([tag], derLen(body.length), body);
}

/** An ISO/IEC 39794-5 face image data block holding one 2D image. */
export function iso39794Record(image: Uint8Array): Uint8Array {
  const version = tlv(0xa0, concat(tlv(0x80, [3]), tlv(0x81, [0x07, 0xe3])));
  const info = tlv(0xa1, concat(tlv(0xa0, tlv(0x80, [1])), tlv(0xa7, concat(tlv(0x80, [0]), tlv(0x81, [0])))));
  const block2d = tlv(0xa0, concat(tlv(0x80, image), info));
  const representation = tlv(0x30, concat(tlv(0x80, [0]), tlv(0xa1, tlv(0xa0, block2d))));
  return tlv(0x65, concat(version, tlv(0xa1, representation)));
}

/** An ISO/IEC 19794-5:2005 "FAC" record holding one image. */
export function iso19794Record(image: Uint8Array, width: number, height: number): Uint8Array {
  const facial = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  const imageInfo = [1, 1, ...u16(width), ...u16(height), 0, 0, 0, 0, 0, 0];
  const blockLength = 4 + 2 + facial.length + imageInfo.length + image.length;
  const block = concat(u32(blockLength), u16(0), facial, imageInfo, image);
  const total = 14 + block.length;
  return concat([0x46, 0x41, 0x43, 0x00], [0x30, 0x31, 0x30, 0x00], u32(total), u16(1), block);
}

export function pngGradient(width: number, height: number): Uint8Array {
  const png = new PNG({ width, height });
  const g = gradient(width, height, 3);
  for (let i = 0; i < width * height; i++) {
    png.data[i * 4] = g[i * 3];
    png.data[i * 4 + 1] = g[i * 3 + 1];
    png.data[i * 4 + 2] = g[i * 3 + 2];
    png.data[i * 4 + 3] = 255;
  }
  return new Uint8Array(PNG.sync.write(png));
}

/** Just enough of a JPEG (SOI, SOF0) to carry dimensions; not a decodable image. */
export function jpegHeader(width: number, height: number): Uint8Array {
  return new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x4a, 0x46, 0xff, 0xc0, 0x00, 0x0b, 0x08, ...u16(height), ...u16(width), 0x01, 0x01, 0x11, 0x00, 0xff, 0xd9]);
}

/** A greyscale JP2 inside a 39794-5 record, as the photo on a card typically is. */
export async function cardPhotoRecord(width = 48, height = 64, ratio = 12): Promise<Uint8Array> {
  const cs = await encodeJ2k(width, height, 1, ratio);
  return iso39794Record(jp2File(cs, width, height, 1));
}
