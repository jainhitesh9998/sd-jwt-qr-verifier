// Finding the holder's photo in the claims and unwrapping it: a data: URI or base64(url) of a
// JPEG, PNG, WebP or JPEG 2000 image (JP2 file or raw codestream), possibly inside an
// ISO/IEC 39794-5 face image record (DER) or an ISO/IEC 19794-5 "FAC" record. Image sizes are
// read from the headers and capped before anything is decoded. URLs are never loaded.

import { b64DecodeAny, startsWith } from './bytes.ts';
import { DerError, parseDer, walk } from './der.ts';
import { isJsonObject, type JsonObject } from './json.ts';
import { MAX_IMAGE_PIXELS, MAX_IMAGE_SIDE, MAX_PHOTO_BYTES } from './limits.ts';

export type ImageFormat = 'jpeg' | 'png' | 'webp' | 'jp2' | 'j2k';
export type PhotoContainer = 'none' | 'iso39794-5' | 'iso19794-5';

export interface ExtractedImage {
  format: ImageFormat;
  bytes: Uint8Array;
  container: PhotoContainer;
  width: number;
  height: number;
}

export type PhotoErrorKind = 'url' | 'encoding' | 'too-large' | 'unknown-format' | 'malformed' | 'dimensions';

export class PhotoError extends Error {
  readonly kind: PhotoErrorKind;
  constructor(kind: PhotoErrorKind, message: string) {
    super(message);
    this.kind = kind;
  }
}

export const PHOTO_NAMES = ['portrait', 'picture', 'photo', 'face', 'image'];

export interface PhotoClaim {
  /** the top-level claim name holding the photo */
  claim: string;
  /** the nested member name, when the photo is one level down */
  member?: string;
  value: string;
}

function nameRank(name: string): number {
  const n = name.toLowerCase();
  const exact = PHOTO_NAMES.indexOf(n);
  if (exact >= 0) return exact;
  const partial = PHOTO_NAMES.findIndex((p) => n.includes(p));
  return partial >= 0 ? 10 + partial : -1;
}

function bestString(obj: JsonObject): string | undefined {
  const keys = Object.keys(obj).filter((k) => typeof obj[k] === 'string');
  keys.sort((a, b) => {
    const ra = nameRank(a);
    const rb = nameRank(b);
    return (ra < 0 ? 99 : ra) - (rb < 0 ? 99 : rb);
  });
  // prefer a photo-named member, then the longest string (image data is long)
  const named = keys.find((k) => nameRank(k) >= 0);
  if (named) return named;
  let longest: string | undefined;
  for (const k of keys) if (!longest || (obj[k] as string).length > (obj[longest] as string).length) longest = k;
  return longest && (obj[longest] as string).length > 64 ? longest : undefined;
}

/** Finds the photo claim: a top-level string, or a string one level down; the best name wins. */
export function findPhotoClaim(claims: JsonObject): PhotoClaim | undefined {
  const found: { rank: number; photo: PhotoClaim }[] = [];
  const add = (name: string, nested: boolean, photo: PhotoClaim): void => {
    // an exact name ("portrait") beats a longer one ("photo_source"), wherever it is
    const r = nameRank(name);
    if (r >= 0 && photo.value.length > 0) found.push({ rank: r + (nested ? 5 : 0), photo });
  };
  for (const k of Object.keys(claims)) {
    const v = claims[k];
    if (typeof v === 'string') add(k, false, { claim: k, value: v });
    if (!isJsonObject(v)) continue;
    const m = bestString(v);
    if (m) add(k, false, { claim: k, member: m, value: v[m] as string });
    for (const n of Object.keys(v)) if (typeof v[n] === 'string') add(n, true, { claim: k, member: n, value: v[n] as string });
  }
  found.sort((a, b) => a.rank - b.rank);
  return found[0]?.photo;
}

/** Decodes a data: URI or base64/base64url text. Never follows a URL. */
export function decodePhotoString(value: string): Uint8Array {
  const v = value.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) throw new PhotoError('url', 'The card links to a photo on the internet. It was not loaded.');
  let body = v;
  if (/^data:/i.test(v)) {
    const comma = v.indexOf(',');
    if (comma < 0) throw new PhotoError('encoding', 'The photo data is not valid.');
    const meta = v.slice(5, comma).toLowerCase();
    if (!meta.split(';').includes('base64')) throw new PhotoError('encoding', 'The photo is not base64 data.');
    body = v.slice(comma + 1);
  }
  body = body.replace(/\s+/g, '');
  if (body.length > Math.ceil((MAX_PHOTO_BYTES * 4) / 3) + 4) throw new PhotoError('too-large', 'The photo is too large.');
  try {
    return b64DecodeAny(body);
  } catch {
    throw new PhotoError('encoding', 'The photo data is not valid base64.');
  }
}

const JPEG = [0xff, 0xd8, 0xff];
const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const JP2_SIG = [0x00, 0x00, 0x00, 0x0c, 0x6a, 0x50, 0x20, 0x20, 0x0d, 0x0a, 0x87, 0x0a];
const J2K_SOC_SIZ = [0xff, 0x4f, 0xff, 0x51];
const RIFF = [0x52, 0x49, 0x46, 0x46];
const WEBP = [0x57, 0x45, 0x42, 0x50];
const FAC = [0x46, 0x41, 0x43, 0x00];

export function sniffImage(b: Uint8Array, offset = 0): ImageFormat | null {
  if (startsWith(b, JPEG, offset)) return 'jpeg';
  if (startsWith(b, PNG, offset)) return 'png';
  if (startsWith(b, JP2_SIG, offset)) return 'jp2';
  if (startsWith(b, J2K_SOC_SIZ, offset)) return 'j2k';
  if (startsWith(b, RIFF, offset) && startsWith(b, WEBP, offset + 8)) return 'webp';
  return null;
}

function u16(b: Uint8Array, o: number): number {
  if (o + 2 > b.length) throw new PhotoError('malformed', 'truncated image header');
  return (b[o] << 8) | b[o + 1];
}
function u32(b: Uint8Array, o: number): number {
  if (o + 4 > b.length) throw new PhotoError('malformed', 'truncated image header');
  return ((b[o] << 24) >>> 0) + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]);
}
function u16le(b: Uint8Array, o: number): number {
  if (o + 2 > b.length) throw new PhotoError('malformed', 'truncated image header');
  return b[o] | (b[o + 1] << 8);
}
function u24le(b: Uint8Array, o: number): number {
  if (o + 3 > b.length) throw new PhotoError('malformed', 'truncated image header');
  return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16);
}

function pngSize(b: Uint8Array): [number, number] {
  if (u32(b, 8) !== 13 || !startsWith(b, [0x49, 0x48, 0x44, 0x52], 12)) throw new PhotoError('malformed', 'PNG without IHDR');
  return [u32(b, 16), u32(b, 20)];
}

function jpegSize(b: Uint8Array): [number, number] {
  let o = 2;
  while (o + 4 <= b.length) {
    if (b[o] !== 0xff) throw new PhotoError('malformed', 'bad JPEG marker');
    let marker = b[o + 1];
    while (marker === 0xff && o + 2 < b.length) {
      o++;
      marker = b[o + 1];
    }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      o += 2;
      continue;
    }
    if (marker === 0xd9 || marker === 0xda) break;
    const len = u16(b, o + 2);
    if (len < 2) throw new PhotoError('malformed', 'bad JPEG segment');
    const isSof = marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (isSof) return [u16(b, o + 7), u16(b, o + 5)];
    o += 2 + len;
  }
  throw new PhotoError('malformed', 'JPEG without a frame header');
}

function webpSize(b: Uint8Array): [number, number] {
  const chunk = String.fromCharCode(...b.subarray(12, 16));
  if (chunk === 'VP8X') return [u24le(b, 24) + 1, u24le(b, 27) + 1];
  if (chunk === 'VP8L') {
    if (b[20] !== 0x2f) throw new PhotoError('malformed', 'bad WebP lossless header');
    const v = (b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24)) >>> 0;
    return [(v & 0x3fff) + 1, ((v >> 14) & 0x3fff) + 1];
  }
  if (chunk === 'VP8 ') {
    if (!startsWith(b, [0x9d, 0x01, 0x2a], 23)) throw new PhotoError('malformed', 'bad WebP header');
    return [u16le(b, 26) & 0x3fff, u16le(b, 28) & 0x3fff];
  }
  throw new PhotoError('malformed', 'unknown WebP chunk');
}

/**
 * SIZ marker of a JPEG 2000 codestream starting at `o`. Also refuses what would make the
 * decoder allocate far more than the image: many components, subsampling, deep samples, or
 * a huge number of tiles.
 */
function j2kSize(b: Uint8Array, o: number): [number, number] {
  if (!startsWith(b, J2K_SOC_SIZ, o)) throw new PhotoError('malformed', 'JPEG 2000 codestream without SIZ');
  const lsiz = u16(b, o + 4);
  const xsiz = u32(b, o + 8);
  const ysiz = u32(b, o + 12);
  const xo = u32(b, o + 16);
  const yo = u32(b, o + 20);
  const xt = u32(b, o + 24);
  const yt = u32(b, o + 28);
  const xto = u32(b, o + 32);
  const yto = u32(b, o + 36);
  const csiz = u16(b, o + 40);
  if (xo >= xsiz || yo >= ysiz) throw new PhotoError('malformed', 'bad JPEG 2000 image area');
  if (csiz < 1 || csiz > 4) throw new PhotoError('unknown-format', 'JPEG 2000 with an unsupported number of components');
  if (lsiz !== 38 + 3 * csiz) throw new PhotoError('malformed', 'bad JPEG 2000 SIZ length');
  for (let c = 0; c < csiz; c++) {
    const ssiz = b[o + 42 + c * 3];
    const xr = b[o + 43 + c * 3];
    const yr = b[o + 44 + c * 3];
    if (ssiz === undefined || xr === undefined || yr === undefined) throw new PhotoError('malformed', 'truncated JPEG 2000 SIZ');
    if ((ssiz & 0x7f) + 1 > 16) throw new PhotoError('unknown-format', 'JPEG 2000 samples deeper than 16 bits');
    if (xr !== 1 || yr !== 1) throw new PhotoError('unknown-format', 'subsampled JPEG 2000 components');
  }
  if (xt === 0 || yt === 0 || xto > xo || yto > yo) throw new PhotoError('malformed', 'bad JPEG 2000 tiling');
  const tiles = Math.ceil((xsiz - xto) / xt) * Math.ceil((ysiz - yto) / yt);
  if (tiles > 1024) throw new PhotoError('dimensions', 'JPEG 2000 with too many tiles');
  return [xsiz - xo, ysiz - yo];
}

interface Box {
  type: string;
  start: number;
  contentStart: number;
  end: number;
}

function readBoxes(b: Uint8Array, from: number, to: number, max = 256): Box[] {
  const boxes: Box[] = [];
  let o = from;
  while (o < to) {
    if (boxes.length >= max) throw new PhotoError('malformed', 'too many JPEG 2000 boxes');
    if (o + 8 > to) throw new PhotoError('malformed', 'truncated JPEG 2000 box');
    let len = u32(b, o);
    const type = String.fromCharCode(b[o + 4], b[o + 5], b[o + 6], b[o + 7]);
    let header = 8;
    if (len === 1) {
      if (o + 16 > to) throw new PhotoError('malformed', 'truncated JPEG 2000 box');
      const hi = u32(b, o + 8);
      if (hi !== 0) throw new PhotoError('too-large', 'JPEG 2000 box too large');
      len = u32(b, o + 12);
      header = 16;
    } else if (len === 0) {
      len = to - o;
    }
    if (len < header || o + len > to) throw new PhotoError('malformed', 'JPEG 2000 box length out of range');
    boxes.push({ type, start: o, contentStart: o + header, end: o + len });
    o += len;
  }
  return boxes;
}

/** Validates a JP2 file's boxes and returns its size (from ihdr, checked against the codestream). */
function jp2Size(b: Uint8Array): [number, number] {
  const boxes = readBoxes(b, 0, b.length);
  if (boxes[0]?.type !== 'jP  ') throw new PhotoError('malformed', 'JP2 without a signature box');
  const jp2h = boxes.find((x) => x.type === 'jp2h');
  const jp2c = boxes.find((x) => x.type === 'jp2c');
  if (!jp2h || !jp2c) throw new PhotoError('malformed', 'JP2 without a header or codestream');
  const inner = readBoxes(b, jp2h.contentStart, jp2h.end);
  const ihdr = inner.find((x) => x.type === 'ihdr');
  if (!ihdr || ihdr.end - ihdr.contentStart < 14) throw new PhotoError('malformed', 'JP2 without an image header');
  const height = u32(b, ihdr.contentStart);
  const width = u32(b, ihdr.contentStart + 4);
  const [cw, ch] = j2kSize(b, jp2c.contentStart);
  if (cw !== width || ch !== height) throw new PhotoError('malformed', 'JP2 header and codestream disagree on size');
  return [width, height];
}

export function imageSize(format: ImageFormat, b: Uint8Array): [number, number] {
  switch (format) {
    case 'png':
      return pngSize(b);
    case 'jpeg':
      return jpegSize(b);
    case 'webp':
      return webpSize(b);
    case 'jp2':
      return jp2Size(b);
    case 'j2k':
      return j2kSize(b, 0);
  }
}

function checkDimensions(w: number, h: number): void {
  if (!(w > 0 && h > 0)) throw new PhotoError('dimensions', 'The photo has no size.');
  if (w > MAX_IMAGE_SIDE || h > MAX_IMAGE_SIDE || w * h > MAX_IMAGE_PIXELS) {
    throw new PhotoError('dimensions', `The photo is too large to show (${w} × ${h}).`);
  }
}

/** The image inside an ISO/IEC 39794-5 face image data block (DER, [APPLICATION 5]). */
function from39794(b: Uint8Array): Uint8Array {
  let root;
  try {
    root = parseDer(b);
  } catch (e) {
    throw new PhotoError('malformed', `The face image record is damaged (${(e as DerError).message}).`);
  }
  if (root.cls !== 1 || root.tag !== 5 || !root.constructed) throw new PhotoError('malformed', 'Not an ISO/IEC 39794-5 face image record.');
  let found: Uint8Array | undefined;
  walk(root, (n) => {
    if (!n.constructed && n.end - n.contentStart > 16 && sniffImage(b, n.contentStart)) {
      found = b.subarray(n.contentStart, n.end);
      return true;
    }
    return false;
  });
  if (!found) throw new PhotoError('malformed', 'The face image record holds no image this page can show.');
  return found;
}

/** The image inside an ISO/IEC 19794-5 "FAC" record. */
function from19794(b: Uint8Array): Uint8Array {
  const version = String.fromCharCode(b[4] ?? 0, b[5] ?? 0, b[6] ?? 0);
  const recordLength = u32(b, 8);
  if (recordLength < 14 || recordLength > b.length) throw new PhotoError('malformed', 'The face record length is wrong.');
  const count = u16(b, 12);
  if (count < 1) throw new PhotoError('malformed', 'The face record holds no image.');
  if (version === '010') {
    // ISO/IEC 19794-5:2005: 14-byte header, 20-byte facial information, 8 bytes per feature
    // point, 12-byte image information, then the image data up to the end of the block
    const blockStart = 14;
    const blockLength = u32(b, blockStart);
    const blockEnd = blockStart + blockLength;
    if (blockLength < 32 || blockEnd > recordLength) throw new PhotoError('malformed', 'The face record block length is wrong.');
    const points = u16(b, blockStart + 4);
    const imageInfo = blockStart + 20 + points * 8;
    const dataStart = imageInfo + 12;
    if (dataStart >= blockEnd) throw new PhotoError('malformed', 'The face record holds no image data.');
    const data = b.subarray(dataStart, blockEnd);
    if (!sniffImage(data)) throw new PhotoError('unknown-format', 'The face record holds an image format this page cannot show.');
    return data;
  }
  // other versions: find the image by its signature within the record, after the header
  for (let o = 14; o < recordLength - 16; o++) {
    if (sniffImage(b, o)) return b.subarray(o, recordLength);
  }
  throw new PhotoError('unknown-format', 'The face record holds no image this page can show.');
}

/** Unwraps a container if present, identifies the image and checks its size. */
export function extractImage(bytes: Uint8Array): ExtractedImage {
  if (bytes.length > MAX_PHOTO_BYTES) throw new PhotoError('too-large', 'The photo is too large.');
  let container: PhotoContainer = 'none';
  let img = bytes;
  if (bytes.length > 0 && bytes[0] === 0x65) {
    img = from39794(bytes);
    container = 'iso39794-5';
  } else if (startsWith(bytes, FAC)) {
    img = from19794(bytes);
    container = 'iso19794-5';
  }
  const format = sniffImage(img);
  if (!format) throw new PhotoError('unknown-format', 'The photo is in a format this page cannot show.');
  let w: number;
  let h: number;
  try {
    [w, h] = imageSize(format, img);
  } catch (e) {
    if (e instanceof PhotoError) throw e;
    throw new PhotoError('malformed', 'The photo is damaged.');
  }
  checkDimensions(w, h);
  return { format, bytes: img, container, width: w, height: h };
}

export interface PhotoFound {
  claim: PhotoClaim;
  image?: ExtractedImage;
  error?: PhotoError;
}

export function photoFromClaims(claims: JsonObject): PhotoFound | undefined {
  const claim = findPhotoClaim(claims);
  if (!claim) return undefined;
  try {
    return { claim, image: extractImage(decodePhotoString(claim.value)) };
  } catch (e) {
    if (e instanceof PhotoError) return { claim, error: e };
    throw e;
  }
}
