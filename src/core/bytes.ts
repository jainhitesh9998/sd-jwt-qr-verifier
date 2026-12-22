// Strict byte and text encodings. No DOM access: runs in the browser and under node tests.

export class EncodingError extends Error {
  readonly kind: 'base64url' | 'base64' | 'utf8';
  constructor(kind: 'base64url' | 'base64' | 'utf8', message: string) {
    super(message);
    this.kind = kind;
  }
}

const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function makeTable(alphabet: string): Int16Array {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i++) table[alphabet.charCodeAt(i)] = i;
  return table;
}

const URL_TABLE = makeTable(URL_ALPHABET);
const STD_TABLE = makeTable(STD_ALPHABET);
const ANY_TABLE = (() => {
  const t = makeTable(STD_ALPHABET);
  t['-'.charCodeAt(0)] = 62;
  t['_'.charCodeAt(0)] = 63;
  return t;
})();

function decodeWith(s: string, table: Int16Array, kind: 'base64url' | 'base64', canonical: boolean): Uint8Array {
  const n = s.length;
  if (n % 4 === 1) throw new EncodingError(kind, 'impossible length');
  const out = new Uint8Array(Math.floor((n * 3) / 4));
  let o = 0;
  let i = 0;
  const val = (k: number): number => {
    const c = s.charCodeAt(k);
    const v = c < 128 ? table[c] : -1;
    if (v < 0) throw new EncodingError(kind, `invalid character at ${k}`);
    return v;
  };
  for (; i + 4 <= n; i += 4) {
    const v = (val(i) << 18) | (val(i + 1) << 12) | (val(i + 2) << 6) | val(i + 3);
    out[o++] = (v >> 16) & 255;
    out[o++] = (v >> 8) & 255;
    out[o++] = v & 255;
  }
  const rest = n - i;
  if (rest === 2) {
    const a = val(i);
    const b = val(i + 1);
    if (canonical && (b & 15) !== 0) throw new EncodingError(kind, 'non-canonical trailing bits');
    out[o++] = ((a << 2) | (b >> 4)) & 255;
  } else if (rest === 3) {
    const a = val(i);
    const b = val(i + 1);
    const c = val(i + 2);
    if (canonical && (c & 3) !== 0) throw new EncodingError(kind, 'non-canonical trailing bits');
    out[o++] = ((a << 2) | (b >> 4)) & 255;
    out[o++] = ((b << 4) | (c >> 2)) & 255;
  }
  return out.subarray(0, o);
}

/** RFC 7515 base64url: URL alphabet, no padding, canonical trailing bits. */
export function b64urlDecode(s: string): Uint8Array {
  return decodeWith(s, URL_TABLE, 'base64url', true);
}

/** RFC 4648 base64 with the standard alphabet and required padding, canonical (used by x5c). */
export function b64Decode(s: string): Uint8Array {
  if (s.length % 4 !== 0) throw new EncodingError('base64', 'length is not a multiple of 4');
  let body = s;
  if (body.endsWith('==')) body = body.slice(0, -2);
  else if (body.endsWith('=')) body = body.slice(0, -1);
  if (body.includes('=')) throw new EncodingError('base64', 'padding in the middle');
  return decodeWith(body, STD_TABLE, 'base64', true);
}

/** Lenient base64 for image payloads: either alphabet, optional padding. Still rejects foreign characters. */
export function b64DecodeAny(s: string): Uint8Array {
  let body = s;
  while (body.endsWith('=')) body = body.slice(0, -1);
  if (s.length - body.length > 2) throw new EncodingError('base64', 'too much padding');
  return decodeWith(body, ANY_TABLE, 'base64', false);
}

export function b64urlEncode(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += URL_ALPHABET[(v >> 18) & 63] + URL_ALPHABET[(v >> 12) & 63] + URL_ALPHABET[(v >> 6) & 63] + URL_ALPHABET[v & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const v = bytes[i] << 16;
    out += URL_ALPHABET[(v >> 18) & 63] + URL_ALPHABET[(v >> 12) & 63];
  } else if (rest === 2) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += URL_ALPHABET[(v >> 18) & 63] + URL_ALPHABET[(v >> 12) & 63] + URL_ALPHABET[(v >> 6) & 63];
  }
  return out;
}

export function b64Encode(bytes: Uint8Array): string {
  const u = b64urlEncode(bytes).replace(/-/g, '+').replace(/_/g, '/');
  return u + '='.repeat((4 - (u.length % 4)) % 4);
}

const fatalDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** Strict UTF-8: rejects invalid sequences; a BOM is kept (and then rejected by the JSON parser). */
export function utf8Decode(bytes: Uint8Array): string {
  try {
    return fatalDecoder.decode(bytes);
  } catch {
    throw new EncodingError('utf8', 'invalid UTF-8');
  }
}

export function utf8Encode(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

/** Bytes of a string that is known to be ASCII (checked by the caller). */
export function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 127) throw new EncodingError('utf8', 'not ASCII');
    out[i] = c;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function startsWith(bytes: Uint8Array, prefix: ArrayLike<number>, offset = 0): boolean {
  if (offset < 0 || offset + prefix.length > bytes.length) return false;
  for (let i = 0; i < prefix.length; i++) if (bytes[offset + i] !== prefix[i]) return false;
  return true;
}

export function toHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

/** A copy with its own ArrayBuffer, as WebCrypto and postMessage expect. */
export function copyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', copyBytes(bytes)));
}

export async function digest(alg: 'SHA-256' | 'SHA-384' | 'SHA-512', bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(alg, copyBytes(bytes)));
}
