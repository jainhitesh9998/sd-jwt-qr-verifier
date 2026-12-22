// Working out what a dropped or pasted item is from its content, not its name.

import { startsWith } from './bytes.ts';
import { looksLikeKeyText } from './keys.ts';
import { looksLikeSdJwt } from './sdjwt.ts';

export type InputKind = 'image' | 'key' | 'token' | 'unknown';

const decoder = new TextDecoder('utf-8', { fatal: true });

export function isImageBytes(b: Uint8Array): boolean {
  if (startsWith(b, [0xff, 0xd8, 0xff])) return true; // JPEG
  if (startsWith(b, [0x89, 0x50, 0x4e, 0x47])) return true; // PNG
  if (startsWith(b, [0x47, 0x49, 0x46, 0x38])) return true; // GIF
  if (startsWith(b, [0x42, 0x4d])) return true; // BMP
  if (startsWith(b, [0x52, 0x49, 0x46, 0x46]) && startsWith(b, [0x57, 0x45, 0x42, 0x50], 8)) return true; // WebP
  if (startsWith(b, [0x49, 0x49, 0x2a, 0x00]) || startsWith(b, [0x4d, 0x4d, 0x00, 0x2a])) return true; // TIFF
  if (startsWith(b, [0x66, 0x74, 0x79, 0x70], 4)) {
    // ISO base media: HEIC, HEIF, AVIF photos from phones
    const brand = String.fromCharCode(...b.subarray(8, 12));
    return ['heic', 'heix', 'hevc', 'heim', 'heis', 'mif1', 'msf1', 'avif', 'avis'].includes(brand);
  }
  return false;
}

export function classifyText(text: string): InputKind {
  if (looksLikeSdJwt(text)) return 'token';
  if (looksLikeKeyText(text)) return 'key';
  return 'unknown';
}

export function classifyBytes(b: Uint8Array): InputKind {
  if (isImageBytes(b)) return 'image';
  if (b.length > 0 && b[0] === 0x30) return 'key'; // DER certificate or public key
  let text: string;
  try {
    text = decoder.decode(b.subarray(0, Math.min(b.length, 300 * 1024)));
  } catch {
    return 'unknown';
  }
  return classifyText(text);
}
