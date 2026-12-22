// Strict parsing of a compact SD-JWT (RFC 9901) and disclosure processing (RFC 9901 section 7.1).

import { asciiBytes, b64urlDecode, b64urlEncode, digest, EncodingError, utf8Decode } from './bytes.ts';
import { hasOwn, isJsonObject, JsonParseError, newObject, parseJsonStrict, type JsonObject, type JsonValue } from './json.ts';
import { MAX_DISCLOSURES, MAX_JSON_DEPTH, MAX_RAW_INPUT_CHARS, MAX_TOKEN_CHARS } from './limits.ts';
import { VerifyError } from './reasons.ts';

export interface Disclosure {
  /** the base64url text exactly as it appears in the SD-JWT */
  raw: string;
  salt: string;
  /** claim name, or null for an array element disclosure */
  name: string | null;
  value: JsonValue;
}

export interface ParsedSdJwt {
  compact: string;
  headerB64: string;
  payloadB64: string;
  header: JsonObject;
  payload: JsonObject;
  signature: Uint8Array;
  signingInput: Uint8Array;
  disclosures: Disclosure[];
  /** the Key Binding JWT, if one is appended (it is not checked) */
  kbJwt: string | null;
}

const TOKEN_CHARS = /^[A-Za-z0-9_\-.~]+$/;
const B64URL_SEGMENT = /^[A-Za-z0-9_-]+$/;

/** Registered claims that SD-JWT VC forbids from being selectively disclosed. */
export const NON_DISCLOSABLE = new Set(['iss', 'nbf', 'exp', 'cnf', 'vct', 'vct#integrity', 'status']);

export const SD_HASH_ALGS: Record<string, 'SHA-256' | 'SHA-384' | 'SHA-512'> = {
  'sha-256': 'SHA-256',
  'sha-384': 'SHA-384',
  'sha-512': 'SHA-512',
};

function decodeJson(segment: string, what: string): JsonValue {
  let bytes: Uint8Array;
  try {
    bytes = b64urlDecode(segment);
  } catch (e) {
    throw new VerifyError('FORMAT_INVALID', `${what}: ${(e as Error).message}`);
  }
  let text: string;
  try {
    text = utf8Decode(bytes);
  } catch (e) {
    if (e instanceof EncodingError) throw new VerifyError('FORMAT_INVALID', `${what}: invalid UTF-8`);
    throw e;
  }
  try {
    return parseJsonStrict(text, MAX_JSON_DEPTH);
  } catch (e) {
    if (e instanceof JsonParseError) {
      if (e.kind === 'duplicate') throw new VerifyError('JSON_DUPLICATE_KEY', `${what}: ${e.message}`);
      if (e.kind === 'depth') throw new VerifyError('JSON_TOO_DEEP', what);
      throw new VerifyError('FORMAT_INVALID', `${what}: ${e.message}`);
    }
    throw e;
  }
}

/**
 * Removes whitespace and line breaks, also inside the text: e-mail and chat programs wrap long
 * codes. Whitespace is never part of a card's code, and the signature is checked over the rest.
 */
export function trimInput(input: string): string {
  if (input.length > MAX_RAW_INPUT_CHARS) throw new VerifyError('INPUT_TOO_LARGE');
  return input.replace(/\s+/g, '');
}

export function looksLikeSdJwt(text: string): boolean {
  if (text.length > MAX_RAW_INPUT_CHARS) return false;
  const t = trimInput(text);
  return t.length > 20 && t.length <= MAX_TOKEN_CHARS && TOKEN_CHARS.test(t) && t.includes('~') && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+~/.test(t);
}

export function parseSdJwt(input: string): ParsedSdJwt {
  const compact = trimInput(input);
  if (compact.length === 0) throw new VerifyError('INPUT_EMPTY');
  if (compact.length > MAX_TOKEN_CHARS) throw new VerifyError('INPUT_TOO_LARGE');
  if (!TOKEN_CHARS.test(compact)) throw new VerifyError('INPUT_BAD_CHARS');
  const parts = compact.split('~');
  if (parts.length < 2) throw new VerifyError('NOT_SD_JWT', 'no "~" separator');
  const jws = parts[0];
  const jwsParts = jws.split('.');
  if (jwsParts.length !== 3) throw new VerifyError('NOT_SD_JWT', 'the first part is not a compact JWS');
  const [headerB64, payloadB64, sigB64] = jwsParts;
  if (!headerB64 || !payloadB64 || !sigB64) throw new VerifyError('FORMAT_INVALID', 'empty JWS segment');

  const last = parts[parts.length - 1];
  const middle = parts.slice(1, -1);
  if (middle.length > MAX_DISCLOSURES) throw new VerifyError('INPUT_TOO_LARGE', 'too many disclosures');
  let kbJwt: string | null = null;
  if (last !== '') {
    const kb = last.split('.');
    if (kb.length !== 3 || !kb.every((s) => B64URL_SEGMENT.test(s))) {
      throw new VerifyError('FORMAT_INVALID', 'the SD-JWT does not end with "~" or a key binding JWT');
    }
    const kbHeader = decodeJson(kb[0], 'key binding JWT header');
    if (!isJsonObject(kbHeader)) throw new VerifyError('FORMAT_INVALID', 'key binding JWT header is not an object');
    decodeJson(kb[1], 'key binding JWT payload');
    kbJwt = last;
  }

  const header = decodeJson(headerB64, 'header');
  if (!isJsonObject(header)) throw new VerifyError('FORMAT_INVALID', 'header is not a JSON object');
  const payload = decodeJson(payloadB64, 'payload');
  if (!isJsonObject(payload)) throw new VerifyError('FORMAT_INVALID', 'payload is not a JSON object');
  let signature: Uint8Array;
  try {
    signature = b64urlDecode(sigB64);
  } catch (e) {
    throw new VerifyError('FORMAT_INVALID', `signature: ${(e as Error).message}`);
  }

  const seen = new Set<string>();
  const disclosures: Disclosure[] = [];
  for (const raw of middle) {
    if (raw === '') throw new VerifyError('FORMAT_INVALID', 'empty disclosure ("~~")');
    if (seen.has(raw)) throw new VerifyError('DISCLOSURE_REPEATED');
    seen.add(raw);
    const arr = decodeJson(raw, 'disclosure');
    if (!Array.isArray(arr) || (arr.length !== 2 && arr.length !== 3)) {
      throw new VerifyError('DISCLOSURE_INVALID', 'a disclosure must be an array of 2 or 3 elements');
    }
    const salt = arr[0];
    if (typeof salt !== 'string') throw new VerifyError('DISCLOSURE_INVALID', 'the salt must be a string');
    if (arr.length === 3) {
      const name = arr[1];
      if (typeof name !== 'string') throw new VerifyError('DISCLOSURE_INVALID', 'the claim name must be a string');
      if (name === '_sd' || name === '...' || name === '_sd_alg') throw new VerifyError('CLAIM_NAME_RESERVED', name);
      if (name === '__proto__') throw new VerifyError('CLAIM_PROTO');
      disclosures.push({ raw, salt, name, value: arr[2] });
    } else {
      disclosures.push({ raw, salt, name: null, value: arr[1] });
    }
  }

  return {
    compact,
    headerB64,
    payloadB64,
    header,
    payload,
    signature,
    signingInput: asciiBytes(`${headerB64}.${payloadB64}`),
    disclosures,
    kbJwt,
  };
}

export function sdHashAlgorithm(payload: JsonObject): { name: string; webcrypto: 'SHA-256' | 'SHA-384' | 'SHA-512' } {
  if (!hasOwn(payload, '_sd_alg')) return { name: 'sha-256', webcrypto: 'SHA-256' };
  const v = payload._sd_alg;
  if (typeof v !== 'string' || !hasOwn(SD_HASH_ALGS, v)) {
    throw new VerifyError('SD_ALG_UNSUPPORTED', typeof v === 'string' ? v : 'not a string');
  }
  return { name: v, webcrypto: SD_HASH_ALGS[v] };
}

export interface ProcessedClaims {
  claims: JsonObject;
  /** digests that no disclosure matched: hidden details or decoys */
  hiddenCount: number;
  disclosedCount: number;
}

function containsSdMarkers(value: JsonValue, depth: number): boolean {
  if (depth > MAX_JSON_DEPTH) throw new VerifyError('JSON_TOO_DEEP');
  if (Array.isArray(value)) return value.some((v) => containsSdMarkers(v, depth + 1));
  if (isJsonObject(value)) {
    if (hasOwn(value, '_sd') || hasOwn(value, '...')) return true;
    return Object.keys(value).some((k) => containsSdMarkers(value[k], depth + 1));
  }
  return false;
}

export async function processDisclosures(
  payload: JsonObject,
  disclosures: Disclosure[],
  hashAlg: 'SHA-256' | 'SHA-384' | 'SHA-512',
): Promise<ProcessedClaims> {
  const byDigest = new Map<string, Disclosure>();
  for (const d of disclosures) {
    const dg = b64urlEncode(await digest(hashAlg, asciiBytes(d.raw)));
    if (byDigest.has(dg)) throw new VerifyError('DISCLOSURE_REPEATED');
    byDigest.set(dg, d);
  }
  const seenDigests = new Set<string>();
  const used = new Set<Disclosure>();
  let hidden = 0;

  const takeDigest = (dg: JsonValue): Disclosure | undefined => {
    if (typeof dg !== 'string') throw new VerifyError('DISCLOSURE_INVALID', 'a digest must be a string');
    if (seenDigests.has(dg)) throw new VerifyError('DIGEST_REPEATED');
    seenDigests.add(dg);
    const d = byDigest.get(dg);
    if (!d) {
      hidden++;
      return undefined;
    }
    used.add(d);
    return d;
  };

  const processValue = (value: JsonValue, depth: number): JsonValue => {
    if (depth > MAX_JSON_DEPTH) throw new VerifyError('JSON_TOO_DEEP');
    if (Array.isArray(value)) return processArray(value, depth);
    if (isJsonObject(value)) return processObject(value, depth, false);
    return value;
  };

  const processArray = (arr: JsonValue[], depth: number): JsonValue[] => {
    const out: JsonValue[] = [];
    for (const el of arr) {
      if (isJsonObject(el) && hasOwn(el, '...')) {
        if (Object.keys(el).length !== 1) throw new VerifyError('DISCLOSURE_INVALID', 'an array digest object must hold only "..."');
        const d = takeDigest(el['...']);
        if (!d) continue;
        if (d.name !== null) throw new VerifyError('DISCLOSURE_INVALID', 'a claim disclosure was used as an array element');
        out.push(processValue(d.value, depth + 1));
      } else {
        out.push(processValue(el, depth + 1));
      }
    }
    return out;
  };

  const processObject = (obj: JsonObject, depth: number, isRoot: boolean): JsonObject => {
    const out = newObject();
    for (const key of Object.keys(obj)) {
      if (key === '_sd') continue;
      if (key === '_sd_alg') {
        if (!isRoot) throw new VerifyError('DISCLOSURE_INVALID', '"_sd_alg" is only allowed at the top level');
        continue;
      }
      if (key === '...') throw new VerifyError('DISCLOSURE_INVALID', '"..." outside an array element');
      if (key === '__proto__') throw new VerifyError('CLAIM_PROTO');
      if (isRoot && NON_DISCLOSABLE.has(key) && containsSdMarkers(obj[key], depth + 1)) {
        throw new VerifyError('REGISTERED_CLAIM_DISCLOSED', `"${key}" has selectively disclosable parts`);
      }
      out[key] = processValue(obj[key], depth + 1);
    }
    if (hasOwn(obj, '_sd')) {
      const sd = obj._sd;
      if (!Array.isArray(sd)) throw new VerifyError('DISCLOSURE_INVALID', '"_sd" must be an array');
      for (const dg of sd) {
        const d = takeDigest(dg);
        if (!d) continue;
        if (d.name === null) throw new VerifyError('DISCLOSURE_INVALID', 'an array element disclosure was used for a claim');
        if (isRoot && NON_DISCLOSABLE.has(d.name)) throw new VerifyError('REGISTERED_CLAIM_DISCLOSED', d.name);
        if (hasOwn(out, d.name) || hasOwn(obj, d.name)) throw new VerifyError('CLAIM_COLLISION', d.name);
        out[d.name] = processValue(d.value, depth + 1);
      }
    }
    return out;
  };

  const claims = processObject(payload, 0, true);
  for (const d of disclosures) {
    if (!used.has(d)) throw new VerifyError('DISCLOSURE_UNREFERENCED');
  }
  return { claims, hiddenCount: hidden, disclosedCount: used.size };
}
