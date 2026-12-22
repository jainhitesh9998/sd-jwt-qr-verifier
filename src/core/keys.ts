// Reading the issuer's key material: PEM certificates and public keys, DER certificates, a JWK,
// or a JWKS (with or without x5c). Private key material is refused and never kept.

import { b64Decode, b64urlDecode, bytesEqual, utf8Decode } from './bytes.ts';
import { content, decodeOid, isUniversal, parseDer } from './der.ts';
import { importPublicKey, jwkThumbprint, normalisePublicJwk, sameKey, type PublicJwk } from './jose.ts';
import { hasOwn, isJsonObject, JsonParseError, parseJsonStrict, type JsonObject, type JsonValue } from './json.ts';
import { MAX_KEY_INPUT_BYTES, MAX_KEYS_PER_INPUT, MAX_X5C_CERTS } from './limits.ts';
import { parseCertificate, shortName, spkiToJwk, type CertInfo } from './x509.ts';

export type KeyInputErrorCode =
  | 'PRIVATE_KEY'
  | 'KEYSTORE'
  | 'TOO_LARGE'
  | 'UNRECOGNISED'
  | 'INVALID'
  | 'UNSUPPORTED'
  | 'DUPLICATE_MEMBER'
  | 'X5C_MISMATCH';

export class KeyInputError extends Error {
  readonly code: KeyInputErrorCode;
  constructor(code: KeyInputErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

export interface SuppliedKey {
  /** where it came from: a file name or "pasted text" */
  source: string;
  kind: 'jwk' | 'public-key' | 'certificate';
  jwk: PublicJwk;
  thumbprint: string;
  kid?: string;
  alg?: string;
  /** identifiers the key declares for itself: kid, x5t#S256, certificate SHA-256 */
  declaredIds: string[];
  /** the signer certificate: a PEM/DER certificate, or x5c[0] of a JWK */
  cert?: CertInfo;
  /** the rest of a JWK's x5c */
  chain: CertInfo[];
}

export interface KeyStore {
  keys: SuppliedKey[];
  /** CA certificates the user supplied out of band */
  cas: CertInfo[];
}

export function emptyStore(): KeyStore {
  return { keys: [], cas: [] };
}

export function mergeStores(a: KeyStore, b: KeyStore): KeyStore {
  return { keys: [...a.keys, ...b.keys], cas: [...a.cas, ...b.cas] };
}

const PRIVATE_PEM = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----/;
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
const PRIVATE_MESSAGE = 'This contains a private key. A private key must never be shared, so it was not kept. Ask the issuer for their public key or certificate instead.';

function short(id: string): string {
  return id.length > 14 ? `${id.slice(0, 6)}…${id.slice(-4)}` : id;
}

export function describeSuppliedKey(k: SuppliedKey): string {
  if (k.cert) return `certificate “${shortName(k.cert.subject)}”`;
  if (k.kid) return `key “${short(k.kid)}”`;
  return `key ${short(k.thumbprint)}`;
}

/** True when the text or bytes hold private key material in any form this page recognises. */
export function containsPrivateKey(text: string): boolean {
  if (PRIVATE_PEM.test(text)) return true;
  if (/PuTTY-User-Key-File/.test(text)) return true;
  return false;
}

function isPkcs8OrKeystore(der: Uint8Array): 'pkcs8' | 'pkcs12' | null {
  try {
    const root = parseDer(der);
    if (!isUniversal(root, 16) || root.children.length < 2) return null;
    const [first, second] = root.children;
    if (!isUniversal(first, 2)) return null;
    const version = content(der, first);
    if (version.length === 1 && (version[0] === 0 || version[0] === 1) && isUniversal(second, 16) && root.children[2] && isUniversal(root.children[2], 4)) {
      return 'pkcs8';
    }
    if (version.length === 1 && version[0] === 3 && isUniversal(second, 16) && second.children[0] && isUniversal(second.children[0], 6)) {
      if (decodeOid(content(der, second.children[0])) === '1.2.840.113549.1.7.1') return 'pkcs12';
    }
    // SEC 1 ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING, ... }
    if (version.length === 1 && version[0] === 1 && isUniversal(second, 4)) return 'pkcs8';
  } catch {
    return null;
  }
  return null;
}

async function keyFromJwk(m: JsonObject, source: string): Promise<SuppliedKey | null> {
  for (const p of PRIVATE_JWK_MEMBERS) {
    if (hasOwn(m, p)) throw new KeyInputError('PRIVATE_KEY', PRIVATE_MESSAGE);
  }
  if (m.kty === 'oct') throw new KeyInputError('PRIVATE_KEY', PRIVATE_MESSAGE);
  // keys meant for something other than signatures are not used
  if (hasOwn(m, 'use') && m.use !== 'sig') return null;
  if (hasOwn(m, 'key_ops')) {
    const ops = m.key_ops;
    if (!Array.isArray(ops) || !ops.includes('verify')) return null;
  }
  let jwk: PublicJwk;
  try {
    jwk = normalisePublicJwk(m as Record<string, unknown>);
  } catch (e) {
    const msg = (e as Error).message;
    if (/unsupported/.test(msg)) return null;
    throw new KeyInputError('INVALID', `A key in this file is not valid (${msg}).`);
  }
  const kid = hasOwn(m, 'kid') ? m.kid : undefined;
  if (kid !== undefined && (typeof kid !== 'string' || kid.length === 0)) throw new KeyInputError('INVALID', 'A key has an invalid "kid".');
  const alg = hasOwn(m, 'alg') ? m.alg : undefined;
  if (alg !== undefined && typeof alg !== 'string') throw new KeyInputError('INVALID', 'A key has an invalid "alg".');
  const declaredIds: string[] = [];
  if (kid) declaredIds.push(kid);
  const chain: CertInfo[] = [];
  let cert: CertInfo | undefined;
  if (hasOwn(m, 'x5c')) {
    const x5c = m.x5c;
    if (!Array.isArray(x5c) || x5c.length === 0 || x5c.length > MAX_X5C_CERTS || !x5c.every((c) => typeof c === 'string')) {
      throw new KeyInputError('INVALID', 'A key has an invalid "x5c" certificate list.');
    }
    const certs: CertInfo[] = [];
    for (const c of x5c as string[]) {
      try {
        certs.push(await parseCertificate(b64Decode(c)));
      } catch (e) {
        throw new KeyInputError('INVALID', `A certificate in "x5c" is not valid (${(e as Error).message}).`);
      }
    }
    cert = certs[0];
    if (!sameKey(cert.jwk, jwk)) {
      throw new KeyInputError('X5C_MISMATCH', 'The certificate in this key file does not belong to the key next to it, so the file was not used. Ask the issuer for a correct key file.');
    }
    declaredIds.push(cert.sha256);
    chain.push(...certs.slice(1));
  }
  if (hasOwn(m, 'x5t#S256')) {
    const t = m['x5t#S256'];
    if (typeof t !== 'string') throw new KeyInputError('INVALID', 'A key has an invalid "x5t#S256".');
    try {
      if (b64urlDecode(t).length !== 32) throw new Error('length');
    } catch {
      throw new KeyInputError('INVALID', 'A key has an invalid "x5t#S256".');
    }
    if (cert && t !== cert.sha256) {
      throw new KeyInputError('X5C_MISMATCH', 'The certificate thumbprint in this key file does not match its certificate, so the file was not used.');
    }
    if (!declaredIds.includes(t)) declaredIds.push(t);
  }
  try {
    await importPublicKey(jwk);
  } catch (e) {
    if (jwk.kty !== 'RSA') throw new KeyInputError('INVALID', `A key in this file is not a valid public key (${(e as Error).message}).`);
  }
  return {
    source,
    kind: 'jwk',
    jwk,
    thumbprint: await jwkThumbprint(jwk),
    kid: kid as string | undefined,
    alg: alg as string | undefined,
    declaredIds,
    cert,
    chain,
  };
}

async function fromCertificate(der: Uint8Array, source: string, out: KeyStore): Promise<void> {
  const cert = await parseCertificate(der);
  if (cert.isCA === true) {
    if (!out.cas.some((c) => bytesEqual(c.der, cert.der))) out.cas.push(cert);
    return;
  }
  out.keys.push({
    source,
    kind: 'certificate',
    jwk: cert.jwk,
    thumbprint: cert.thumbprint,
    declaredIds: [cert.sha256],
    cert,
    chain: [],
  });
}

async function fromSpki(der: Uint8Array, source: string, out: KeyStore): Promise<void> {
  let jwk: PublicJwk;
  try {
    jwk = spkiToJwk(der);
  } catch (e) {
    throw new KeyInputError('UNSUPPORTED', `This public key is not supported (${(e as Error).message}).`);
  }
  if (jwk.kty !== 'RSA') {
    try {
      await importPublicKey(jwk);
    } catch (e) {
      throw new KeyInputError('INVALID', `This is not a valid public key (${(e as Error).message}).`);
    }
  }
  out.keys.push({ source, kind: 'public-key', jwk, thumbprint: await jwkThumbprint(jwk), declaredIds: [], chain: [] });
}

async function fromDer(der: Uint8Array, source: string, out: KeyStore): Promise<void> {
  const priv = isPkcs8OrKeystore(der);
  if (priv === 'pkcs8') throw new KeyInputError('PRIVATE_KEY', PRIVATE_MESSAGE);
  if (priv === 'pkcs12') {
    throw new KeyInputError('KEYSTORE', 'This is a key store file (.p12 or .pfx), which holds a private key, so it was not kept. Ask the issuer for their public certificate instead.');
  }
  try {
    await fromCertificate(der, source, out);
    return;
  } catch {
    // not a certificate; try a bare public key
  }
  try {
    spkiToJwk(der);
  } catch {
    throw new KeyInputError('UNRECOGNISED', 'This file is not a key or certificate this page recognises.');
  }
  await fromSpki(der, source, out);
}

async function fromPem(text: string, source: string, out: KeyStore): Promise<void> {
  let found = 0;
  for (const m of text.matchAll(PEM_BLOCK)) {
    found++;
    const label = m[1];
    const body = m[2].replace(/\s+/g, '');
    let der: Uint8Array;
    try {
      der = b64Decode(body);
    } catch {
      throw new KeyInputError('INVALID', `The ${label.toLowerCase()} block is not valid base64.`);
    }
    if (label === 'CERTIFICATE' || label === 'X509 CERTIFICATE') {
      try {
        await fromCertificate(der, source, out);
      } catch (e) {
        if (e instanceof KeyInputError) throw e;
        throw new KeyInputError('INVALID', `A certificate is not valid (${(e as Error).message}).`);
      }
    } else if (label === 'PUBLIC KEY') {
      await fromSpki(der, source, out);
    } else {
      throw new KeyInputError('UNSUPPORTED', `“${label}” blocks are not supported. Use a certificate or a public key.`);
    }
  }
  if (found === 0) throw new KeyInputError('UNRECOGNISED', 'This is not a key or certificate this page recognises.');
}

async function fromJson(value: JsonValue, source: string, out: KeyStore): Promise<void> {
  if (!isJsonObject(value)) throw new KeyInputError('UNRECOGNISED', 'This is not a key or certificate this page recognises.');
  let list: JsonValue[];
  if (hasOwn(value, 'keys')) {
    if (!Array.isArray(value.keys)) throw new KeyInputError('INVALID', 'The key set’s "keys" is not a list.');
    list = value.keys;
  } else if (hasOwn(value, 'kty')) {
    list = [value];
  } else {
    throw new KeyInputError('UNRECOGNISED', 'This is not a key or certificate this page recognises.');
  }
  if (list.length > MAX_KEYS_PER_INPUT) throw new KeyInputError('TOO_LARGE', 'This key set holds too many keys.');
  // refuse the whole input if any member holds private material, before using any key
  for (const item of list) {
    if (!isJsonObject(item)) throw new KeyInputError('INVALID', 'A key in the set is not an object.');
    if (PRIVATE_JWK_MEMBERS.some((p) => hasOwn(item, p)) || item.kty === 'oct') throw new KeyInputError('PRIVATE_KEY', PRIVATE_MESSAGE);
  }
  let used = 0;
  for (const item of list) {
    const k = await keyFromJwk(item as JsonObject, source);
    if (k) {
      out.keys.push(k);
      used++;
    }
  }
  if (used === 0) throw new KeyInputError('UNSUPPORTED', 'This key file has no signature key this page can use (it needs an EC P-256, P-384, P-521 or Ed25519 key).');
}

/** Parses one file or pasted text. Throws KeyInputError; returns only public material. */
export async function parseKeyInput(input: string | Uint8Array, source: string): Promise<KeyStore> {
  const out = emptyStore();
  let text: string | null = null;
  if (typeof input === 'string') {
    if (input.length > MAX_KEY_INPUT_BYTES) throw new KeyInputError('TOO_LARGE', 'This is too large to be a key file.');
    text = input;
  } else {
    if (input.length > MAX_KEY_INPUT_BYTES) throw new KeyInputError('TOO_LARGE', 'This is too large to be a key file.');
    if (input.length > 0 && input[0] === 0x30) {
      await fromDer(input, source, out);
      return out;
    }
    try {
      text = utf8Decode(input);
    } catch {
      throw new KeyInputError('UNRECOGNISED', 'This file is not a key or certificate this page recognises.');
    }
  }
  if (containsPrivateKey(text)) throw new KeyInputError('PRIVATE_KEY', PRIVATE_MESSAGE);
  const t = text.replace(/^\uFEFF/, '').trim();
  if (t.length === 0) throw new KeyInputError('UNRECOGNISED', 'There is no key here.');
  if (t.includes('-----BEGIN')) {
    await fromPem(t, source, out);
  } else if (t.startsWith('{')) {
    let value: JsonValue;
    try {
      value = parseJsonStrict(t, 16);
    } catch (e) {
      if (e instanceof JsonParseError && e.kind === 'duplicate') {
        throw new KeyInputError('DUPLICATE_MEMBER', `This key file repeats the member “${e.key ?? ''}”, so it was not used.`);
      }
      throw new KeyInputError('INVALID', 'This key file is not valid JSON.');
    }
    await fromJson(value, source, out);
  } else if (/^[A-Za-z0-9+/=\s]+$/.test(t)) {
    // a base64 certificate or public key without the PEM lines
    let der: Uint8Array;
    try {
      der = b64Decode(t.replace(/\s+/g, ''));
    } catch {
      throw new KeyInputError('UNRECOGNISED', 'This is not a key or certificate this page recognises.');
    }
    await fromDer(der, source, out);
  } else {
    throw new KeyInputError('UNRECOGNISED', 'This is not a key or certificate this page recognises.');
  }
  return out;
}

/** Sniffs whether text looks like key material (for sorting dropped or pasted input). */
export function looksLikeKeyText(text: string): boolean {
  const t = text.trim();
  if (t.includes('-----BEGIN')) return true;
  if (t.startsWith('{') && /"(kty|keys)"\s*:/.test(t)) return true;
  return false;
}
