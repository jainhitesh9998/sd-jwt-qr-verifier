// JWS algorithms, public JWKs, RFC 7638 thumbprints and WebCrypto signature checks.

import { b64urlDecode, b64urlEncode, copyBytes, sha256, utf8Encode } from './bytes.ts';
import { VerifyError } from './reasons.ts';

export interface PublicJwk {
  kty: 'EC' | 'OKP' | 'RSA';
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
}

export interface AlgInfo {
  kty: 'EC' | 'OKP';
  crv: string;
  sigLen: number;
  hash?: 'SHA-256' | 'SHA-384' | 'SHA-512';
}

/** The only signature algorithms accepted for a card. */
export const ALGS: Record<string, AlgInfo> = {
  ES256: { kty: 'EC', crv: 'P-256', sigLen: 64, hash: 'SHA-256' },
  ES384: { kty: 'EC', crv: 'P-384', sigLen: 96, hash: 'SHA-384' },
  ES512: { kty: 'EC', crv: 'P-521', sigLen: 132, hash: 'SHA-512' },
  EdDSA: { kty: 'OKP', crv: 'Ed25519', sigLen: 64 },
  Ed25519: { kty: 'OKP', crv: 'Ed25519', sigLen: 64 },
};

const EC_COORD_LEN: Record<string, number> = { 'P-256': 32, 'P-384': 48, 'P-521': 66 };

export function checkHeaderAlg(alg: unknown): AlgInfo {
  if (typeof alg !== 'string') throw new VerifyError('HEADER_INVALID', 'alg is missing');
  if (alg.toLowerCase() === 'none') throw new VerifyError('ALG_NONE');
  if (/^HS\d+$/i.test(alg)) throw new VerifyError('ALG_SYMMETRIC', alg);
  if (!Object.prototype.hasOwnProperty.call(ALGS, alg)) throw new VerifyError('ALG_NOT_ALLOWED', alg);
  return ALGS[alg];
}

/** Whether a JWK "alg" member is compatible with the header alg (EdDSA and Ed25519 name the same thing here). */
export function jwkAlgCompatible(jwkAlg: string | undefined, headerAlg: string): boolean {
  if (jwkAlg === undefined) return true;
  if (jwkAlg === headerAlg) return true;
  const ed = new Set(['EdDSA', 'Ed25519']);
  return ed.has(jwkAlg) && ed.has(headerAlg);
}

export function keyFitsAlg(jwk: PublicJwk, info: AlgInfo): boolean {
  return jwk.kty === info.kty && jwk.crv === info.crv;
}

export function describeKey(jwk: PublicJwk): string {
  if (jwk.kty === 'RSA') return 'RSA';
  return jwk.crv ?? jwk.kty;
}

/** Validates and normalises the public members of a JWK. Throws a plain Error with a reason. */
export function normalisePublicJwk(m: Record<string, unknown>): PublicJwk {
  const kty = m.kty;
  const str = (k: string): string => {
    const v = m[k];
    if (typeof v !== 'string' || v.length === 0) throw new Error(`"${k}" is missing`);
    b64urlDecode(v);
    return v;
  };
  if (kty === 'EC') {
    const crv = m.crv;
    if (typeof crv !== 'string' || !(crv in EC_COORD_LEN)) throw new Error(`unsupported curve ${String(crv)}`);
    const x = str('x');
    const y = str('y');
    if (b64urlDecode(x).length !== EC_COORD_LEN[crv] || b64urlDecode(y).length !== EC_COORD_LEN[crv]) {
      throw new Error('wrong coordinate length');
    }
    return { kty: 'EC', crv, x, y };
  }
  if (kty === 'OKP') {
    const crv = m.crv;
    if (crv !== 'Ed25519') throw new Error(`unsupported curve ${String(crv)}`);
    const x = str('x');
    if (b64urlDecode(x).length !== 32) throw new Error('wrong key length');
    return { kty: 'OKP', crv, x };
  }
  if (kty === 'RSA') {
    return { kty: 'RSA', n: str('n'), e: str('e') };
  }
  throw new Error(`unsupported key type ${String(kty)}`);
}

/** RFC 7638 JWK thumbprint with SHA-256, base64url. */
export async function jwkThumbprint(jwk: PublicJwk): Promise<string> {
  let canonical: string;
  if (jwk.kty === 'EC') canonical = `{"crv":"${jwk.crv}","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`;
  else if (jwk.kty === 'OKP') canonical = `{"crv":"${jwk.crv}","kty":"OKP","x":"${jwk.x}"}`;
  else canonical = `{"e":"${jwk.e}","kty":"RSA","n":"${jwk.n}"}`;
  return b64urlEncode(await sha256(utf8Encode(canonical)));
}

export function sameKey(a: PublicJwk, b: PublicJwk): boolean {
  return a.kty === b.kty && a.crv === b.crv && a.x === b.x && a.y === b.y && a.n === b.n && a.e === b.e;
}

function importParams(jwk: PublicJwk): EcKeyImportParams | Algorithm | RsaHashedImportParams {
  if (jwk.kty === 'EC') return { name: 'ECDSA', namedCurve: jwk.crv as string };
  if (jwk.kty === 'OKP') return { name: 'Ed25519' };
  return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
}

/** Imports a public JWK for verification; also validates EC points. */
export async function importPublicKey(jwk: PublicJwk): Promise<CryptoKey> {
  const data: JsonWebKey = { kty: jwk.kty, ext: true };
  if (jwk.crv) data.crv = jwk.crv;
  if (jwk.x) data.x = jwk.x;
  if (jwk.y) data.y = jwk.y;
  if (jwk.n) data.n = jwk.n;
  if (jwk.e) data.e = jwk.e;
  return crypto.subtle.importKey('jwk', data, importParams(jwk), true, ['verify']);
}

export async function verifyJws(alg: string, jwk: PublicJwk, signingInput: Uint8Array, signature: Uint8Array): Promise<boolean> {
  const info = ALGS[alg];
  if (!info || !keyFitsAlg(jwk, info)) return false;
  // a JWS ECDSA or EdDSA signature has one exact length (RFC 7518 section 3.4, RFC 8037)
  if (signature.length !== info.sigLen) return false;
  let key: CryptoKey;
  try {
    key = await importPublicKey(jwk);
  } catch (e) {
    if (info.kty === 'OKP' || info.crv === 'P-521') throw new VerifyError('ALG_UNAVAILABLE', `${alg}: ${(e as Error).message}`);
    return false;
  }
  const params: EcdsaParams | Algorithm = info.kty === 'EC' ? { name: 'ECDSA', hash: info.hash as string } : { name: 'Ed25519' };
  try {
    return await crypto.subtle.verify(params, key, copyBytes(signature), copyBytes(signingInput));
  } catch {
    return false;
  }
}
