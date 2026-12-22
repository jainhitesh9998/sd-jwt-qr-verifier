// A small SD-JWT VC issuer for tests, with throwaway keys made at test time. It can also make
// deliberately broken tokens. Independent cross-checks use @sd-jwt/sd-jwt-vc instead.

import { webcrypto } from 'node:crypto';
import { b64urlEncode, utf8Encode } from '../../src/core/bytes.ts';
import { jwkThumbprint, type PublicJwk } from '../../src/core/jose.ts';

export type Alg = 'ES256' | 'ES384' | 'ES512' | 'EdDSA' | 'Ed25519';

export interface TestKey {
  alg: Alg;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: PublicJwk;
  thumbprint: string;
  spkiPem: string;
}

const CURVE: Record<string, string> = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };
const HASH: Record<string, string> = { ES256: 'SHA-256', ES384: 'SHA-384', ES512: 'SHA-512' };

export function pem(label: string, der: Uint8Array): string {
  const b64 = Buffer.from(der).toString('base64');
  return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g)!.join('\n')}\n-----END ${label}-----\n`;
}

export async function makeKey(alg: Alg = 'ES256'): Promise<TestKey> {
  const params = alg === 'EdDSA' || alg === 'Ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: CURVE[alg] };
  const pair = (await webcrypto.subtle.generateKey(params, true, ['sign', 'verify'])) as CryptoKeyPair;
  const jwk = await webcrypto.subtle.exportKey('jwk', pair.publicKey);
  const publicJwk: PublicJwk = jwk.kty === 'EC' ? { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y } : { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
  const spki = new Uint8Array(await webcrypto.subtle.exportKey('spki', pair.publicKey));
  return { alg, privateKey: pair.privateKey, publicKey: pair.publicKey, publicJwk, thumbprint: await jwkThumbprint(publicJwk), spkiPem: pem('PUBLIC KEY', spki) };
}

export async function privateJwk(key: TestKey): Promise<Record<string, unknown>> {
  return (await webcrypto.subtle.exportKey('jwk', key.privateKey)) as Record<string, unknown>;
}

export async function privatePkcs8Pem(key: TestKey): Promise<string> {
  return pem('PRIVATE KEY', new Uint8Array(await webcrypto.subtle.exportKey('pkcs8', key.privateKey)));
}

export async function signBytes(key: TestKey, data: Uint8Array): Promise<Uint8Array> {
  const params = key.publicJwk.kty === 'OKP' ? { name: 'Ed25519' } : { name: 'ECDSA', hash: HASH[key.alg] };
  return new Uint8Array(await webcrypto.subtle.sign(params, key.privateKey, data));
}

export function b64json(v: unknown): string {
  return b64urlEncode(utf8Encode(typeof v === 'string' ? v : JSON.stringify(v)));
}

export function makeDisclosure(salt: string, nameOrValue: unknown, value?: unknown): string {
  return b64json(value === undefined && arguments.length === 2 ? [salt, nameOrValue] : [salt, nameOrValue, value]);
}

export async function digestOf(disclosure: string, alg = 'SHA-256'): Promise<string> {
  return b64urlEncode(new Uint8Array(await webcrypto.subtle.digest(alg, utf8Encode(disclosure))));
}

let saltCounter = 0;
export function salt(): string {
  saltCounter++;
  return b64urlEncode(utf8Encode(`salt-${saltCounter.toString().padStart(6, '0')}`));
}

export interface IssueOptions {
  key: TestKey;
  /** claims always visible in the payload */
  plain?: Record<string, unknown>;
  /** claims that are selectively disclosable (top level) */
  disclosable?: Record<string, unknown>;
  /** names in `disclosable` that are left out of the presentation */
  withhold?: string[];
  decoys?: number;
  header?: Record<string, unknown>;
  /** raw header JSON text, overriding `header` */
  headerJson?: string;
  /** raw payload JSON text, overriding everything else for the payload */
  payloadJson?: string;
  sdAlg?: 'sha-256' | 'sha-384' | 'sha-512';
  /** extra raw disclosure strings appended */
  extraDisclosures?: string[];
  kbJwt?: string;
  omitTrailingTilde?: boolean;
}

export interface Issued {
  token: string;
  jws: string;
  disclosures: string[];
  payload: Record<string, unknown>;
}

const now = (): number => Math.floor(Date.now() / 1000);

export function defaultPlain(): Record<string, unknown> {
  return { vct: 'https://credentials.example/identity_card', iat: now() - 3600, exp: now() + 365 * 86400 };
}

export async function issue(o: IssueOptions): Promise<Issued> {
  const sdAlg = o.sdAlg ?? 'sha-256';
  const webAlg = { 'sha-256': 'SHA-256', 'sha-384': 'SHA-384', 'sha-512': 'SHA-512' }[sdAlg];
  const plain = o.plain ?? defaultPlain();
  const disclosable = o.disclosable ?? { given_name: 'Alex', family_name: 'Example', birthdate: '1990-01-01' };
  const all: { name: string; d: string }[] = [];
  const digests: string[] = [];
  for (const [name, value] of Object.entries(disclosable)) {
    const d = makeDisclosure(salt(), name, value);
    all.push({ name, d });
    digests.push(await digestOf(d, webAlg));
  }
  for (let i = 0; i < (o.decoys ?? 0); i++) digests.push(await digestOf(b64json(`decoy-${i}-${salt()}`), webAlg));
  digests.sort();
  const payload: Record<string, unknown> = { ...plain };
  if (digests.length) payload._sd = digests;
  if (digests.length || o.sdAlg) payload._sd_alg = sdAlg;
  const header = o.header ?? { alg: o.key.alg, typ: 'dc+sd-jwt', kid: o.key.thumbprint };
  const h = o.headerJson !== undefined ? b64json(o.headerJson) : b64json(header);
  const p = o.payloadJson !== undefined ? b64json(o.payloadJson) : b64json(payload);
  const sig = await signBytes(o.key, utf8Encode(`${h}.${p}`));
  const jws = `${h}.${p}.${b64urlEncode(sig)}`;
  const shown = all.filter((x) => !(o.withhold ?? []).includes(x.name)).map((x) => x.d);
  const disclosures = [...shown, ...(o.extraDisclosures ?? [])];
  let token = [jws, ...disclosures].join('~') + '~';
  if (o.kbJwt) token += o.kbJwt;
  if (o.omitTrailingTilde) token = token.slice(0, -1);
  return { token, jws, disclosures, payload };
}

/** Signs an arbitrary header and payload object (for nested and odd structures). */
export async function signRaw(key: TestKey, header: unknown, payload: unknown, disclosures: string[] = []): Promise<string> {
  const h = b64json(header);
  const p = b64json(payload);
  const sig = await signBytes(key, utf8Encode(`${h}.${p}`));
  return [`${h}.${p}.${b64urlEncode(sig)}`, ...disclosures].join('~') + '~';
}

export function jwksOf(...keys: { jwk: PublicJwk; kid?: string; extra?: Record<string, unknown> }[]): string {
  return JSON.stringify({ keys: keys.map((k) => ({ ...k.jwk, ...(k.kid ? { kid: k.kid } : {}), use: 'sig', ...(k.extra ?? {}) })) });
}
