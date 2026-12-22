// Certificates: parsing (with @peculiar/x509), signer checks and a leaf-to-CA path check
// following the basics of RFC 5280 section 6.

import 'reflect-metadata';
import { BasicConstraintsExtension, KeyUsageFlags, KeyUsagesExtension, X509Certificate } from '@peculiar/x509';
import { b64urlEncode, bytesEqual, sha256 } from './bytes.ts';
import { content, decodeOid, isUniversal, parseDer } from './der.ts';
import { jwkThumbprint, type PublicJwk } from './jose.ts';
import { CLOCK_SKEW_SECONDS, MAX_CHAIN_LENGTH } from './limits.ts';
import { formatTimestamp } from './present.ts';
import { VerifyError } from './reasons.ts';

export interface CertInfo {
  der: Uint8Array;
  /** base64url SHA-256 of the DER certificate (also the x5t#S256 value) */
  sha256: string;
  subject: string;
  issuer: string;
  subjectDer: Uint8Array;
  issuerDer: Uint8Array;
  notBefore: Date;
  notAfter: Date;
  /** basicConstraints cA, or undefined when the extension is absent */
  isCA: boolean | undefined;
  pathLen: number | undefined;
  /** keyUsage bits, or undefined when the extension is absent */
  keyUsage: number | undefined;
  jwk: PublicJwk;
  thumbprint: string;
  cert: X509Certificate;
}

const OID_EC = '1.2.840.10045.2.1';
const OID_ED25519 = '1.3.101.112';
const OID_RSA = '1.2.840.113549.1.1.1';
const CURVES: Record<string, string> = {
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
};
const COORD: Record<string, number> = { 'P-256': 32, 'P-384': 48, 'P-521': 66 };

function stripLeadingZeros(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
}

/** SubjectPublicKeyInfo (DER) to a public JWK. Throws Error with a reason. */
export function spkiToJwk(spki: Uint8Array): PublicJwk {
  const root = parseDer(spki);
  if (!isUniversal(root, 16) || root.children.length !== 2) throw new Error('not a SubjectPublicKeyInfo');
  const [algId, bits] = root.children;
  if (!isUniversal(algId, 16) || algId.children.length < 1 || !isUniversal(algId.children[0], 6)) throw new Error('bad algorithm');
  if (!isUniversal(bits, 3)) throw new Error('bad key bits');
  const oid = decodeOid(content(spki, algId.children[0]));
  const bitString = content(spki, bits);
  if (bitString.length < 2 || bitString[0] !== 0) throw new Error('bad key bits');
  const key = bitString.subarray(1);
  if (oid === OID_EC) {
    const param = algId.children[1];
    if (!param || !isUniversal(param, 6)) throw new Error('EC key without a named curve');
    const crv = CURVES[decodeOid(content(spki, param))];
    if (!crv) throw new Error('unsupported curve');
    const len = COORD[crv];
    if (key[0] !== 4) throw new Error('compressed EC points are not supported');
    if (key.length !== 1 + 2 * len) throw new Error('bad EC point');
    return { kty: 'EC', crv, x: b64urlEncode(key.subarray(1, 1 + len)), y: b64urlEncode(key.subarray(1 + len)) };
  }
  if (oid === OID_ED25519) {
    if (algId.children.length !== 1) throw new Error('Ed25519 parameters must be absent');
    if (key.length !== 32) throw new Error('bad Ed25519 key');
    return { kty: 'OKP', crv: 'Ed25519', x: b64urlEncode(key) };
  }
  if (oid === OID_RSA) {
    const rsa = parseDer(key);
    if (!isUniversal(rsa, 16) || rsa.children.length !== 2 || !rsa.children.every((c) => isUniversal(c, 2))) throw new Error('bad RSA key');
    return {
      kty: 'RSA',
      n: b64urlEncode(stripLeadingZeros(content(key, rsa.children[0]))),
      e: b64urlEncode(stripLeadingZeros(content(key, rsa.children[1]))),
    };
  }
  throw new Error(`unsupported key algorithm ${oid}`);
}

export async function parseCertificate(der: Uint8Array): Promise<CertInfo> {
  let cert: X509Certificate;
  try {
    // check the DER framing ourselves first: strict lengths, no trailing data
    parseDer(der);
    cert = new X509Certificate(der.slice().buffer);
  } catch (e) {
    throw new Error(`not a valid X.509 certificate (${(e as Error).message})`);
  }
  const bc = cert.getExtension(BasicConstraintsExtension);
  const ku = cert.getExtension(KeyUsagesExtension);
  const jwk = spkiToJwk(new Uint8Array(cert.publicKey.rawData));
  return {
    der,
    sha256: b64urlEncode(await sha256(der)),
    subject: cert.subject,
    issuer: cert.issuer,
    subjectDer: new Uint8Array(cert.subjectName.toArrayBuffer()),
    issuerDer: new Uint8Array(cert.issuerName.toArrayBuffer()),
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
    isCA: bc ? bc.ca : undefined,
    pathLen: bc && typeof bc.pathLength === 'number' ? bc.pathLength : undefined,
    keyUsage: ku ? ku.usages : undefined,
    jwk,
    thumbprint: await jwkThumbprint(jwk),
    cert,
  };
}

/** A readable name for a certificate: its common name and organisation, or the whole subject. */
export function shortName(dn: string): string {
  const pick = (attr: string): string | undefined => {
    const m = new RegExp(`(?:^|,\\s*)${attr}=((?:\\\\.|[^,])*)`).exec(dn);
    return m ? m[1].replace(/\\(.)/g, '$1').trim() : undefined;
  };
  const cn = pick('CN');
  const o = pick('O');
  if (cn && o && cn !== o) return `${cn}, ${o}`;
  return cn ?? o ?? dn;
}

/** A date in plain words, like 12 April 1990. */
export function formatDay(d: Date): string {
  return formatTimestamp(d.getTime() / 1000);
}

function checkValidity(c: CertInfo, nowSec: number, expiredCode: 'CERT_EXPIRED' | 'CHAIN_CA_INVALID', futureCode: 'CERT_NOT_YET_VALID' | 'CHAIN_CA_INVALID', who: string): void {
  const nb = c.notBefore.getTime() / 1000;
  const na = c.notAfter.getTime() / 1000;
  if (nowSec + CLOCK_SKEW_SECONDS < nb) throw new VerifyError(futureCode, `${who} valid from ${formatDay(c.notBefore)}`);
  if (nowSec - CLOCK_SKEW_SECONDS > na) throw new VerifyError(expiredCode, `${who} expired on ${formatDay(c.notAfter)}`);
}

/** The signer's (end-entity) certificate: valid now, not a CA, allowed to sign. */
export function checkSignerCertificate(c: CertInfo, nowSec: number): void {
  checkValidity(c, nowSec, 'CERT_EXPIRED', 'CERT_NOT_YET_VALID', 'signer certificate');
  if (c.isCA === true) throw new VerifyError('CERT_IS_CA');
  if (c.keyUsage !== undefined && (c.keyUsage & KeyUsageFlags.digitalSignature) === 0) throw new VerifyError('CERT_KEY_USAGE');
}

/** True when `issuer` carries the name that `child` gives as its issuer. */
export function namesMatch(child: CertInfo, issuer: CertInfo): boolean {
  return bytesEqual(child.issuerDer, issuer.subjectDer) || child.issuer === issuer.subject;
}

export async function signedBy(child: CertInfo, issuer: CertInfo): Promise<boolean> {
  try {
    return await child.cert.verify({ publicKey: issuer.cert.publicKey, signatureOnly: true });
  } catch {
    return false;
  }
}

/** A CA certificate at `position` in the path (leaf = 0). */
function checkCa(ca: CertInfo, position: number, nowSec: number): void {
  const who = `CA certificate “${shortName(ca.subject)}”`;
  if (ca.isCA !== true) throw new VerifyError('CHAIN_CA_INVALID', `${who} is not marked as a CA`);
  if (ca.keyUsage !== undefined && (ca.keyUsage & KeyUsageFlags.keyCertSign) === 0) {
    throw new VerifyError('CHAIN_CA_INVALID', `${who} may not sign certificates`);
  }
  // intermediate CA certificates between this one and the leaf
  const below = position - 1;
  if (ca.pathLen !== undefined && below > ca.pathLen) throw new VerifyError('CHAIN_CA_INVALID', `${who} allows a shorter chain`);
  checkValidity(ca, nowSec, 'CHAIN_CA_INVALID', 'CHAIN_CA_INVALID', who);
}

export interface ChainResult {
  path: CertInfo[];
  anchor: CertInfo;
}

/**
 * Builds and checks a path from `leaf` through `intermediates` to one of `anchors`.
 * Each link: issuer name matches, signature verifies, the issuer is a CA allowed to sign
 * certificates within its path length, and every certificate is valid now.
 */
export async function buildChain(leaf: CertInfo, intermediates: CertInfo[], anchors: CertInfo[], nowSec: number): Promise<ChainResult> {
  const path: CertInfo[] = [leaf];
  let current = leaf;
  for (let step = 0; step < MAX_CHAIN_LENGTH; step++) {
    for (const a of anchors) {
      if (bytesEqual(a.der, current.der)) continue;
      if (namesMatch(current, a) && (await signedBy(current, a))) {
        checkCa(a, path.length, nowSec);
        return { path: [...path, a], anchor: a };
      }
    }
    let next: CertInfo | undefined;
    for (const i of intermediates) {
      if (path.some((p) => bytesEqual(p.der, i.der))) continue;
      if (namesMatch(current, i) && (await signedBy(current, i))) {
        next = i;
        break;
      }
    }
    if (!next) break;
    checkCa(next, path.length, nowSec);
    path.push(next);
    // an intermediate that is itself one of the anchors ends the path
    const asAnchor = anchors.find((a) => bytesEqual(a.der, next.der));
    if (asAnchor) return { path, anchor: asAnchor };
    current = next;
  }
  throw new VerifyError('CHAIN_BROKEN');
}
