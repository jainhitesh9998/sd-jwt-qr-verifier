// Throwaway test certificates made at test time with @peculiar/x509.

import 'reflect-metadata';
import { webcrypto } from 'node:crypto';
import {
  BasicConstraintsExtension,
  cryptoProvider,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509CertificateGenerator,
  type Extension,
  type X509Certificate,
} from '@peculiar/x509';
import { makeKey, pem, type Alg, type TestKey } from './issuer.ts';

cryptoProvider.set(webcrypto as unknown as Crypto);

const DAY = 86400_000;
let serial = 1;

export interface CertOptions {
  subject: string;
  issuer?: { cert: X509Certificate; key: TestKey };
  key: TestKey;
  ca?: boolean;
  pathLen?: number;
  keyUsage?: number | null;
  notBefore?: Date;
  notAfter?: Date;
  omitBasicConstraints?: boolean;
}

function signingAlgorithm(key: TestKey): Algorithm | EcdsaParams {
  if (key.publicJwk.kty === 'OKP') return { name: 'Ed25519' };
  const hash = { 'P-256': 'SHA-256', 'P-384': 'SHA-384', 'P-521': 'SHA-512' }[key.publicJwk.crv as string]!;
  return { name: 'ECDSA', hash };
}

export async function makeCert(o: CertOptions): Promise<X509Certificate> {
  const exts: Extension[] = [];
  if (!o.omitBasicConstraints) exts.push(new BasicConstraintsExtension(!!o.ca, o.ca ? o.pathLen : undefined, true));
  const ku = o.keyUsage === undefined ? (o.ca ? KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign : KeyUsageFlags.digitalSignature) : o.keyUsage;
  if (ku !== null) exts.push(new KeyUsagesExtension(ku, true));
  const signer = o.issuer ?? { cert: undefined, key: o.key };
  return X509CertificateGenerator.create({
    serialNumber: (serial++).toString(16).padStart(4, '0'),
    subject: o.subject,
    issuer: o.issuer ? o.issuer.cert.subject : o.subject,
    notBefore: o.notBefore ?? new Date(Date.now() - DAY),
    notAfter: o.notAfter ?? new Date(Date.now() + 365 * DAY),
    signingAlgorithm: signingAlgorithm(signer.key),
    publicKey: o.key.publicKey,
    signingKey: signer.key.privateKey,
    extensions: exts,
  });
}

export function certPem(c: X509Certificate): string {
  return pem('CERTIFICATE', new Uint8Array(c.rawData));
}

export function certB64(c: X509Certificate): string {
  return Buffer.from(new Uint8Array(c.rawData)).toString('base64');
}

export interface Pki {
  caKey: TestKey;
  ca: X509Certificate;
  signerKey: TestKey;
  signer: X509Certificate;
}

export async function makePki(alg: Alg = 'ES256', opts: { signer?: Partial<CertOptions>; ca?: Partial<CertOptions> } = {}): Promise<Pki> {
  const caKey = await makeKey(alg);
  const ca = await makeCert({ subject: 'CN=Example Test CA,O=Example Issuer', key: caKey, ca: true, pathLen: 0, ...opts.ca });
  const signerKey = await makeKey(alg);
  const signer = await makeCert({ subject: 'CN=Example Card Signer,O=Example Issuer', key: signerKey, issuer: { cert: ca, key: caKey }, ...opts.signer });
  return { caKey, ca, signerKey, signer };
}
