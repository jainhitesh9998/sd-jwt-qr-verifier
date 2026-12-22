// Test cards made at test time: throwaway keys, generic holders, gradient photos.

import { b64urlEncode } from '../../src/core/bytes.ts';
import { cardPhotoRecord, encodeJ2k, iso39794Record, jp2File, pngGradient } from '../helpers/images.ts';
import 'reflect-metadata';
import { KeyUsageFlags } from '@peculiar/x509';
import { certB64, certPem, makePki } from '../helpers/certs.ts';
import { issue, jwksOf, makeDisclosure, makeKey, salt, type TestKey } from '../helpers/issuer.ts';
import { qrMatrix, qrPng } from '../helpers/qr.ts';

export interface Fixtures {
  key: TestKey;
  jwks: string;
  otherJwks: string;
  /** a card whose QR is version 38, with a JP2 photo in a 39794-5 record */
  card: string;
  cardQr: Uint8Array;
  qrVersion: number;
  /** a second card from the same issuer */
  card2: string;
  card2Qr: Uint8Array;
  /** the first card with one detail changed */
  tampered: string;
  tamperedQr: Uint8Array;
  /** a card whose photo cannot be decoded */
  badPhoto: string;
  /** a card whose PNG photo has a good header but nothing else, so it fails only when drawn */
  emptyPng: string;
  /** a card that carries its signer's certificate, that certificate, and another issuer's CA */
  certCard: string;
  certCardSigner: string;
  certCardCa: string;
  unrelatedCa: string;
  /** a card, its signer certificate, and that signer's issuer certificate, which is not a CA */
  badIssuerCard: string;
  badIssuerSigner: string;
  badIssuer: string;
  /** a QR with a web address, not a card */
  urlQr: Uint8Array;
}

const now = () => Math.floor(Date.now() / 1000);

export async function makeFixtures(): Promise<Fixtures> {
  const key = await makeKey('ES256');
  const other = await makeKey('ES256');
  const jwks = jwksOf({ jwk: key.publicJwk, kid: key.thumbprint });
  const otherJwks = jwksOf({ jwk: other.publicJwk, kid: other.thumbprint });
  const photo = b64urlEncode(await cardPhotoRecord(48, 64, 10));
  const plain = { vct: 'https://credentials.example/identity_card', iat: now() - 3600, exp: now() + 2 * 365 * 86400 };
  const holder = {
    given_name: 'Alex',
    family_name: 'Example',
    birthdate: '1990-04-12',
    sex: 'X',
    nationality: 'XX',
    document_number: 'TEST-000001',
    portrait: photo,
  };
  // add decoys until the code needs a dense version-38 QR, like a printed card
  let decoys = 0;
  let issued = await issue({ key, plain, disclosable: holder, decoys });
  while (issued.token.length < 2000) {
    decoys++;
    issued = await issue({ key, plain, disclosable: holder, decoys });
  }
  const card = issued.token;
  const qrVersion = qrMatrix(card, 38).version;
  const card2 = (await issue({ key, plain, disclosable: { given_name: 'Sam', family_name: 'Sample', birthdate: '1985-11-30', portrait: b64urlEncode(await cardPhotoRecord(36, 48, 8)) } })).token;
  const changed = makeDisclosure(salt(), 'given_name', 'Mallory');
  const parts = card.split('~');
  const idx = parts.findIndex((p, i) => i > 0 && Buffer.from(p, 'base64url').toString().includes('"given_name"'));
  parts[idx] = changed;
  const tampered = parts.join('~');
  // a JPEG 2000 codestream whose header is fine but whose data is cut short
  const cs = await encodeJ2k(48, 64, 1, 10);
  const broken = cs.slice(0, Math.floor(cs.length * 0.6));
  const badPhoto = (await issue({ key, plain, disclosable: { given_name: 'Alex', family_name: 'Example', portrait: b64urlEncode(iso39794Record(jp2File(broken, 48, 64, 1))) } })).token;
  const emptyPng = (await issue({ key, plain, disclosable: { given_name: 'Robin', family_name: 'Example', portrait: b64urlEncode(pngGradient(48, 64).slice(0, 33)) } })).token;
  const pki = await makePki();
  const certCard = (await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer)] }, plain, disclosable: { given_name: 'Kim', family_name: 'Specimen' } })).token;
  const unrelated = await makePki('ES256', { ca: { subject: 'CN=Other Test CA,O=Other Issuer' } });
  const bad = await makePki('ES256', { ca: { ca: false, keyUsage: KeyUsageFlags.keyCertSign } });
  const badIssuerCard = (await issue({ key: bad.signerKey, plain, disclosable: { given_name: 'Lee', family_name: 'Specimen' } })).token;
  return {
    badIssuerCard,
    badIssuerSigner: certPem(bad.signer),
    badIssuer: certPem(bad.ca),
    emptyPng,
    certCard,
    certCardSigner: certPem(pki.signer),
    certCardCa: certPem(pki.ca),
    unrelatedCa: certPem(unrelated.ca),
    key,
    jwks,
    otherJwks,
    card,
    cardQr: qrPng(card, 4, 38),
    qrVersion,
    card2,
    card2Qr: qrPng(card2, 4, undefined),
    tampered,
    tamperedQr: qrPng(tampered, 4, 38),
    badPhoto,
    urlQr: qrPng('https://www.example.com/not-a-card', 8, undefined),
  };
}
