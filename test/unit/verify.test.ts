import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { classifyText } from '../../src/core/classify.ts';
import { b64urlDecode, b64urlEncode, utf8Encode } from '../../src/core/bytes.ts';
import { emptyStore, mergeStores, parseKeyInput, type KeyStore } from '../../src/core/keys.ts';
import { verifyCard, type VerifyResult } from '../../src/core/verify.ts';
import type { ReasonCode } from '../../src/core/reasons.ts';
import { certB64, certPem, makeCert, makePki } from '../helpers/certs.ts';
import { KeyUsageFlags, type X509Certificate } from '@peculiar/x509';
import { b64json, defaultPlain, issue, jwksOf, makeDisclosure, makeKey, salt, signBytes, signRaw, type TestKey } from '../helpers/issuer.ts';

const now = () => Math.floor(Date.now() / 1000);
const DAY = 86400_000;

async function jwksStore(key: TestKey, kid: string | undefined = key.thumbprint): Promise<KeyStore> {
  return parseKeyInput(jwksOf({ jwk: key.publicJwk, kid }), 'jwks.json');
}

function expectRefused(r: VerifyResult, code: ReasonCode, verdict = 'NOT_VERIFIED'): void {
  assert.equal(r.reason?.code, code, `expected ${code}, got ${r.reason?.code} (${r.reason?.detail ?? ''})`);
  assert.equal(r.verdict, verdict);
}

/** The CA certificate of some other issuer, as left loaded after an earlier card. */
async function unrelatedCa(): Promise<KeyStore> {
  const other = await makePki('ES256', { ca: { subject: 'CN=Other Test CA,O=Other Issuer' } });
  return parseKeyInput(certPem(other.ca), 'other-ca.pem');
}

const x5cHeader = (...certs: X509Certificate[]) => ({ alg: 'ES256', typ: 'dc+sd-jwt', x5c: certs.map(certB64) });

function flipChar(s: string, index: number): string {
  const c = s[index];
  const alt = c === 'A' ? 'B' : 'A';
  return s.slice(0, index) + alt + s.slice(index + 1);
}

describe('accepted cards', () => {
  for (const alg of ['ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519'] as const) {
    test(`${alg} with a JWKS`, async () => {
      const key = await makeKey(alg);
      const { token } = await issue({ key });
      const r = await verifyCard(token, await jwksStore(key));
      assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
      assert.equal(r.claims?.given_name, 'Alex');
      assert.equal(r.signer?.trust, 'supplied-key');
    });
  }

  test('a PEM public key (no identifier) is tried even though the card names a kid', async () => {
    const key = await makeKey('ES256');
    const { token } = await issue({ key, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: 'issuer-key-2026' } });
    const r = await verifyCard(token, await parseKeyInput(key.spkiPem, 'signer.pem'));
    assert.equal(r.verdict, 'VERIFIED');
    assert.ok(r.notes.some((n) => n.includes('has no name')));
  });

  test('no kid in the header: supplied keys are tried and the one that worked is named', async () => {
    const a = await makeKey('ES256');
    const b = await makeKey('ES256');
    const { token } = await issue({ key: b, header: { alg: 'ES256', typ: 'dc+sd-jwt' } });
    const store = await parseKeyInput(jwksOf({ jwk: a.publicJwk, kid: 'first' }, { jwk: b.publicJwk, kid: 'second' }), 'keys.json');
    const r = await verifyCard(token, store);
    assert.equal(r.verdict, 'VERIFIED');
    assert.equal(r.signer?.key?.kid, 'second');
    assert.ok(r.notes.some((n) => n.includes('“second”')));
  });

  test('the kid can be the JWK kid, the RFC 7638 thumbprint, or the certificate SHA-256', async () => {
    const pki = await makePki();
    const fromCert = await parseKeyInput(certPem(pki.signer), 'signer.pem');
    const certHash = fromCert.keys[0].cert!.sha256;
    for (const kid of [pki.signerKey.thumbprint, certHash]) {
      const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid } });
      const r = await verifyCard(token, fromCert);
      assert.equal(r.verdict, 'VERIFIED', `kid ${kid}: ${r.reason?.code}`);
    }
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: 'custom-kid' } });
    assert.equal((await verifyCard(token, await jwksStore(pki.signerKey, 'custom-kid'))).verdict, 'VERIFIED');
  });

  test('x5t#S256 in a JWK matches the kid', async () => {
    const pki = await makePki();
    const parsed = await parseKeyInput(certPem(pki.signer), 's.pem');
    const x5t = parsed.keys[0].cert!.sha256;
    const store = await parseKeyInput(jwksOf({ jwk: pki.signerKey.publicJwk, extra: { 'x5t#S256': x5t } }), 'k.json');
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: x5t } });
    assert.equal((await verifyCard(token, store)).verdict, 'VERIFIED');
  });

  test('signer certificate plus CA certificate: the chain is checked', async () => {
    const pki = await makePki();
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 'signer.pem'), await parseKeyInput(certPem(pki.ca), 'ca.pem'));
    assert.equal(store.cas.length, 1);
    const { token } = await issue({ key: pki.signerKey });
    const r = await verifyCard(token, store);
    assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
    assert.equal(r.signer?.trust, 'supplied-ca');
  });

  test('both certificates in one PEM file, dropped together', async () => {
    const pki = await makePki();
    const store = await parseKeyInput(certPem(pki.signer) + certPem(pki.ca), 'chain.pem');
    const { token } = await issue({ key: pki.signerKey });
    assert.equal((await verifyCard(token, store)).verdict, 'VERIFIED');
  });

  test('a JWKS with x5c holding its own CA is trusted as the key file, not as an independent anchor', async () => {
    const pki = await makePki();
    const store = await parseKeyInput(jwksOf({ jwk: pki.signerKey.publicJwk, kid: pki.signerKey.thumbprint, extra: { x5c: [certB64(pki.signer), certB64(pki.ca)] } }), 'jwks.json');
    const { token } = await issue({ key: pki.signerKey });
    const r = await verifyCard(token, store);
    assert.equal(r.verdict, 'VERIFIED');
    assert.equal(r.signer?.trust, 'key-file');
    assert.match(r.signer!.explanation, /key file you added/);
  });

  test('header x5c with the CA supplied out of band is verified', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer)] } });
    const r = await verifyCard(token, await parseKeyInput(certPem(pki.ca), 'ca.pem'));
    assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
    assert.equal(r.signer?.trust, 'supplied-ca');
  });

  test('header x5c with an intermediate CA chains to the supplied root', async () => {
    const rootKey = await makeKey();
    const root = await makeCert({ subject: 'CN=Example Root', key: rootKey, ca: true, pathLen: 1 });
    const midKey = await makeKey();
    const mid = await makeCert({ subject: 'CN=Example Intermediate', key: midKey, ca: true, pathLen: 0, issuer: { cert: root, key: rootKey } });
    const leafKey = await makeKey();
    const leaf = await makeCert({ subject: 'CN=Example Signer', key: leafKey, issuer: { cert: mid, key: midKey } });
    const { token } = await issue({ key: leafKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(leaf), certB64(mid)] } });
    assert.equal((await verifyCard(token, await parseKeyInput(certPem(root), 'root.pem'))).verdict, 'VERIFIED');
  });

  test('header x5c whose leaf key was supplied directly is verified', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer)] } });
    const r = await verifyCard(token, await parseKeyInput(pki.signerKey.spkiPem, 'key.pem'));
    assert.equal(r.verdict, 'VERIFIED');
    assert.equal(r.signer?.trust, 'supplied-key');
  });

  test('vc+sd-jwt is accepted with a note; typ comparison ignores case and the application/ prefix', async () => {
    const key = await makeKey();
    for (const typ of ['vc+sd-jwt', 'application/dc+sd-jwt', 'DC+SD-JWT']) {
      const { token } = await issue({ key, header: { alg: 'ES256', typ, kid: key.thumbprint } });
      const r = await verifyCard(token, await jwksStore(key));
      assert.equal(r.verdict, 'VERIFIED', typ);
      if (typ === 'vc+sd-jwt') assert.ok(r.notes.some((n) => n.includes('older type name')));
    }
  });

  test('hidden details and decoys are counted as "up to N"', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, decoys: 2, withhold: ['birthdate'] });
    const r = await verifyCard(token, await jwksStore(key));
    assert.equal(r.verdict, 'VERIFIED');
    assert.equal(r.hiddenCount, 3);
    assert.equal(r.disclosedCount, 2);
    assert.ok(r.notes.some((n) => n.startsWith('Up to 3 details')));
  });

  test('a key binding JWT is noted, not claimed as checked; a status claim notes revocation is not checked', async () => {
    const key = await makeKey();
    const kb = `${b64json({ typ: 'kb+jwt', alg: 'ES256' })}.${b64json({ iat: now(), aud: 'x', nonce: 'n', sd_hash: 'abc' })}.${b64urlEncode(new Uint8Array(64))}`;
    const plain = { ...defaultPlain(), cnf: { jwk: key.publicJwk }, status: { status_list: { idx: 1, uri: 'https://status.example/1' } } };
    const { token } = await issue({ key, plain, kbJwt: kb });
    const r = await verifyCard(token, await jwksStore(key));
    assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
    assert.equal(r.keyBinding, true);
    assert.ok(r.notes.some((n) => n.includes('does not check it')));
    assert.ok(r.notes.some((n) => n.includes('cannot tell whether the issuer has cancelled')));
    assert.ok(!r.checks.some((c) => /key binding/i.test(c.text) && c.ok));
  });

  describe('a CA certificate left over from another issuer does not make a genuine card fail', () => {
    const checkSetAside = (r: VerifyResult, trust: string): void => {
      assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
      assert.equal(r.signer?.trust, trust);
      assert.equal(r.signer?.ca?.subject.includes('Other') ?? false, false);
      assert.ok(r.notes.some((n) => n.includes('“Other Test CA, Other Issuer”') && n.includes('not used for this card')));
      assert.ok(!r.checks.some((c) => c.text.includes('Other Test CA')));
    };

    test('signer certificate added', async () => {
      const pki = await makePki();
      const { token } = await issue({ key: pki.signerKey });
      checkSetAside(await verifyCard(token, mergeStores(await unrelatedCa(), await parseKeyInput(certPem(pki.signer), 's.pem'))), 'supplied-key');
    });

    test('header x5c, with the signer certificate or its bare public key added', async () => {
      const pki = await makePki();
      const { token } = await issue({ key: pki.signerKey, header: x5cHeader(pki.signer) });
      for (const input of [certPem(pki.signer), pki.signerKey.spkiPem]) {
        checkSetAside(await verifyCard(token, mergeStores(await unrelatedCa(), await parseKeyInput(input, 's.pem'))), 'supplied-key');
      }
    });

    test('header x5c with an expired intermediate: the result is the same with and without the leftover CA', async () => {
      const root = await makePki('ES256', { ca: { subject: 'CN=Example Root', pathLen: 1 } });
      const midKey = await makeKey();
      const mid = await makeCert({ subject: 'CN=Example Mid', key: midKey, ca: true, issuer: { cert: root.ca, key: root.caKey }, notBefore: new Date(Date.now() - 400 * DAY), notAfter: new Date(Date.now() - DAY) });
      const key = await makeKey();
      const leaf = await makeCert({ subject: 'CN=Example Card Signer', key, issuer: { cert: mid, key: midKey } });
      const { token } = await issue({ key, header: x5cHeader(leaf, mid) });
      const signer = await parseKeyInput(certPem(leaf), 's.pem');
      assert.equal((await verifyCard(token, signer)).verdict, 'VERIFIED');
      checkSetAside(await verifyCard(token, mergeStores(await unrelatedCa(), signer)), 'supplied-key');
      // the issuer's own root is not set aside: the expired intermediate stops the card
      expectRefused(await verifyCard(token, mergeStores(signer, await parseKeyInput(certPem(root.ca), 'root.pem'))), 'CHAIN_CA_INVALID');
    });

    test('JWKS that carries its own chain', async () => {
      const pki = await makePki();
      const jwks = jwksOf({ jwk: pki.signerKey.publicJwk, kid: pki.signerKey.thumbprint, extra: { x5c: [certB64(pki.signer), certB64(pki.ca)] } });
      const { token } = await issue({ key: pki.signerKey });
      checkSetAside(await verifyCard(token, mergeStores(await unrelatedCa(), await parseKeyInput(jwks, 'jwks.json'))), 'key-file');
    });

    test('two self-signed signer certificates with the same name (a renewed key) do not get in each other’s way', async () => {
      const [k1, k2] = [await makeKey(), await makeKey()];
      const [c1, c2] = [await makeCert({ subject: 'CN=Example Signer', key: k1 }), await makeCert({ subject: 'CN=Example Signer', key: k2 })];
      const store = mergeStores(await parseKeyInput(certPem(c1), 'old.pem'), await parseKeyInput(certPem(c2), 'new.pem'));
      for (const [k, c] of [[k1, c1], [k2, c2]] as const) {
        for (const header of [undefined, x5cHeader(c)]) {
          const { token } = await issue({ key: k, header });
          assert.equal((await verifyCard(token, store)).verdict, 'VERIFIED');
        }
      }
    });

    test('the right CA next to it is still the one used', async () => {
      const pki = await makePki();
      const { token } = await issue({ key: pki.signerKey, header: x5cHeader(pki.signer) });
      const r = await verifyCard(token, mergeStores(await unrelatedCa(), await parseKeyInput(certPem(pki.ca), 'ca.pem')));
      assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
      assert.equal(r.signer?.trust, 'supplied-ca');
      assert.ok(!r.notes.some((n) => n.includes('not used for this card')));
    });
  });

  test('a code wrapped over several lines is read', async () => {
    const key = await makeKey();
    const { token } = await issue({ key });
    const wrapped = token.replace(/(.{64})/g, '$1\r\n  ');
    assert.equal(classifyText(wrapped), 'token');
    assert.equal((await verifyCard(wrapped, await jwksStore(key))).verdict, 'VERIFIED');
  });

  test('surrounding whitespace and line breaks are trimmed', async () => {
    const key = await makeKey();
    const { token } = await issue({ key });
    assert.equal((await verifyCard(`\n  ${token}\r\n\t`, await jwksStore(key))).verdict, 'VERIFIED');
  });

  test('clock skew of 60 s is allowed', async () => {
    const key = await makeKey();
    const t = now();
    const { token } = await issue({ key, plain: { vct: 'x', iat: t + 30, nbf: t + 30, exp: t - 30 } });
    assert.equal((await verifyCard(token, await jwksStore(key), { now: t })).verdict, 'VERIFIED');
  });
});

describe('key needed and signer not trusted', () => {
  test('no key: KEY NEEDED', async () => {
    const key = await makeKey();
    const { token } = await issue({ key });
    const r = await verifyCard(token, emptyStore());
    expectRefused(r, 'KEY_NEEDED', 'KEY_NEEDED');
    assert.equal(r.retryWithKey, true);
  });

  test('header x5c without a supplied anchor: SIGNED BUT SIGNER NOT TRUSTED, never VERIFIED', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer), certB64(pki.ca)] } });
    const r = await verifyCard(token, emptyStore());
    assert.equal(r.verdict, 'SIGNER_NOT_TRUSTED');
    assert.equal(r.signer?.trust, 'none');
  });

  test('a CA alone with a card that has no x5c asks for the signer certificate', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.ca), 'ca.pem')), 'KEY_NEEDED_CA_ONLY', 'KEY_NEEDED');
  });
});

describe('refusals', () => {
  test('changed disclosure', async () => {
    const key = await makeKey();
    const { jws, disclosures } = await issue({ key });
    const changed = makeDisclosure(salt(), 'given_name', 'Mallory');
    const token = [jws, changed, ...disclosures.slice(1)].join('~') + '~';
    expectRefused(await verifyCard(token, await jwksStore(key)), 'DISCLOSURE_UNREFERENCED');
  });

  test('changed payload', async () => {
    const key = await makeKey();
    const { token, payload } = await issue({ key });
    const [h, , rest] = token.split('.');
    const forged = b64json({ ...payload, exp: (payload.exp as number) + 1000 });
    expectRefused(await verifyCard(`${h}.${forged}.${rest}`, await jwksStore(key)), 'SIGNATURE_INVALID');
  });

  test('changed signature byte', async () => {
    const key = await makeKey();
    const { token } = await issue({ key });
    const [h, p, rest] = token.split('.');
    const [sig, ...tail] = rest.split('~');
    const bytes = b64urlDecode(sig);
    bytes[10] ^= 0x01;
    const r = await verifyCard(`${h}.${p}.${[b64urlEncode(bytes), ...tail].join('~')}`, await jwksStore(key));
    expectRefused(r, 'SIGNATURE_INVALID');
    assert.equal(r.retryWithKey, false, 'the key matched the kid, so the card was changed');
  });

  test('wrong key with the same kid', async () => {
    const key = await makeKey();
    const other = await makeKey();
    const { token } = await issue({ key });
    expectRefused(await verifyCard(token, await jwksStore(other, key.thumbprint)), 'SIGNATURE_INVALID');
  });

  test('wrong key without an identifier: refused, and another key may be tried', async () => {
    const key = await makeKey();
    const other = await makeKey();
    const { token } = await issue({ key });
    const r = await verifyCard(token, await parseKeyInput(other.spkiPem, 'other.pem'));
    expectRefused(r, 'SIGNATURE_INVALID');
    assert.equal(r.retryWithKey, true);
  });

  test('wrong kid: the supplied key is not the one the card names (even if it would verify)', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: 'issuer-key-1' } });
    const r = await verifyCard(token, await jwksStore(key, 'issuer-key-2'));
    expectRefused(r, 'KEY_NOT_NAMED', 'KEY_NEEDED');
    assert.equal(r.retryWithKey, true);
  });

  test('wrong kid for a certificate', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: 'not-this-cert' } });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.signer), 's.pem')), 'KEY_NOT_NAMED', 'KEY_NEEDED');
  });

  test('key and alg mismatch: P-384 key for an ES256 card', async () => {
    const key = await makeKey('ES256');
    const p384 = await makeKey('ES384');
    const { token } = await issue({ key });
    expectRefused(await verifyCard(token, await jwksStore(p384, key.thumbprint)), 'KEY_ALG_MISMATCH');
  });

  test('key and alg mismatch: JWK alg says ES384', async () => {
    const key = await makeKey('ES256');
    const { token } = await issue({ key });
    const store = await parseKeyInput(jwksOf({ jwk: key.publicJwk, kid: key.thumbprint, extra: { alg: 'ES384' } }), 'k.json');
    expectRefused(await verifyCard(token, store), 'KEY_ALG_MISMATCH');
  });

  test('alg none', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, header: { alg: 'none', typ: 'dc+sd-jwt' } });
    expectRefused(await verifyCard(token, await jwksStore(key)), 'ALG_NONE');
  });

  test('HS256 with the public key as the secret', async () => {
    const { createHmac } = await import('node:crypto');
    const key = await makeKey();
    const secret = key.spkiPem;
    const h = b64json({ alg: 'HS256', typ: 'dc+sd-jwt' });
    const p = b64json({ ...defaultPlain() });
    const sig = createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
    expectRefused(await verifyCard(`${h}.${p}.${sig}~`, await parseKeyInput(key.spkiPem, 'k.pem')), 'ALG_SYMMETRIC');
  });

  test('RS256 and other algorithms are not allowed', async () => {
    const key = await makeKey();
    for (const alg of ['RS256', 'PS256', 'ES256K', 'EdDSA448']) {
      const { token } = await issue({ key, header: { alg, typ: 'dc+sd-jwt' } });
      expectRefused(await verifyCard(token, await jwksStore(key)), 'ALG_NOT_ALLOWED');
    }
  });

  test('crit header', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: key.thumbprint, crit: ['exp'] } });
    expectRefused(await verifyCard(token, await jwksStore(key)), 'CRIT_PRESENT');
  });

  test('wrong or missing typ', async () => {
    const key = await makeKey();
    for (const header of [{ alg: 'ES256', typ: 'JWT' }, { alg: 'ES256' }, { alg: 'ES256', typ: 'kb+jwt' }]) {
      const { token } = await issue({ key, header });
      expectRefused(await verifyCard(token, await jwksStore(key)), 'TYP_INVALID');
    }
  });

  test('expired', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, plain: { vct: 'x', iat: now() - 1000 * 86400, exp: now() - 3600 } });
    expectRefused(await verifyCard(token, await jwksStore(key)), 'EXPIRED');
  });

  test('not yet valid', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, plain: { vct: 'x', nbf: now() + 3600 } });
    expectRefused(await verifyCard(token, await jwksStore(key)), 'NOT_YET_VALID');
  });

  test('issued in the future', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, plain: { vct: 'x', iat: now() + 3600 } });
    expectRefused(await verifyCard(token, await jwksStore(key)), 'ISSUED_IN_FUTURE');
  });

  test('exp, nbf and iat must be numbers', async () => {
    const key = await makeKey();
    for (const plain of [{ vct: 'x', exp: '2099-01-01' }, { vct: 'x', nbf: true }, { vct: 'x', iat: null }]) {
      const { token } = await issue({ key, plain });
      expectRefused(await verifyCard(token, await jwksStore(key)), 'CLAIM_TYPE_INVALID');
    }
  });

  test('vct missing, empty or not a string', async () => {
    const key = await makeKey();
    for (const plain of [{ iat: now() }, { vct: '' }, { vct: 42 }]) {
      const { token } = await issue({ key, plain });
      expectRefused(await verifyCard(token, await jwksStore(key)), 'VCT_INVALID');
    }
  });

  test('CA mismatch: the signer certificate does not chain to the supplied CA', async () => {
    const pki = await makePki();
    const other = await makePki();
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(other.ca), 'ca.pem'));
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, store), 'CHAIN_BROKEN');
  });

  test('CA mismatch with header x5c', async () => {
    const pki = await makePki();
    const other = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer)] } });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(other.ca), 'ca.pem')), 'CHAIN_BROKEN');
  });

  test('a CA with the same name but a different key is refused', async () => {
    const pki = await makePki();
    const impostorKey = await makeKey();
    const impostor = await makeCert({ subject: 'CN=Example Test CA,O=Example Issuer', key: impostorKey, ca: true });
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(impostor), 'ca.pem'));
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, store), 'CHAIN_BROKEN');
  });

  test('header x5c with only an unrelated CA added is refused', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: x5cHeader(pki.signer) });
    expectRefused(await verifyCard(token, await unrelatedCa()), 'CHAIN_BROKEN');
  });

  test('header x5c with an unrelated CA and an unrelated key is refused', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: x5cHeader(pki.signer) });
    expectRefused(await verifyCard(token, mergeStores(await unrelatedCa(), await jwksStore(await makeKey()))), 'CHAIN_BROKEN');
  });

  test('header x5c: a CA with the issuer’s name but another key is refused even when the signer’s key was added', async () => {
    const pki = await makePki();
    const other = await makePki();
    const { token } = await issue({ key: pki.signerKey, header: x5cHeader(pki.signer) });
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(other.ca), 'ca.pem'));
    expectRefused(await verifyCard(token, store), 'CHAIN_BROKEN');
    // an unrelated CA next to it does not change that
    expectRefused(await verifyCard(token, mergeStores(store, await unrelatedCa())), 'CHAIN_BROKEN');
  });

  test('an issuer certificate that is not marked as a CA is refused even when the signer’s certificate was added', async () => {
    const pki = await makePki('ES256', { ca: { ca: false, keyUsage: KeyUsageFlags.keyCertSign } });
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(pki.ca), 'ca.pem'));
    for (const header of [undefined, x5cHeader(pki.signer)]) {
      const { token } = await issue({ key: pki.signerKey, header });
      expectRefused(await verifyCard(token, store), 'CHAIN_CA_INVALID');
    }
  });

  test('the same when signer and issuer have the same name but the signer is not self-signed', async () => {
    const name = 'CN=Example Signer,O=Example Issuer';
    const pki = await makePki('ES256', { ca: { subject: name, ca: false, keyUsage: KeyUsageFlags.keyCertSign }, signer: { subject: name } });
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(pki.ca), 'ca.pem'));
    for (const header of [undefined, x5cHeader(pki.signer)]) {
      const { token } = await issue({ key: pki.signerKey, header });
      expectRefused(await verifyCard(token, store), 'CHAIN_CA_INVALID');
    }
  });

  test('the issuer’s own CA, expired, is refused even when the signer’s certificate was added', async () => {
    const pki = await makePki('ES256', { ca: { notBefore: new Date(Date.now() - 400 * DAY), notAfter: new Date(Date.now() - DAY) } });
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(pki.ca), 'ca.pem'));
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, mergeStores(store, await unrelatedCa())), 'CHAIN_CA_INVALID');
  });

  test('expired signer certificate', async () => {
    const pki = await makePki('ES256', { signer: { notBefore: new Date(Date.now() - 400 * DAY), notAfter: new Date(Date.now() - DAY) } });
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.signer), 's.pem')), 'CERT_EXPIRED');
    const viaX5c = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer)] } });
    expectRefused(await verifyCard(viaX5c.token, await parseKeyInput(certPem(pki.ca), 'ca.pem')), 'CERT_EXPIRED');
  });

  test('signer certificate not yet valid', async () => {
    const pki = await makePki('ES256', { signer: { notBefore: new Date(Date.now() + 10 * DAY) } });
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.signer), 's.pem')), 'CERT_NOT_YET_VALID');
  });

  test('expired CA certificate', async () => {
    const pki = await makePki('ES256', { ca: { notBefore: new Date(Date.now() - 400 * DAY), notAfter: new Date(Date.now() - DAY) } });
    const store = mergeStores(await parseKeyInput(certPem(pki.signer), 's.pem'), await parseKeyInput(certPem(pki.ca), 'ca.pem'));
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, store), 'CHAIN_CA_INVALID');
  });

  test('CA used as signer: via header x5c', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.caKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.ca)] } });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.ca), 'ca.pem')), 'CERT_IS_CA');
  });

  test('CA used as signer: card signed with the supplied CA key', async () => {
    const pki = await makePki();
    const { token } = await issue({ key: pki.caKey });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.ca), 'ca.pem')), 'CERT_IS_CA');
  });

  test('CA used as signer: a key file whose certificate is a CA', async () => {
    const pki = await makePki();
    const store = await parseKeyInput(jwksOf({ jwk: pki.caKey.publicJwk, kid: pki.caKey.thumbprint, extra: { x5c: [certB64(pki.ca)] } }), 'k.json');
    const { token } = await issue({ key: pki.caKey });
    expectRefused(await verifyCard(token, store), 'CERT_IS_CA');
  });

  test('signer certificate without digitalSignature key usage', async () => {
    const pki = await makePki('ES256', { signer: { keyUsage: 4 } });
    const { token } = await issue({ key: pki.signerKey });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.signer), 's.pem')), 'CERT_KEY_USAGE');
  });

  test('a CA without keyCertSign, or not marked as CA, cannot vouch for the signer', async () => {
    for (const ca of [{ keyUsage: 64 }, { ca: false }]) {
      const pki = await makePki('ES256', { ca });
      const store = await parseKeyInput(jwksOf({ jwk: pki.signerKey.publicJwk, extra: { x5c: [certB64(pki.signer), certB64(pki.ca)] } }), 'k.json');
      const { token } = await issue({ key: pki.signerKey, header: { alg: 'ES256', typ: 'dc+sd-jwt' } });
      expectRefused(await verifyCard(token, store), 'CHAIN_CA_INVALID');
    }
  });

  test('path length constraint', async () => {
    const rootKey = await makeKey();
    const root = await makeCert({ subject: 'CN=Root', key: rootKey, ca: true, pathLen: 0 });
    const midKey = await makeKey();
    const mid = await makeCert({ subject: 'CN=Mid', key: midKey, ca: true, issuer: { cert: root, key: rootKey } });
    const leafKey = await makeKey();
    const leaf = await makeCert({ subject: 'CN=Leaf', key: leafKey, issuer: { cert: mid, key: midKey } });
    const { token } = await issue({ key: leafKey, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(leaf), certB64(mid)] } });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(root), 'root.pem')), 'CHAIN_CA_INVALID');
  });

  test('header x5c that is not a certificate, or not standard base64', async () => {
    const key = await makeKey();
    for (const x5c of [['bm90IGEgY2VydA=='], ['@@@'], 'MII', []]) {
      const { token } = await issue({ key, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c } });
      expectRefused(await verifyCard(token, emptyStore()), 'X5C_INVALID');
    }
  });

  test('header x5c leaf does not hold the signing key', async () => {
    const pki = await makePki();
    const other = await makeKey();
    const { token } = await issue({ key: other, header: { alg: 'ES256', typ: 'dc+sd-jwt', x5c: [certB64(pki.signer)] } });
    expectRefused(await verifyCard(token, await parseKeyInput(certPem(pki.ca), 'ca.pem')), 'SIGNATURE_INVALID');
  });

  test('duplicate JSON keys in header, payload and disclosure', async () => {
    const key = await makeKey();
    const kid = key.thumbprint;
    const a = await issue({ key, headerJson: `{"alg":"ES256","typ":"dc+sd-jwt","kid":"${kid}","alg":"ES256"}` });
    expectRefused(await verifyCard(a.token, await jwksStore(key)), 'JSON_DUPLICATE_KEY');
    const b = await issue({ key, payloadJson: '{"vct":"x","vct":"y"}' });
    expectRefused(await verifyCard(b.token, await jwksStore(key)), 'JSON_DUPLICATE_KEY');
    const c = await issue({ key, extraDisclosures: [b64urlEncode(utf8Encode('["salt","nickname",{"k":1,"k":2}]'))] });
    expectRefused(await verifyCard(c.token, await jwksStore(key)), 'JSON_DUPLICATE_KEY');
  });

  test('__proto__ claim in the payload or a disclosure', async () => {
    const key = await makeKey();
    const a = await issue({ key, payloadJson: '{"vct":"x","__proto__":{"admin":true}}' });
    expectRefused(await verifyCard(a.token, await jwksStore(key)), 'CLAIM_PROTO');
    const d = makeDisclosure(salt(), '__proto__', { polluted: true });
    const b = await issue({ key, extraDisclosures: [d] });
    expectRefused(await verifyCard(b.token, await jwksStore(key)), 'CLAIM_PROTO');
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(({} as Record<string, unknown>).admin, undefined);
  });

  test('oversized input', async () => {
    const r = await verifyCard('a'.repeat(70 * 1024), emptyStore());
    expectRefused(r, 'INPUT_TOO_LARGE');
    const huge = await verifyCard('x'.repeat(300 * 1024), emptyStore());
    expectRefused(huge, 'INPUT_TOO_LARGE');
  });

  test('too many disclosures', async () => {
    const key = await makeKey();
    const { jws } = await issue({ key });
    const r = await verifyCard(jws + '~' + 'WyJhIiwiYiIsMV0~'.repeat(600), emptyStore());
    expectRefused(r, 'INPUT_TOO_LARGE');
  });

  test('not an SD-JWT: plain text, a URL, a plain JWT', async () => {
    expectRefused(await verifyCard('https://example.com/card/123', emptyStore()), 'INPUT_BAD_CHARS');
    expectRefused(await verifyCard('hello', emptyStore()), 'NOT_SD_JWT');
    expectRefused(await verifyCard('', emptyStore()), 'INPUT_EMPTY');
    const key = await makeKey();
    const { jws } = await issue({ key });
    expectRefused(await verifyCard(jws, emptyStore()), 'NOT_SD_JWT');
  });

  test('strict base64url: padding, foreign characters, non-canonical trailing bits', async () => {
    const key = await makeKey();
    const { token } = await issue({ key });
    const [h, p, rest] = token.split('.');
    const sig = rest.split('~')[0];
    // padding character is not in the token alphabet at all
    expectRefused(await verifyCard(`${h}=.${p}.${rest}`, emptyStore()), 'INPUT_BAD_CHARS');
    // non-canonical last character in the signature (an ES256 signature is 86 chars: 2 spare bits)
    const last = sig[sig.length - 1];
    const idx = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.indexOf(last);
    const bad = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[idx | 1];
    const tampered = token.replace(`.${sig}~`, `.${sig.slice(0, -1)}${bad}~`);
    expectRefused(await verifyCard(tampered, await jwksStore(key)), 'FORMAT_INVALID');
    // impossible length (4n + 1 characters)
    assert.equal(sig.slice(0, -1).length % 4, 1);
    expectRefused(await verifyCard(`${h}.${p}.${sig.slice(0, -1)}~`, emptyStore()), 'FORMAT_INVALID');
  });

  test('strict UTF-8 in the payload', async () => {
    const key = await makeKey();
    const h = b64json({ alg: 'ES256', typ: 'dc+sd-jwt', kid: key.thumbprint });
    const p = b64urlEncode(new Uint8Array([0x7b, 0x22, 0x76, 0x63, 0x74, 0x22, 0x3a, 0x22, 0xc3, 0x28, 0x22, 0x7d]));
    const sig = b64urlEncode(await signBytes(key, utf8Encode(`${h}.${p}`)));
    expectRefused(await verifyCard(`${h}.${p}.${sig}~`, await jwksStore(key)), 'FORMAT_INVALID');
  });

  test('missing trailing tilde and empty disclosures', async () => {
    const key = await makeKey();
    const a = await issue({ key, omitTrailingTilde: true });
    expectRefused(await verifyCard(a.token, await jwksStore(key)), 'FORMAT_INVALID');
    const b = await issue({ key });
    expectRefused(await verifyCard(b.token.replace('~', '~~'), await jwksStore(key)), 'FORMAT_INVALID');
  });

  test('header kid must be a string, b64 must not be false', async () => {
    const key = await makeKey();
    const a = await issue({ key, header: { alg: 'ES256', typ: 'dc+sd-jwt', kid: 7 } });
    expectRefused(await verifyCard(a.token, await jwksStore(key)), 'HEADER_INVALID');
    const b = await issue({ key, header: { alg: 'ES256', typ: 'dc+sd-jwt', b64: false } });
    expectRefused(await verifyCard(b.token, await jwksStore(key)), 'HEADER_INVALID');
  });

  test('a changed character anywhere in the JWS is refused', async () => {
    const key = await makeKey();
    const { token, jws } = await issue({ key });
    const store = await jwksStore(key);
    for (const i of [5, jws.indexOf('.') + 5, jws.lastIndexOf('.') + 5]) {
      const r = await verifyCard(flipChar(token, i), store);
      assert.notEqual(r.verdict, 'VERIFIED', `index ${i}`);
    }
  });

  test('signature of the wrong length for the algorithm', async () => {
    const key = await makeKey();
    const { token } = await issue({ key });
    const [h, p, rest] = token.split('.');
    const tail = rest.slice(rest.indexOf('~'));
    const long = b64urlEncode(new Uint8Array(72));
    expectRefused(await verifyCard(`${h}.${p}.${long}${tail}`, await jwksStore(key)), 'SIGNATURE_INVALID');
  });

  test('a card signed with ES256 by a raw JSON payload with nested disclosures verifies', async () => {
    const key = await makeKey();
    const street = makeDisclosure(salt(), 'street_address', '1 Example Road');
    const nationality = makeDisclosure(salt(), 'XX');
    const { digestOf } = await import('../helpers/issuer.ts');
    const payload = {
      vct: 'x',
      address: { _sd: [await digestOf(street)], locality: 'Example Town' },
      nationalities: [{ '...': await digestOf(nationality) }, 'YY'],
    };
    const token = await signRaw(key, { alg: 'ES256', typ: 'dc+sd-jwt', kid: key.thumbprint }, payload, [street, nationality]);
    const r = await verifyCard(token, await jwksStore(key));
    assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
    assert.deepEqual(JSON.parse(JSON.stringify(r.claims)), { vct: 'x', address: { locality: 'Example Town', street_address: '1 Example Road' }, nationalities: ['XX', 'YY'] });
  });
});
