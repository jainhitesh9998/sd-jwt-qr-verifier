import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { KeyInputError, parseKeyInput } from '../../src/core/keys.ts';
import { certB64, certPem, makePki } from '../helpers/certs.ts';
import { jwksOf, makeKey, pem, privateJwk, privatePkcs8Pem } from '../helpers/issuer.ts';

async function rejects(input: string | Uint8Array, code: string): Promise<KeyInputError> {
  try {
    await parseKeyInput(input, 'input');
  } catch (e) {
    assert.ok(e instanceof KeyInputError, String(e));
    assert.equal(e.code, code, e.message);
    return e;
  }
  assert.fail(`expected ${code}`);
}

describe('key input', () => {
  test('private key material is refused in every form, with a clear message', async () => {
    const key = await makeKey('ES256');
    const e = await rejects(await privatePkcs8Pem(key), 'PRIVATE_KEY');
    assert.match(e.message, /private key/i);
    assert.match(e.message, /not kept/);
    await rejects('-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----', 'PRIVATE_KEY');
    await rejects('-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----', 'PRIVATE_KEY');
    await rejects('-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----', 'PRIVATE_KEY');
    await rejects('-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----', 'PRIVATE_KEY');
    // a certificate file with a private key appended is refused as a whole
    const pki = await makePki();
    await rejects(certPem(pki.signer) + (await privatePkcs8Pem(pki.signerKey)), 'PRIVATE_KEY');
    const jwk = await privateJwk(key);
    await rejects(JSON.stringify(jwk), 'PRIVATE_KEY');
    await rejects(JSON.stringify({ keys: [{ ...key.publicJwk, kid: 'ok' }, jwk] }), 'PRIVATE_KEY');
    await rejects(JSON.stringify({ kty: 'oct', k: 'c2VjcmV0' }), 'PRIVATE_KEY');
    await rejects(JSON.stringify({ kty: 'RSA', n: 'AQAB', e: 'AQAB', p: 'AQAB' }), 'PRIVATE_KEY');
    const der = new Uint8Array(await webcrypto.subtle.exportKey('pkcs8', key.privateKey));
    await rejects(der, 'PRIVATE_KEY');
  });

  test('a JWKS with x5c that does not match its key is refused', async () => {
    const pki = await makePki();
    const other = await makeKey();
    const e = await rejects(jwksOf({ jwk: other.publicJwk, kid: 'k', extra: { x5c: [certB64(pki.signer)] } }), 'X5C_MISMATCH');
    assert.match(e.message, /does not belong/);
    await rejects(jwksOf({ jwk: pki.signerKey.publicJwk, extra: { x5c: [certB64(pki.signer)], 'x5t#S256': 'A'.repeat(43) } }), 'X5C_MISMATCH');
  });

  test('duplicate members in a JWK are refused', async () => {
    const key = await makeKey();
    const text = JSON.stringify({ ...key.publicJwk, kid: 'a' }).replace('{', '{"kid":"b",');
    await rejects(text, 'DUPLICATE_MEMBER');
  });

  test('certificates are sorted into signer certificates and CA certificates', async () => {
    const pki = await makePki();
    const s = await parseKeyInput(certPem(pki.signer) + certPem(pki.ca), 'chain.pem');
    assert.equal(s.keys.length, 1);
    assert.equal(s.keys[0].kind, 'certificate');
    assert.equal(s.cas.length, 1);
  });

  test('DER certificate bytes and base64 without PEM lines are accepted', async () => {
    const pki = await makePki();
    const der = new Uint8Array(pki.signer.rawData);
    assert.equal((await parseKeyInput(der, 'signer.cer')).keys.length, 1);
    assert.equal((await parseKeyInput(certB64(pki.signer), 'pasted')).keys.length, 1);
  });

  test('public keys: PEM SPKI for P-256, P-384, P-521 and Ed25519; a JWK; a JWKS', async () => {
    for (const alg of ['ES256', 'ES384', 'ES512', 'EdDSA'] as const) {
      const k = await makeKey(alg);
      const s = await parseKeyInput(k.spkiPem, 'k.pem');
      assert.equal(s.keys[0].kind, 'public-key');
      assert.deepEqual(s.keys[0].jwk, k.publicJwk);
      assert.equal(s.keys[0].thumbprint, k.thumbprint);
      assert.equal(s.keys[0].declaredIds.length, 0);
      const j = await parseKeyInput(JSON.stringify(k.publicJwk), 'k.jwk');
      assert.equal(j.keys[0].thumbprint, k.thumbprint);
    }
  });

  test('keys for encryption are not used; files with no usable key are refused', async () => {
    const a = await makeKey();
    const b = await makeKey();
    const s = await parseKeyInput(JSON.stringify({ keys: [{ ...a.publicJwk, use: 'enc' }, { ...b.publicJwk, use: 'sig' }] }), 'k.json');
    assert.equal(s.keys.length, 1);
    assert.equal(s.keys[0].thumbprint, b.thumbprint);
    await rejects(JSON.stringify({ keys: [{ ...a.publicJwk, use: 'enc' }] }), 'UNSUPPORTED');
  });

  test('an EC point that is not on the curve is refused', async () => {
    const k = await makeKey();
    const bad = { ...k.publicJwk, y: k.publicJwk.x };
    await rejects(JSON.stringify(bad), 'INVALID');
  });

  test('unrecognised input', async () => {
    await rejects('hello there', 'UNRECOGNISED');
    await rejects('{"name":"not a key"}', 'UNRECOGNISED');
    await rejects(pem('X509 CRL', new Uint8Array([1, 2, 3])), 'UNSUPPORTED');
    await rejects(new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x05]), 'UNRECOGNISED');
    await rejects('x'.repeat(300 * 1024), 'TOO_LARGE');
  });
});
