// Cross-checks against an independent implementation, @sd-jwt/sd-jwt-vc: tokens it issues must
// verify here with the same claims, and its verdict on our own and on tampered tokens must agree
// with ours.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto, randomBytes } from 'node:crypto';
import { SdJwtVcInstance } from '@sd-jwt/sd-jwt-vc';
import { b64urlDecode, b64urlEncode, utf8Encode } from '../../src/core/bytes.ts';
import { parseKeyInput } from '../../src/core/keys.ts';
import { verifyCard } from '../../src/core/verify.ts';
import { b64json, digestOf, issue, jwksOf, makeDisclosure, makeKey, salt, signBytes, signRaw, type TestKey } from '../helpers/issuer.ts';

const HASH: Record<string, string> = { ES256: 'SHA-256', ES384: 'SHA-384', ES512: 'SHA-512' };

function library(key: TestKey) {
  const params = key.publicJwk.kty === 'OKP' ? { name: 'Ed25519' } : { name: 'ECDSA', hash: HASH[key.alg] };
  return new SdJwtVcInstance({
    signAlg: key.alg,
    signer: async (data: string) => b64urlEncode(await signBytes(key, utf8Encode(data))),
    verifier: async (data: string, sig: string) => webcrypto.subtle.verify(params, key.publicKey, b64urlDecode(sig), utf8Encode(data)),
    hasher: async (data: string | ArrayBuffer, alg: string) => {
      const name = { 'sha-256': 'SHA-256', 'sha-384': 'SHA-384', 'sha-512': 'SHA-512' }[alg];
      if (!name) throw new Error(`unsupported ${alg}`);
      return new Uint8Array(await webcrypto.subtle.digest(name, typeof data === 'string' ? utf8Encode(data) : data));
    },
    hashAlg: 'sha-256',
    saltGenerator: (n: number) => b64urlEncode(randomBytes(n)),
  });
}

async function libraryAccepts(key: TestKey, token: string): Promise<{ ok: boolean; payload?: unknown; error?: string }> {
  try {
    const r = await library(key).verify(token);
    return { ok: true, payload: r.payload };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

const plain = (v: unknown): unknown => JSON.parse(JSON.stringify(v));
const nowSec = () => Math.floor(Date.now() / 1000);

describe('tokens issued by @sd-jwt/sd-jwt-vc verify here with the same claims', () => {
  for (const alg of ['ES256', 'ES384', 'EdDSA'] as const) {
    test(alg, async () => {
      const key = await makeKey(alg);
      const lib = library(key);
      const claims = {
        vct: 'https://credentials.example/identity_card',
        iss: 'https://issuer.example',
        iat: nowSec() - 60,
        exp: nowSec() + 86400,
        given_name: 'Alex',
        family_name: 'Example',
        birthdate: '1990-01-01',
        address: { locality: 'Example Town', country: 'XX' },
        nationalities: ['XX', 'YY'],
      };
      const token = await lib.issue(claims, {
        _sd: ['given_name', 'family_name', 'birthdate', 'address', 'nationalities'],
        address: { _sd: ['locality'] },
        nationalities: { _sd: [0] },
        _sd_decoy: 2,
      } as never, { header: { kid: key.thumbprint } });
      const store = await parseKeyInput(jwksOf({ jwk: key.publicJwk, kid: key.thumbprint }), 'jwks.json');
      const ours = await verifyCard(token, store);
      assert.equal(ours.verdict, 'VERIFIED', `${ours.reason?.code} ${ours.reason?.detail ?? ''}`);
      const theirs = await libraryAccepts(key, token);
      assert.ok(theirs.ok, theirs.error);
      assert.deepEqual(plain(ours.claims), plain(theirs.payload));
      assert.deepEqual(plain(ours.claims), claims);
      assert.ok(ours.hiddenCount >= 2);

      // a presentation with some disclosures withheld
      const parts = token.split('~');
      const fewer = [parts[0], ...parts.slice(1, -1).filter((d) => !Buffer.from(d, 'base64url').toString().includes('birthdate'))].join('~') + '~';
      const oursFewer = await verifyCard(fewer, store);
      const theirsFewer = await libraryAccepts(key, fewer);
      assert.equal(oursFewer.verdict, 'VERIFIED');
      assert.ok(theirsFewer.ok, theirsFewer.error);
      assert.deepEqual(plain(oursFewer.claims), plain(theirsFewer.payload));
      assert.equal(oursFewer.claims?.birthdate, undefined);
    });
  }
});

describe('the library and this verifier agree on our own tokens, valid and broken', () => {
  test('verdicts agree case by case', async () => {
    const key = await makeKey('ES256');
    const store = await parseKeyInput(jwksOf({ jwk: key.publicJwk, kid: key.thumbprint }), 'jwks.json');
    const good = await issue({ key, decoys: 1, withhold: ['birthdate'] });
    const [h, p, rest] = good.token.split('.');
    const sig = rest.split('~')[0];
    const tail = rest.slice(sig.length);
    const sigBytes = b64urlDecode(sig);
    sigBytes[5] ^= 0x40;
    const forgedPayload = b64json({ ...good.payload, vct: 'https://credentials.example/other' });
    const nested = makeDisclosure(salt(), 'locality', 'Example Town');
    const nestedToken = await signRaw(key, { alg: 'ES256', typ: 'dc+sd-jwt', kid: key.thumbprint }, { vct: 'x', address: { _sd: [await digestOf(nested)] } }, [nested]);
    const disclosedVct = makeDisclosure(salt(), 'vct', 'y');
    const disclosedVctToken = await signRaw(key, { alg: 'ES256', typ: 'dc+sd-jwt', kid: key.thumbprint }, { iat: nowSec(), _sd: [await digestOf(disclosedVct)] }, [disclosedVct]);

    const cases: { name: string; token: string; expectValid: boolean }[] = [
      { name: 'valid', token: good.token, expectValid: true },
      { name: 'valid nested', token: nestedToken, expectValid: true },
      { name: 'changed disclosure', token: [good.jws, makeDisclosure(salt(), 'given_name', 'Mallory'), ...good.disclosures.slice(1)].join('~') + '~', expectValid: false },
      { name: 'added disclosure', token: good.token + makeDisclosure(salt(), 'nickname', 'Al') + '~', expectValid: false },
      { name: 'changed payload', token: `${h}.${forgedPayload}.${rest}`, expectValid: false },
      { name: 'changed signature', token: `${h}.${p}.${b64urlEncode(sigBytes)}${tail}`, expectValid: false },
      { name: 'expired', token: (await issue({ key, plain: { vct: 'x', exp: nowSec() - 3600 } })).token, expectValid: false },
      { name: 'not yet valid', token: (await issue({ key, plain: { vct: 'x', nbf: nowSec() + 3600 } })).token, expectValid: false },
      { name: 'wrong typ', token: (await issue({ key, header: { alg: 'ES256', typ: 'JWT', kid: key.thumbprint } })).token, expectValid: false },
      { name: 'vct disclosed', token: disclosedVctToken, expectValid: false },
    ];
    for (const c of cases) {
      const ours = await verifyCard(c.token, store);
      const theirs = await libraryAccepts(key, c.token);
      assert.equal(ours.verdict === 'VERIFIED', c.expectValid, `ours on ${c.name}: ${ours.reason?.code}`);
      assert.equal(theirs.ok, c.expectValid, `library on ${c.name}: ${theirs.error ?? 'accepted'}`);
      if (c.expectValid) assert.deepEqual(plain(ours.claims), plain(theirs.payload), c.name);
    }
  });
});
