import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { b64urlEncode, utf8Encode } from '../../src/core/bytes.ts';
import { parseKeyInput } from '../../src/core/keys.ts';
import { verifyCard, type VerifyResult } from '../../src/core/verify.ts';
import type { ReasonCode } from '../../src/core/reasons.ts';
import { b64json, digestOf, issue, jwksOf, makeDisclosure, makeKey, salt, signRaw, type TestKey } from '../helpers/issuer.ts';

const header = (k: TestKey) => ({ alg: 'ES256', typ: 'dc+sd-jwt', kid: k.thumbprint });
const store = (k: TestKey) => parseKeyInput(jwksOf({ jwk: k.publicJwk, kid: k.thumbprint }), 'jwks.json');

function refused(r: VerifyResult, code: ReasonCode): void {
  assert.equal(r.reason?.code, code, `got ${r.reason?.code} ${r.reason?.detail ?? ''}`);
  assert.equal(r.verdict, 'NOT_VERIFIED');
}

describe('disclosure processing (RFC 9901 section 7.1)', () => {
  test('sha-384 and sha-512 are accepted; others are refused', async () => {
    const key = await makeKey();
    for (const sdAlg of ['sha-384', 'sha-512'] as const) {
      const { token } = await issue({ key, sdAlg });
      const r = await verifyCard(token, await store(key));
      assert.equal(r.verdict, 'VERIFIED', sdAlg);
      assert.equal(r.claims?.family_name, 'Example');
    }
    for (const alg of ['md5', 'SHA-256', 'sha3-256', 1]) {
      const d = makeDisclosure(salt(), 'given_name', 'Alex');
      const token = await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(d)], _sd_alg: alg }, [d]);
      refused(await verifyCard(token, await store(key)), 'SD_ALG_UNSUPPORTED');
    }
  });

  test('recursive: disclosure values containing _sd and array digests', async () => {
    const key = await makeKey();
    const inner = makeDisclosure(salt(), 'locality', 'Example Town');
    const addr = makeDisclosure(salt(), 'address', { _sd: [await digestOf(inner)], country: 'XX' });
    const el = makeDisclosure(salt(), 'B');
    const list = makeDisclosure(salt(), 'tags', ['A', { '...': await digestOf(el) }]);
    const token = await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(addr), await digestOf(list)] }, [addr, inner, list, el]);
    const r = await verifyCard(token, await store(key));
    assert.equal(r.verdict, 'VERIFIED', r.reason?.code);
    assert.deepEqual(JSON.parse(JSON.stringify(r.claims)), { vct: 'x', address: { country: 'XX', locality: 'Example Town' }, tags: ['A', 'B'] });
  });

  test('withheld array elements are removed and counted as hidden', async () => {
    const key = await makeKey();
    const a = makeDisclosure(salt(), 'A');
    const b = makeDisclosure(salt(), 'B');
    const token = await signRaw(key, header(key), { vct: 'x', list: [{ '...': await digestOf(a) }, { '...': await digestOf(b) }] }, [a]);
    const r = await verifyCard(token, await store(key));
    assert.equal(r.verdict, 'VERIFIED');
    assert.deepEqual(r.claims?.list, ['A']);
    assert.equal(r.hiddenCount, 1);
  });

  test('repeated digest in the payload', async () => {
    const key = await makeKey();
    const d = makeDisclosure(salt(), 'given_name', 'Alex');
    const dg = await digestOf(d);
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', _sd: [dg, dg] }, [d]), await store(key)), 'DIGEST_REPEATED');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', _sd: [dg], o: { _sd: [dg] } }, [d]), await store(key)), 'DIGEST_REPEATED');
  });

  test('a disclosure that refers to its own digest does not loop', async () => {
    const key = await makeKey();
    // a value can't contain its own hash, but a decoy digest can repeat inside a disclosure
    const decoy = await digestOf(b64json('decoy'));
    const d = makeDisclosure(salt(), 'o', { _sd: [decoy] });
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(d), decoy] }, [d]), await store(key)), 'DIGEST_REPEATED');
  });

  test('unreferenced disclosure (added after signing)', async () => {
    const key = await makeKey();
    const { token } = await issue({ key, extraDisclosures: [makeDisclosure(salt(), 'nickname', 'Al')] });
    refused(await verifyCard(token, await store(key)), 'DISCLOSURE_UNREFERENCED');
  });

  test('repeated disclosure', async () => {
    const key = await makeKey();
    const { token, disclosures } = await issue({ key });
    refused(await verifyCard(token + disclosures[0] + '~', await store(key)), 'DISCLOSURE_REPEATED');
  });

  test('wrong shapes', async () => {
    const key = await makeKey();
    const bad = async (disclosure: string, payloadExtra: Record<string, unknown> = {}): Promise<VerifyResult> => {
      const token = await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(disclosure)], ...payloadExtra }, [disclosure]);
      return verifyCard(token, await store(key));
    };
    refused(await bad(b64json(['only-salt'])), 'DISCLOSURE_INVALID');
    refused(await bad(b64json(['s', 'a', 'b', 'c'])), 'DISCLOSURE_INVALID');
    refused(await bad(b64json({ salt: 's' })), 'DISCLOSURE_INVALID');
    refused(await bad(b64json([1, 'name', 'v'])), 'DISCLOSURE_INVALID');
    refused(await bad(b64json(['s', 2, 'v'])), 'DISCLOSURE_INVALID');
    // an array element disclosure used for an object property
    refused(await bad(makeDisclosure(salt(), 'v')), 'DISCLOSURE_INVALID');
    // _sd must be an array of strings
    const d = makeDisclosure(salt(), 'given_name', 'Alex');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', _sd: 'abc' }, []), await store(key)), 'DISCLOSURE_INVALID');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', _sd: [42] }, []), await store(key)), 'DISCLOSURE_INVALID');
    // "..." with other members, a non-string digest, or outside an array
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', l: [{ '...': await digestOf(d), x: 1 }] }, [d]), await store(key)), 'DISCLOSURE_INVALID');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', l: [{ '...': 5 }] }, []), await store(key)), 'DISCLOSURE_INVALID');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', o: { '...': 'abc' } }, []), await store(key)), 'DISCLOSURE_INVALID');
    // a claim disclosure used as an array element
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', l: [{ '...': await digestOf(d) }] }, [d]), await store(key)), 'DISCLOSURE_INVALID');
    // _sd_alg nested
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', o: { _sd_alg: 'sha-256' } }, []), await store(key)), 'DISCLOSURE_INVALID');
  });

  test('reserved claim names "_sd" and "..." in a disclosure', async () => {
    const key = await makeKey();
    for (const name of ['_sd', '...']) {
      const d = makeDisclosure(salt(), name, 'v');
      const token = await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(d)] }, [d]);
      refused(await verifyCard(token, await store(key)), 'CLAIM_NAME_RESERVED');
    }
  });

  test('a disclosed claim that collides with an existing one', async () => {
    const key = await makeKey();
    const d = makeDisclosure(salt(), 'given_name', 'Mallory');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', given_name: 'Alex', _sd: [await digestOf(d)] }, [d]), await store(key)), 'CLAIM_COLLISION');
    const d2 = makeDisclosure(salt(), 'given_name', 'Alex');
    refused(await verifyCard(await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(d), await digestOf(d2)] }, [d, d2]), await store(key)), 'CLAIM_COLLISION');
  });

  test('registered claims must not be selectively disclosed', async () => {
    const key = await makeKey();
    for (const [name, value] of [['iss', 'https://issuer.example'], ['nbf', 1], ['exp', 4102444800], ['cnf', { jwk: {} }], ['vct', 'y'], ['vct#integrity', 'sha256-x'], ['status', { status_list: {} }]] as const) {
      const d = makeDisclosure(salt(), name, value);
      const token = await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(d)] }, [d]);
      refused(await verifyCard(token, await store(key)), 'REGISTERED_CLAIM_DISCLOSED');
    }
    // nor have selectively disclosable parts
    const part = makeDisclosure(salt(), 'idx', 3);
    const token = await signRaw(key, header(key), { vct: 'x', status: { _sd: [await digestOf(part)] } }, [part]);
    refused(await verifyCard(token, await store(key)), 'REGISTERED_CLAIM_DISCLOSED');
  });

  test('registered claim names nested below the top level are ordinary claims', async () => {
    const key = await makeKey();
    const d = makeDisclosure(salt(), 'status', 'married');
    const token = await signRaw(key, header(key), { vct: 'x', family: { _sd: [await digestOf(d)] } }, [d]);
    assert.equal((await verifyCard(token, await store(key))).verdict, 'VERIFIED');
  });

  test('__proto__ nested inside a disclosed value', async () => {
    const key = await makeKey();
    const d = b64urlEncode(utf8Encode('["s","extra",{"__proto__":{"x":1}}]'));
    const token = await signRaw(key, header(key), { vct: 'x', _sd: [await digestOf(d)] }, [d]);
    refused(await verifyCard(token, await store(key)), 'CLAIM_PROTO');
  });

  test('deep nesting is refused, not crashed', async () => {
    const key = await makeKey();
    const deep = '['.repeat(200) + ']'.repeat(200);
    const token = await issue({ key, payloadJson: `{"vct":"x","d":${deep}}` });
    refused(await verifyCard(token.token, await store(key)), 'JSON_TOO_DEEP');
  });
});
