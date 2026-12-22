import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { b64Decode, b64DecodeAny, b64urlDecode, b64urlEncode, EncodingError, utf8Decode } from '../../src/core/bytes.ts';
import { JsonParseError, parseJsonStrict } from '../../src/core/json.ts';
import { classifyBytes, classifyText } from '../../src/core/classify.ts';
import { displayRows, formatIsoDate, formatTimestamp, holderName, labelFor } from '../../src/core/present.ts';
import { pngGradient } from '../helpers/images.ts';

describe('base64url and base64', () => {
  test('round trip', () => {
    for (let n = 0; n < 40; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n) & 255);
      assert.deepEqual(b64urlDecode(b64urlEncode(b)), b);
    }
  });

  test('strict base64url', () => {
    assert.throws(() => b64urlDecode('QQ=='), EncodingError);
    assert.throws(() => b64urlDecode('Q+=='), EncodingError);
    assert.throws(() => b64urlDecode('QQ/A'), EncodingError);
    assert.throws(() => b64urlDecode('A'), EncodingError);
    assert.throws(() => b64urlDecode('QR'), EncodingError, 'non-canonical trailing bits');
    assert.throws(() => b64urlDecode('QUJ'), EncodingError, 'non-canonical trailing bits');
    assert.throws(() => b64urlDecode('QQ\n'), EncodingError);
    assert.deepEqual(b64urlDecode('QQ'), new Uint8Array([65]));
  });

  test('strict base64 for x5c', () => {
    assert.deepEqual(b64Decode('QQ=='), new Uint8Array([65]));
    assert.throws(() => b64Decode('QQ'), EncodingError);
    assert.throws(() => b64Decode('Q-=='), EncodingError);
    assert.throws(() => b64Decode('QR=='), EncodingError);
    assert.throws(() => b64Decode('Q=Q='), EncodingError);
  });

  test('lenient base64 for images still rejects foreign characters', () => {
    assert.deepEqual(b64DecodeAny('QQ=='), new Uint8Array([65]));
    assert.deepEqual(b64DecodeAny('-_8'), new Uint8Array([0xfb, 0xff]));
    assert.throws(() => b64DecodeAny('QQ!'), EncodingError);
  });

  test('strict UTF-8', () => {
    assert.equal(utf8Decode(new Uint8Array([0xc3, 0xa9])), 'é');
    assert.throws(() => utf8Decode(new Uint8Array([0xc3, 0x28])), EncodingError);
    assert.throws(() => utf8Decode(new Uint8Array([0xed, 0xa0, 0x80])), EncodingError, 'encoded surrogate');
    assert.throws(() => utf8Decode(new Uint8Array([0xc0, 0xaf])), EncodingError, 'overlong');
  });
});

describe('strict JSON', () => {
  test('duplicate member names', () => {
    assert.throws(() => parseJsonStrict('{"a":1,"a":1}'), (e: unknown) => e instanceof JsonParseError && e.kind === 'duplicate');
    assert.throws(() => parseJsonStrict('{"x":{"b":1,"b":2}}'), (e: unknown) => e instanceof JsonParseError && e.kind === 'duplicate');
    // escapes that spell the same name are duplicates too
    assert.throws(() => parseJsonStrict('{"a":1,"\\u0061":2}'), (e: unknown) => e instanceof JsonParseError && e.kind === 'duplicate');
  });

  test('__proto__ is an ordinary member and pollutes nothing', () => {
    const v = parseJsonStrict('{"__proto__":{"polluted":true}}') as Record<string, unknown>;
    assert.equal(Object.getPrototypeOf(v), null);
    assert.ok(Object.prototype.hasOwnProperty.call(v, '__proto__'));
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  });

  test('syntax: trailing commas, comments, single quotes, NaN, leading zeros, BOM, lone surrogates', () => {
    for (const bad of ['{"a":1,}', '[1,]', '{"a":1}//', "{'a':1}", 'NaN', '01', '\uFEFF{}', '"\\ud800"', '"\\udc00x"', '1e999', '"a\u0001"', '{"a" 1}', '', ' ']) {
      assert.throws(() => parseJsonStrict(bad), JsonParseError, JSON.stringify(bad));
    }
  });

  test('valid values', () => {
    assert.deepEqual(JSON.parse(JSON.stringify(parseJsonStrict(' {"a":[1,-2.5e3,true,false,null,"\\u00e9\\ud83d\\ude00"]} '))), { a: [1, -2500, true, false, null, 'é😀'] });
  });

  test('nesting limit', () => {
    assert.throws(() => parseJsonStrict('['.repeat(100) + ']'.repeat(100), 64), (e: unknown) => e instanceof JsonParseError && e.kind === 'depth');
  });
});

describe('sorting dropped input by content', () => {
  test('images, keys, card text', () => {
    assert.equal(classifyBytes(pngGradient(4, 4)), 'image');
    assert.equal(classifyBytes(new TextEncoder().encode('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----')), 'key');
    assert.equal(classifyBytes(new TextEncoder().encode('{"keys":[{"kty":"EC"}]}')), 'key');
    assert.equal(classifyBytes(new Uint8Array([0x30, 0x82, 0x01, 0x00])), 'key');
    assert.equal(classifyText('eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJl~'), 'token');
    assert.equal(classifyText('hello'), 'unknown');
  });
});

describe('plain words', () => {
  test('labels', () => {
    assert.equal(labelFor('given_name'), 'Given name');
    assert.equal(labelFor('birthdate'), 'Date of birth');
    assert.equal(labelFor('placeOfWork'), 'Place of work');
    assert.equal(labelFor('abc'), 'ABC');
  });

  test('dates like 12 April 1990', () => {
    assert.equal(formatIsoDate('1990-04-12'), '12 April 1990');
    assert.equal(formatIsoDate('1990-02-30'), undefined);
    assert.equal(formatIsoDate('2024-02-29T10:00:00Z'), '29 February 2024');
    assert.equal(formatTimestamp(639878400, 'UTC'), '12 April 1990');
  });

  test('rows: people first, card dates last, photo and technical claims left out', () => {
    const rows = displayRows(
      { vct: 'x', exp: 639878400, document_number: 'D1', portrait: 'abc', family_name: 'Example', given_name: 'Alex', birthdate: '1990-04-12', cnf: {} } as never,
      { photo: { claim: 'portrait', value: 'abc' }, timeZone: 'UTC' },
    );
    assert.deepEqual(rows.map((r) => r.label), ['Given name', 'Family name', 'Date of birth', 'Document number', 'Valid until', 'Credential type']);
    assert.equal(rows[2].value, '12 April 1990');
    assert.equal(holderName({ given_name: 'Alex', family_name: 'Example' } as never), 'Alex Example');
  });
});
