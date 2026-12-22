import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { b64Encode, b64urlEncode } from '../../src/core/bytes.ts';
import { parseDer, DerError } from '../../src/core/der.ts';
import { parseJsonStrict, type JsonObject } from '../../src/core/json.ts';
import { decodePhotoString, extractImage, findPhotoClaim, photoFromClaims, PhotoError } from '../../src/core/photo.ts';
import { cardPhotoRecord, encodeJ2k, iso19794Record, iso39794Record, jp2File, jpegHeader, pngGradient, tlv } from '../helpers/images.ts';

const claims = (o: unknown): JsonObject => parseJsonStrict(JSON.stringify(o)) as JsonObject;

function photoError(fn: () => unknown, kind: string): void {
  try {
    fn();
  } catch (e) {
    assert.ok(e instanceof PhotoError, String(e));
    assert.equal(e.kind, kind, e.message);
    return;
  }
  assert.fail(`expected PhotoError ${kind}`);
}

describe('finding the photo claim', () => {
  test('top-level names in priority order', () => {
    assert.equal(findPhotoClaim(claims({ image: 'b', portrait: 'a' }))?.claim, 'portrait');
    assert.equal(findPhotoClaim(claims({ picture: 'a' }))?.claim, 'picture');
    assert.equal(findPhotoClaim(claims({ Face: 'a' }))?.claim, 'Face');
    assert.equal(findPhotoClaim(claims({ face_image: 'a' }))?.claim, 'face_image');
    assert.equal(findPhotoClaim(claims({ name: 'x' })), undefined);
  });

  test('nested one level', () => {
    const a = findPhotoClaim(claims({ photo: { format: 'jp2', data: 'x'.repeat(100) } }));
    assert.deepEqual([a?.claim, a?.member], ['photo', 'data']);
    const b = findPhotoClaim(claims({ subject: { portrait: 'abc' } }));
    assert.deepEqual([b?.claim, b?.member], ['subject', 'portrait']);
  });

  test('an exact name beats a longer one, nested or not', () => {
    const a = findPhotoClaim(claims({ photo_source: 'issuer', portrait: { image: 'abc' } }));
    assert.deepEqual([a?.claim, a?.member], ['portrait', 'image']);
    const b = findPhotoClaim(claims({ photo_source: 'issuer', holder: { portrait: 'abc' } }));
    assert.deepEqual([b?.claim, b?.member], ['holder', 'portrait']);
  });
});

describe('decoding the photo value', () => {
  test('data: URI, base64 and base64url', () => {
    const png = pngGradient(8, 8);
    assert.deepEqual(decodePhotoString(`data:image/png;base64,${b64Encode(png)}`), png);
    assert.deepEqual(decodePhotoString(b64Encode(png)), png);
    assert.deepEqual(decodePhotoString(b64urlEncode(png)), png);
  });

  test('URLs are never loaded', () => {
    photoError(() => decodePhotoString('https://images.example/face.jpg'), 'url');
  });

  test('invalid base64 and non-base64 data URIs', () => {
    photoError(() => decodePhotoString('not base64 at all!'), 'encoding');
    photoError(() => decodePhotoString('data:image/png,rawbytes'), 'encoding');
  });
});

describe('unwrapping and sizing images', () => {
  test('JP2 inside an ISO/IEC 39794-5 record', async () => {
    const img = extractImage(await cardPhotoRecord(48, 64));
    assert.equal(img.container, 'iso39794-5');
    assert.equal(img.format, 'jp2');
    assert.deepEqual([img.width, img.height], [48, 64]);
  });

  test('raw JPEG 2000 codestream inside a 39794-5 record', async () => {
    const cs = await encodeJ2k(40, 50, 1);
    const img = extractImage(iso39794Record(cs));
    assert.equal(img.format, 'j2k');
    assert.deepEqual([img.width, img.height], [40, 50]);
  });

  test('JP2 inside an ISO/IEC 19794-5 FAC record', async () => {
    const cs = await encodeJ2k(30, 40, 3);
    const img = extractImage(iso19794Record(jp2File(cs, 30, 40, 3), 30, 40));
    assert.equal(img.container, 'iso19794-5');
    assert.equal(img.format, 'jp2');
    assert.deepEqual([img.width, img.height], [30, 40]);
  });

  test('PNG, JPEG and WebP headers', () => {
    const png = extractImage(pngGradient(12, 9));
    assert.deepEqual([png.format, png.width, png.height], ['png', 12, 9]);
    const jpeg = extractImage(jpegHeader(320, 240));
    assert.deepEqual([jpeg.format, jpeg.width, jpeg.height], ['jpeg', 320, 240]);
    const webp = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x58, 10, 0, 0, 0, 0, 0, 0, 0, 99, 0, 0, 49, 0, 0]);
    const w = extractImage(webp);
    assert.deepEqual([w.format, w.width, w.height], ['webp', 100, 50]);
  });

  test('image dimensions are capped before decoding', () => {
    photoError(() => extractImage(jpegHeader(60000, 60000)), 'dimensions');
    photoError(() => extractImage(jpegHeader(0, 10)), 'dimensions');
  });

  test('unknown formats', () => {
    photoError(() => extractImage(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])), 'unknown-format');
  });

  test('malformed DER in a 39794-5 record is refused with bounds checks', async () => {
    const good = await cardPhotoRecord();
    // truncated
    photoError(() => extractImage(good.subarray(0, good.length - 10)), 'malformed');
    // a length that runs past the end
    const long = good.slice();
    long[3] = 0xff;
    photoError(() => extractImage(long), 'malformed');
    // indefinite length
    photoError(() => extractImage(new Uint8Array([0x65, 0x80, 0x04, 0x00, 0x00, 0x00])), 'malformed');
    // trailing data
    photoError(() => extractImage(new Uint8Array([...good, 0x00])), 'malformed');
    // a huge length field
    photoError(() => extractImage(new Uint8Array([0x65, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x00])), 'malformed');
    // non-minimal length
    photoError(() => extractImage(new Uint8Array([0x65, 0x81, 0x02, 0x04, 0x00])), 'malformed');
    // well-formed but no image inside
    photoError(() => extractImage(tlv(0x65, tlv(0xa1, tlv(0x80, new Uint8Array(40))))), 'malformed');
    // deep nesting
    let deep: Uint8Array = tlv(0x80, [1]);
    for (let i = 0; i < 60; i++) deep = tlv(0xa0, deep);
    photoError(() => extractImage(tlv(0x65, deep)), 'malformed');
  });

  test('the DER reader rejects lengths beyond the container and too many nodes', () => {
    assert.throws(() => parseDer(new Uint8Array([0x30, 0x05, 0x02, 0x10, 0x00])), DerError);
    const many = new Uint8Array(2 + 30000 * 2);
    many.set([0x30, 0x00]);
    assert.throws(() => parseDer(many), DerError);
  });

  test('a damaged JP2 inside a valid record is refused', async () => {
    const cs = await encodeJ2k(48, 64, 1);
    const jp2 = jp2File(cs, 48, 64, 1);
    const lying = jp2.slice();
    // the ihdr height no longer matches the codestream
    const ihdr = Buffer.from(lying).indexOf('ihdr');
    lying[ihdr + 7] = 99;
    photoError(() => extractImage(iso39794Record(lying)), 'malformed');
  });

  test('photoFromClaims reports a photo it cannot show without failing', () => {
    const found = photoFromClaims(claims({ portrait: b64urlEncode(new Uint8Array([9, 9, 9, 9, 9, 9, 9, 9, 9])) }));
    assert.ok(found?.error);
    assert.equal(found?.image, undefined);
  });
});

describe('the bundled OpenJPEG decoder decodes the card photo', () => {
  test('JP2 from a 39794-5 record decodes to the right size and pixels', async () => {
    const require = createRequire(import.meta.url);
    const dir = require.resolve('@cornerstonejs/codec-openjpeg').replace(/openjpegjs\.js$/, '');
    const factory = require(`${dir}openjpegwasm_decode.js`);
    const m = await factory({ wasmBinary: readFileSync(`${dir}openjpegwasm_decode.wasm`), print: () => {}, printErr: () => {} });
    const img = extractImage(await cardPhotoRecord(48, 64));
    const d = new m.J2KDecoder();
    d.getEncodedBuffer(img.bytes.length).set(img.bytes);
    d.decode();
    const info = d.getFrameInfo();
    const px: Uint8Array = d.getDecodedBuffer();
    assert.deepEqual([info.width, info.height, info.componentCount], [48, 64, 1]);
    // a gradient: dark top-left, light bottom-right
    assert.ok(px[0] < 40 && px[px.length - 1] > 215, `${px[0]} ${px[px.length - 1]}`);
    d.delete();
  });
});
