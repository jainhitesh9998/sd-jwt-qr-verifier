// End-to-end tests of dist/index.html in the installed Google Chrome, served over http and
// opened from file://. Every card, key and picture is generated at test time.

import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Browser } from 'playwright-core';
import { cardPhoto, y4mVideo } from '../helpers/qr.ts';
import { pngGradient } from '../helpers/images.ts';
import { privatePkcs8Pem } from '../helpers/issuer.ts';
import { makeFixtures, type Fixtures } from './fixtures.ts';
import {
  chooseImage,
  chooseKeys,
  dropFiles,
  fileUrl,
  foreignRequests,
  launch,
  openPage,
  outDir,
  photoLevels,
  startServer,
  waitVerdict,
  type StaticServer,
} from './harness.ts';

let fx: Fixtures;
let browser: Browser;
let server: StaticServer;

before(async () => {
  fx = await makeFixtures();
  assert.equal(fx.qrVersion, 38);
  browser = await launch();
  server = await startServer();
});

after(async () => {
  await browser?.close();
  await server?.close();
});

for (const mode of ['http', 'file'] as const) {
  describe(`opened over ${mode}`, () => {
    test('a version-38 QR with a JP2 photo in a 39794-5 record, then the JWKS: VERIFIED with the photo, offline, no CSP violations', { timeout: 60000 }, async () => {
      const url = mode === 'http' ? server.url : fileUrl;
      const r = await openPage(browser, url);
      const { page } = r;
      await chooseImage(page, 'card.png', fx.cardQr);
      await waitVerdict(page, 'KEY_NEEDED');
      assert.ok(await page.isVisible('#key-panel'));
      await chooseKeys(page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
      await waitVerdict(page, 'VERIFIED');
      const photo = await photoLevels(page);
      assert.ok(photo.levels > 20, `photo has ${photo.levels} grey levels`);
      assert.ok(photo.cssWidth >= 240, `photo is ${photo.cssWidth}px wide`);
      assert.match((await page.textContent('#result-root')) ?? '', /Alex Example/);
      assert.match((await page.textContent('#result-root')) ?? '', /12 April 1990/);
      assert.ok(await page.isVisible('#key-chip'));
      assert.deepEqual(foreignRequests(r.requests, url), []);
      if (mode === 'http') assert.deepEqual(server.paths.filter((p) => p !== '/'), []);
      assert.deepEqual(await r.violations(), []);
      assert.deepEqual(r.errors, []);
      assert.equal(await page.evaluate(() => document.body.dataset.worker), 'yes');
      await r.context.close();
    });
  });
}

describe('states and refusals', () => {
  test('a tampered card: NOT VERIFIED, no photo, no details shown as good', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await chooseImage(r.page, 'tampered.png', fx.tamperedQr);
    await waitVerdict(r.page, 'NOT_VERIFIED');
    assert.equal(await r.page.$('#photo'), null);
    assert.match((await r.page.textContent('#verdict')) ?? '', /changed or added after it was issued/);
    // nothing from the card is shown as good: any field list sits inside a collapsed details element
    assert.equal(await r.page.evaluate(() => [...document.querySelectorAll('#result-root .fields')].filter((e) => !e.closest('details')).length), 0);
    assert.doesNotMatch((await r.page.innerText('#result-root')) ?? '', /Mallory|Alex/);
    assert.deepEqual(await r.violations(), []);
    await r.context.close();
  });

  test('key needed: the panel explains why and offers one big button', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseImage(r.page, 'card.png', fx.cardQr);
    await waitVerdict(r.page, 'KEY_NEEDED');
    assert.match((await r.page.textContent('#key-panel')) ?? '', /not from the person|Never use a key given to you by the person/);
    assert.ok(await r.page.isVisible('#key-choose'));
    assert.equal(await r.page.$('#photo'), null);
    await r.context.close();
  });

  test('a card whose photo cannot be decoded is still VERIFIED, with a note', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.click('#btn-paste');
    await r.page.fill('#paste-text', fx.badPhoto);
    await r.page.click('#paste-form button[type=submit]');
    await waitVerdict(r.page, 'VERIFIED');
    await r.page.waitForSelector('.photo-missing', { timeout: 15000 });
    assert.match((await r.page.textContent('.photo-missing')) ?? '', /could not be shown/);
    await r.page.waitForSelector('#same-list:has-text("no photo from the code")');
    assert.equal(await r.page.$('#photo'), null);
    await r.context.close();
  });

  test('a pasted private key is refused and not kept', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseImage(r.page, 'card.png', fx.cardQr);
    await waitVerdict(r.page, 'KEY_NEEDED');
    await r.page.click('#key-panel details summary');
    await r.page.fill('#key-text', await privatePkcs8Pem(fx.key));
    await r.page.click('#key-use');
    await r.page.waitForSelector('.key-error');
    assert.match((await r.page.textContent('.key-error')) ?? '', /private key/i);
    assert.equal(await r.page.isVisible('#key-chip'), false);
    await r.context.close();
  });
});

describe('forgiving input (item 2)', () => {
  test('a key file and a QR picture dropped together are told apart by content', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await dropFiles(r.page, [
      { name: 'IMG_0001.dat', type: '', base64: Buffer.from(fx.cardQr).toString('base64') },
      { name: 'download', type: '', base64: Buffer.from(fx.jwks).toString('base64') },
    ]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.ok((await photoLevels(r.page)).levels > 20);
    await r.context.close();
  });

  test('a rotated, tilted photo of the whole card is read (target: under 2 s on a laptop)', { timeout: 90000 }, async () => {
    const photo = cardPhoto(fx.card, { degrees: 14, shear: 0.07, width: 2400, height: 1700, scale: 6 });
    writeFileSync(join(outDir, 'rotated-card.png'), photo);
    const r = await openPage(browser, server.url, { width: 1280, height: 900 });
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    const t0 = Date.now();
    await chooseImage(r.page, 'card-photo.png', photo);
    await waitVerdict(r.page, 'VERIFIED', 30000);
    const ms = Date.now() - t0;
    console.log(`rotated whole-card photo: result after ${ms} ms`);
    assert.ok(ms < 5000, `took ${ms} ms`);
    await r.context.close();
  });

  test('pasting card text anywhere on the page checks it', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.evaluate((text) => {
      const dt = new DataTransfer();
      dt.setData('text/plain', text);
      document.body.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
    }, fx.card2);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.textContent('#result-root')) ?? '', /Sam Sample/);
    await r.context.close();
  });
});

describe('the key step (item 4)', () => {
  test('after the QR is read, adding the key goes straight to the result; the next card reuses the key', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseImage(r.page, 'card.png', fx.cardQr);
    await waitVerdict(r.page, 'KEY_NEEDED');
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.textContent('#key-chip')) ?? '', /Issuer key loaded\s*issuer-jwks\.json/);
    await r.page.click('#again');
    await r.page.waitForSelector('#view-start:not([hidden])');
    await chooseImage(r.page, 'card2.png', fx.card2Qr);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.textContent('#result-root')) ?? '', /Sam Sample/);
    await r.context.close();
  });

  test('a wrong key is reported and not kept; the right key then verifies without rescanning', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseImage(r.page, 'card.png', fx.cardQr);
    await waitVerdict(r.page, 'KEY_NEEDED');
    await chooseKeys(r.page, [{ name: 'other-issuer.json', text: fx.otherJwks }]);
    await r.page.waitForSelector('.key-error');
    assert.match((await r.page.textContent('.key-error')) ?? '', /not the one this card was signed with/);
    assert.equal(await r.page.getAttribute('#verdict', 'data-verdict'), 'KEY_NEEDED');
    assert.equal(await r.page.isVisible('#key-chip'), false);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.textContent('#key-chip')) ?? '', /issuer-jwks\.json/);
    assert.doesNotMatch((await r.page.textContent('#key-chip')) ?? '', /other-issuer/);
    await r.context.close();
  });

  test('remove the key from the chip', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    await r.page.click('#key-remove');
    await r.page.waitForSelector('#key-chip[hidden]', { state: 'attached' });
    await chooseImage(r.page, 'card.png', fx.cardQr);
    await waitVerdict(r.page, 'KEY_NEEDED');
    await r.context.close();
  });
});

describe('errors say what happened (item 6)', () => {
  test('"could not read the code" is not a verdict; "not a card" is not a verdict; a changed card is', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await chooseImage(r.page, 'blank.png', pngGradient(600, 400));
    await r.page.waitForSelector('#view-message:not([hidden])', { timeout: 30000 });
    assert.equal(await r.page.textContent('#message-title'), 'Could not read the code');
    assert.equal(await r.page.$('#verdict'), null);
    assert.ok(await r.page.isVisible('#message-box button.primary'));

    await chooseImage(r.page, 'url.png', fx.urlQr);
    await r.page.waitForSelector('#message-title:text("Not an ID card code")', { timeout: 30000 });
    assert.equal(await r.page.$('#verdict'), null);

    await chooseImage(r.page, 'tampered.png', fx.tamperedQr);
    await waitVerdict(r.page, 'NOT_VERIFIED');
    assert.equal(await r.page.textContent('#verdict-title'), 'Not verified');
    const text = (await r.page.textContent('#view-result')) ?? '';
    assert.doesNotMatch(text, /DISCLOSURE_|VerifyError|at [a-zA-Z]+ \(/);
    await r.context.close();
  });
});

describe('camera (fake video capture)', () => {
  test('scanning with the camera reads the card and stops the stream', { timeout: 90000 }, async () => {
    const video = join(outDir, 'fake-camera.y4m');
    writeFileSync(video, y4mVideo(fx.card, 1280, 720, 3));
    const cam = await launch(['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', `--use-file-for-fake-video-capture=${video}`]);
    try {
      const r = await openPage(cam, server.url, { width: 390, height: 844 }, { permissions: ['camera'] });
      await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
      await r.page.click('#btn-scan');
      await waitVerdict(r.page, 'VERIFIED', 45000);
      assert.equal(await r.page.evaluate(() => (document.getElementById('video') as HTMLVideoElement).srcObject), null);
      assert.deepEqual(await r.violations(), []);
      await r.context.close();
    } finally {
      await cam.close();
    }
  });

  test('with no camera, the page says so and offers a photo instead', { timeout: 60000 }, async () => {
    // headless Chrome without a fake device has no camera
    const r = await openPage(browser, server.url);
    await r.page.click('#btn-scan');
    await r.page.waitForSelector('#view-message:not([hidden])', { timeout: 20000 });
    assert.equal(await r.page.textContent('#message-title'), 'No camera found');
    assert.match((await r.page.textContent('#message-box button.primary')) ?? '', /Choose a photo/);
    await r.context.close();
  });

  test('a refused camera explains how to allow it, with a photo as the way out', { timeout: 60000 }, async () => {
    const cam = await launch(['--use-fake-device-for-media-stream']);
    try {
      const r = await openPage(cam, server.url);
      await r.page.click('#btn-scan');
      await r.page.waitForSelector('#view-message:not([hidden])', { timeout: 20000 });
      assert.equal(await r.page.textContent('#message-title'), 'Camera blocked');
      assert.match((await r.page.textContent('#message-box button.primary')) ?? '', /Choose a photo/);
      await r.context.close();
    } finally {
      await cam.close();
    }
  });
});
