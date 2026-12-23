// End-to-end tests of dist/index.html in the installed Google Chrome, served over http and
// opened from file://. Every card, key and picture is generated at test time.

import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import type { Browser, Page } from 'playwright-core';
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
    assert.equal(await r.page.locator('#photo').count(), 0);
    assert.match((await r.page.textContent('#verdict')) ?? '', /The details on this card were changed/);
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
    assert.equal(await r.page.locator('#photo').count(), 0);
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
    await r.page.waitForSelector('#verdict-next:has-text("another ID with a photo")');
    assert.equal(await r.page.locator('#photo').count(), 0);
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
    assert.match((await r.page.textContent('.key-error')) ?? '', /doesn’t match this card/);
    assert.equal(await r.page.getAttribute('#verdict', 'data-verdict'), 'KEY_NEEDED');
    assert.equal(await r.page.isVisible('#key-chip'), false);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.textContent('#key-chip')) ?? '', /issuer-jwks\.json/);
    assert.doesNotMatch((await r.page.textContent('#key-chip')) ?? '', /other-issuer/);
    await r.context.close();
  });

  test('a CA certificate left from another issuer: adding this card’s signer certificate still verifies it', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'other-ca.pem', text: fx.unrelatedCa }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    await dropFiles(r.page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(fx.certCard).toString('base64') }]);
    await waitVerdict(r.page, 'NOT_VERIFIED');
    await chooseKeys(r.page, [{ name: 'signer.pem', text: fx.certCardSigner }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.innerText('#result-root')) ?? '', /Kim Specimen/);
    await r.context.close();
  });

  test('“Signed by” names what confirmed the card: the CA when a CA did, else the key file', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await dropFiles(r.page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(fx.certCard).toString('base64') }]);
    await waitVerdict(r.page, 'SIGNER_NOT_TRUSTED');
    await chooseKeys(r.page, [{ name: 'signer.pem', text: fx.certCardSigner }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match((await r.page.textContent('.signer')) ?? '', /Checked with signer\.pem\. Only trust this if it came from the issuer/);
    await chooseKeys(r.page, [{ name: 'ca.pem', text: fx.certCardCa }]);
    await r.page.waitForFunction(() => /Checked with the CA certificate you added/.test(document.querySelector('.signer')?.textContent ?? ''));
    await r.context.close();
  });

  test('a card from another issuer, with a key already loaded: a warning, not a friendly "key needed"', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'other-issuer.json', text: fx.otherJwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    await chooseImage(r.page, 'card.png', fx.cardQr);
    await waitVerdict(r.page, 'KEY_NEEDED');
    assert.equal(await r.page.textContent('#verdict-title'), 'Issuer not confirmed');
    assert.match((await r.page.getAttribute('#verdict', 'class')) ?? '', /verdict-warn/);
    assert.match((await r.page.textContent('#verdict')) ?? '', /doesn’t match the issuer key you added.*Don’t accept it/);
    assert.ok(await r.page.isVisible('#key-choose'));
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
    assert.equal(await r.page.locator('#verdict').count(), 0);
    assert.ok(await r.page.isVisible('#message-box button.primary'));

    await chooseImage(r.page, 'url.png', fx.urlQr);
    await r.page.waitForSelector('#message-title:text("Not an ID card code")', { timeout: 30000 });
    assert.equal(await r.page.locator('#verdict').count(), 0);

    await chooseImage(r.page, 'tampered.png', fx.tamperedQr);
    await waitVerdict(r.page, 'NOT_VERIFIED');
    assert.equal(await r.page.textContent('#verdict-title'), 'Not verified');
    const text = await r.page.innerText('#view-result'); // what is visible: the code is in the closed technical details
    assert.doesNotMatch(text, /DISCLOSURE_|VerifyError|at [a-zA-Z]+ \(/);
    await r.context.close();
  });
});

describe('inside another page', () => {
  test('the verifier does not run in a frame', { timeout: 60000 }, async () => {
    const other = createServer((_, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><iframe src="${server.url}" width="400" height="600"></iframe>`);
    });
    await new Promise<void>((done) => other.listen(0, '127.0.0.1', done));
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await page.goto(`http://127.0.0.1:${(other.address() as AddressInfo).port}/`);
      const frame = page.frameLocator('iframe');
      await frame.locator('#framed').waitFor({ timeout: 15000 });
      assert.match((await frame.locator('body').innerText()) ?? '', /Open this page on its own/);
      assert.equal(await frame.locator('#btn-scan').count(), 0);
      assert.equal(await frame.locator('a').getAttribute('href'), server.url);
    } finally {
      await context.close();
      other.close();
    }
  });
});

describe('late work never replaces a newer card', () => {
  /** Makes opening the next picture take this long. */
  const slowNextPicture = (page: Page, ms: number) =>
    page.evaluate((delay) => {
      const real = window.createImageBitmap.bind(window) as (...a: unknown[]) => Promise<ImageBitmap>;
      let first = true;
      (window as unknown as { createImageBitmap: unknown }).createImageBitmap = async (...a: unknown[]) => {
        if (first) {
          first = false;
          await new Promise((r) => setTimeout(r, delay));
        }
        return real(...a);
      };
    }, ms);
  const text = async (page: Page) => (await page.innerText('#result-root')) ?? '';

  test('a slow picture of card A does not replace card B, checked meanwhile', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await slowNextPicture(r.page, 1200);
    await chooseImage(r.page, 'a.png', fx.cardQr);
    await r.page.waitForTimeout(500);
    await dropFiles(r.page, [{ name: 'b.txt', type: 'text/plain', base64: Buffer.from(fx.card2).toString('base64') }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match(await text(r.page), /Sam Sample/);
    await r.page.waitForTimeout(1800);
    assert.match(await text(r.page), /Sam Sample/);
    assert.doesNotMatch(await text(r.page), /Alex/);
    assert.ok(await r.page.isVisible('#view-result'));
    await r.context.close();
  });

  test('a key replaced while a card is being checked: the result is always the new key’s', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    // hold the first two signature checks, and the import of the replacement key
    await r.page.evaluate(() => {
      const w = window as unknown as { checks: number; release: Record<string, () => void>; holdImport: boolean };
      Object.assign(w, { checks: 0, release: {}, holdImport: false });
      const s = crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
      const verify = s.verify.bind(s);
      const importKey = s.importKey.bind(s);
      s.verify = async (...a) => {
        const n = ++w.checks;
        if (n <= 2) await new Promise<void>((done) => (w.release[`check${n}`] = done));
        return verify(...a);
      };
      s.importKey = async (...a) => {
        if (w.holdImport && !w.release.import) await new Promise<void>((done) => (w.release.import = done));
        return importKey(...a);
      };
    });
    type Held = { checks: number; release: Record<string, (() => void) | undefined>; holdImport: boolean };
    const release = async (name: string): Promise<void> => {
      await r.page.evaluate((n) => (window as unknown as Held).release[n]?.(), name);
    };
    await dropFiles(r.page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(fx.card2).toString('base64') }]);
    await r.page.waitForFunction(() => (window as unknown as Held).checks === 1);
    await r.page.evaluate(() => {
      (window as unknown as Held).holdImport = true;
      document.getElementById('key-change')!.click();
    });
    await chooseKeys(r.page, [{ name: 'other-issuer.json', text: fx.otherJwks }]);
    await r.page.waitForFunction(() => !!(window as unknown as Held).release.import);
    await release('check1');
    await r.page.waitForTimeout(200);
    await release('import');
    await r.page.waitForTimeout(200);
    await release('check2');
    await r.page.waitForFunction(() => document.getElementById('verdict-title')?.textContent === 'Issuer not confirmed');
    await r.page.waitForTimeout(400);
    assert.equal(await r.page.textContent('#verdict-title'), 'Issuer not confirmed');
    assert.match((await r.page.textContent('#key-chip')) ?? '', /other-issuer/);
    await r.context.close();
  });

  /** Makes the next signature check take this long. */
  const slowNextCheck = (page: Page, ms: number) =>
    page.evaluate((delay) => {
      const s = crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
      const real = s.verify.bind(s);
      let first = true;
      s.verify = async (...a) => {
        if (first) {
          first = false;
          await new Promise((r) => setTimeout(r, delay));
        }
        return real(...a);
      };
    }, ms);
  const drop = (page: Page, card: string) => dropFiles(page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(card).toString('base64') }]);

  test('a check that is cancelled does not come back', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    await slowNextCheck(r.page, 1000);
    await drop(r.page, fx.card);
    await r.page.click('#busy-cancel');
    await r.page.waitForTimeout(1500);
    assert.ok(await r.page.isVisible('#view-start'));
    await r.context.close();
  });

  test('a slow check of card A does not replace card B', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    await slowNextCheck(r.page, 1000);
    await drop(r.page, fx.card);
    await r.page.waitForSelector('#view-busy:not([hidden])');
    await drop(r.page, fx.card2);
    await waitVerdict(r.page, 'VERIFIED');
    await r.page.waitForTimeout(1500);
    assert.match(await text(r.page), /Sam Sample/);
    assert.doesNotMatch(await text(r.page), /Alex/);
    await r.context.close();
  });

  test('a slow check with a key that was replaced meanwhile does not decide the result', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    await slowNextCheck(r.page, 1000);
    await drop(r.page, fx.card2);
    await r.page.waitForSelector('#view-busy:not([hidden])');
    await r.page.evaluate(() => document.getElementById('key-change')!.click());
    await chooseKeys(r.page, [{ name: 'other-issuer.json', text: fx.otherJwks }]);
    await waitVerdict(r.page, 'KEY_NEEDED');
    await r.page.waitForTimeout(1500); // the check with the old key ends in this time
    assert.equal(await r.page.textContent('#verdict-title'), 'Issuer not confirmed');
    await r.context.close();
  });

  test('a photo that fails late changes its own card’s page only', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await r.page.waitForSelector('#key-chip:not([hidden])');
    // on its own: the photo and the request to compare it both go away
    await drop(r.page, fx.emptyPng);
    await r.page.waitForSelector('.photo-missing');
    assert.match(await text(r.page), /Robin Example/);
    assert.doesNotMatch(await text(r.page), /Does the photo match/);
    // with another card on the page by then: that card is left alone
    await slowNextPicture(r.page, 1000);
    await drop(r.page, fx.emptyPng);
    await r.page.waitForSelector('#photo[data-ready="false"]');
    await drop(r.page, fx.card2);
    await photoLevels(r.page);
    await r.page.waitForTimeout(1500);
    assert.match(await text(r.page), /Sam Sample/);
    assert.match(await text(r.page), /Does the photo match/);
    await r.context.close();
  });

  test('reading can be cancelled, and its result does not come back', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await slowNextPicture(r.page, 1200);
    await chooseImage(r.page, 'a.png', fx.cardQr);
    await r.page.click('#busy-cancel');
    assert.ok(await r.page.isVisible('#view-start'));
    await r.page.waitForTimeout(2500);
    assert.ok(await r.page.isVisible('#view-start'));
    assert.equal(await r.page.isVisible('#verdict'), false);
    await r.context.close();
  });

  test('a slow unreadable picture does not replace a newer result with an error', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await slowNextPicture(r.page, 800);
    await chooseImage(r.page, 'blank.png', pngGradient(300, 300));
    await r.page.waitForTimeout(400);
    await dropFiles(r.page, [{ name: 'b.txt', type: 'text/plain', base64: Buffer.from(fx.card2).toString('base64') }]);
    await waitVerdict(r.page, 'VERIFIED');
    await r.page.waitForTimeout(2500);
    assert.ok(await r.page.isVisible('#view-result'));
    assert.match(await text(r.page), /Sam Sample/);
    await r.context.close();
  });

  test('a key added while a picture is being read is used for that picture', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await slowNextPicture(r.page, 900);
    await chooseImage(r.page, 'a.png', fx.cardQr);
    await r.page.waitForTimeout(400);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await waitVerdict(r.page, 'VERIFIED');
    assert.match(await text(r.page), /Alex Example/);
    await r.context.close();
  });

  test('a key removed while a picture is being read is not used, and the previous card does not come back', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await dropFiles(r.page, [{ name: 'b.txt', type: 'text/plain', base64: Buffer.from(fx.card2).toString('base64') }]);
    await waitVerdict(r.page, 'VERIFIED');
    await slowNextPicture(r.page, 1200);
    await chooseImage(r.page, 'a.png', fx.cardQr);
    await r.page.waitForSelector('#view-busy:not([hidden])');
    await r.page.click('#key-remove');
    await waitVerdict(r.page, 'KEY_NEEDED');
    await r.page.waitForTimeout(500);
    assert.equal(await r.page.getAttribute('#verdict', 'data-verdict'), 'KEY_NEEDED');
    assert.equal(await r.page.locator('#photo').count(), 0);
    await r.context.close();
  });

  test('a bad key file dropped with a card: the card is still read, and the key problem is shown', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    const pem = await privatePkcs8Pem(fx.key);
    await dropFiles(r.page, [
      { name: 'key.pem', type: '', base64: Buffer.from(pem).toString('base64') },
      { name: 'card.png', type: 'image/png', base64: Buffer.from(fx.cardQr).toString('base64') },
    ]);
    await waitVerdict(r.page, 'KEY_NEEDED');
    assert.match((await r.page.textContent('.key-error')) ?? '', /private key/i);
    assert.equal(await r.page.isVisible('#key-chip'), false);
    await r.context.close();
  });

  test('a key problem dropped with an unreadable picture is not shown on a later card', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await dropFiles(r.page, [
      { name: 'key.pem', type: '', base64: Buffer.from(await privatePkcs8Pem(fx.key)).toString('base64') },
      { name: 'blank.png', type: 'image/png', base64: Buffer.from(pngGradient(300, 300)).toString('base64') },
    ]);
    await r.page.waitForSelector('#view-message:not([hidden])', { timeout: 30000 });
    await dropFiles(r.page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(fx.card).toString('base64') }]);
    await waitVerdict(r.page, 'KEY_NEEDED');
    assert.equal(await r.page.locator('.key-error').count(), 0);
    await r.context.close();
  });

  test('changing to one good and one bad key file checks the card again and says which file was bad', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    const bad = { name: 'private.pem', text: await privatePkcs8Pem(fx.key) };
    const change = async (jwks: string): Promise<void> => {
      await r.page.evaluate(() => document.getElementById('key-change')!.click());
      await chooseKeys(r.page, [{ name: 'keys.json', text: jwks }, bad]);
    };
    await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
    await dropFiles(r.page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(fx.card2).toString('base64') }]);
    await waitVerdict(r.page, 'VERIFIED');
    await change(fx.jwks); // still the right key: still verified, with a note about the other file
    await r.page.waitForFunction(() => /private\.pem/.test(document.querySelector('.notes')?.textContent ?? ''));
    await waitVerdict(r.page, 'VERIFIED');
    await change(fx.otherJwks); // no longer the right key
    await waitVerdict(r.page, 'KEY_NEEDED');
    assert.equal(await r.page.textContent('#verdict-title'), 'Issuer not confirmed');
    assert.match((await r.page.textContent('.key-error')) ?? '', /private\.pem/);
    await r.page.click('#key-remove');
    await r.page.waitForFunction(() => document.getElementById('verdict-title')?.textContent === 'Issuer key needed');
    assert.equal(await r.page.locator('.key-error').count(), 0);
    await r.context.close();
  });

  test('a bad key file is also named when the card is refused outright', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await chooseKeys(r.page, [{ name: 'signer.pem', text: fx.badIssuerSigner }]);
    await dropFiles(r.page, [{ name: 'card.txt', type: 'text/plain', base64: Buffer.from(fx.badIssuerCard).toString('base64') }]);
    await waitVerdict(r.page, 'VERIFIED');
    await r.page.evaluate(() => document.getElementById('key-change')!.click());
    await chooseKeys(r.page, [
      { name: 'signer.pem', text: fx.badIssuerSigner },
      { name: 'issuer.pem', text: fx.badIssuer },
      { name: 'private.pem', text: await privatePkcs8Pem(fx.key) },
    ]);
    await waitVerdict(r.page, 'NOT_VERIFIED');
    assert.match((await r.page.textContent('#result-root')) ?? '', /was not used\..*private\.pem/);
    await r.context.close();
  });

  test('a key problem is forgotten when the keys are removed while the card is being read', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url);
    await slowNextPicture(r.page, 1000);
    await dropFiles(r.page, [
      { name: 'keys.json', type: '', base64: Buffer.from(fx.jwks).toString('base64') },
      { name: 'private.pem', type: '', base64: Buffer.from(await privatePkcs8Pem(fx.key)).toString('base64') },
      { name: 'card.png', type: 'image/png', base64: Buffer.from(fx.cardQr).toString('base64') },
    ]);
    await r.page.click('#key-remove');
    await waitVerdict(r.page, 'KEY_NEEDED');
    assert.equal(await r.page.locator('.key-error').count(), 0);
    await r.context.close();
  });

  test('the key chip does not overlap its buttons at 320 px', { timeout: 60000 }, async () => {
    const r = await openPage(browser, server.url, { width: 320, height: 700 });
    await chooseKeys(r.page, [{ name: 'a-long-issuer-key-file-name.json', text: fx.jwks }]);
    const [label, change] = await r.page.evaluate(() => ['key-chip-label', 'key-change'].map((id) => {
      const el = document.getElementById(id)!;
      const range = document.createRange();
      range.selectNodeContents(el);
      const b = range.getBoundingClientRect();
      return { left: b.left, right: b.right };
    }));
    assert.ok(label.right <= change.left, `label ends at ${label.right}, button starts at ${change.left}`);
    assert.ok(await r.page.evaluate(() => document.documentElement.scrollWidth <= 320));
    await r.context.close();
  });
  test('nothing runs off the page on a phone zoomed to 200% (195 px and 160 px wide)', { timeout: 60000 }, async () => {
    for (const width of [195, 160]) {
      const r = await openPage(browser, server.url, { width, height: 422 });
      const fits = async (state: string): Promise<void> => {
        const wide = await r.page.evaluate(() => {
          const max = document.documentElement.clientWidth;
          return [...document.querySelectorAll('main *, header *, footer *')]
            .filter((e) => e.checkVisibility() && !e.closest('.stage, .sr-only') && e.getBoundingClientRect().right > max + 0.5)
            .map((e) => `${e.tagName}.${e.className} ${e.textContent?.slice(0, 30)}`);
        });
        assert.deepEqual(wide, [], `${state} at ${width} px`);
      };
      await fits('start');
      await dropFiles(r.page, [{ name: 'c.txt', type: 'text/plain', base64: Buffer.from(fx.card).toString('base64') }]);
      await waitVerdict(r.page, 'KEY_NEEDED');
      await fits('key needed');
      await r.page.click('#again');
      await chooseKeys(r.page, [{ name: 'other-issuer-with-a-long-file-name.json', text: fx.otherJwks }]);
      await r.page.waitForSelector('#key-chip:not([hidden])');
      await dropFiles(r.page, [{ name: 'c.txt', type: 'text/plain', base64: Buffer.from(fx.card).toString('base64') }]);
      await waitVerdict(r.page, 'KEY_NEEDED');
      await fits('issuer not confirmed');
      const [label, actions] = [await r.page.locator('.chip-label').boundingBox(), await r.page.locator('.chip-actions').boundingBox()];
      assert.ok(label && actions && label.y + label.height <= actions.y + 1, 'the key label and its buttons are on separate rows');
      await r.page.evaluate(() => document.getElementById('key-change')!.click());
      await chooseKeys(r.page, [{ name: 'issuer-jwks.json', text: fx.jwks }]);
      await waitVerdict(r.page, 'VERIFIED');
      await fits('verified');
      await dropFiles(r.page, [{ name: 'c.txt', type: 'text/plain', base64: Buffer.from(fx.tampered).toString('base64') }]);
      await waitVerdict(r.page, 'NOT_VERIFIED');
      await fits('not verified');
      await r.page.screenshot({ path: join(outDir, `narrow-${width}.png`), fullPage: true });
      await r.context.close();
    }
  });
});

describe('camera (fake video capture)', () => {
  test('cancelling while the camera permission is open: the camera is switched off when it arrives', { timeout: 60000 }, async () => {
    const cam = await launch(['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream']);
    try {
      const r = await openPage(cam, server.url, { width: 390, height: 844 }, { permissions: ['camera'] });
      await r.page.evaluate(() => {
        const w = window as unknown as { __streams: MediaStream[] };
        w.__streams = [];
        const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
        navigator.mediaDevices.getUserMedia = async (c) => {
          await new Promise((done) => setTimeout(done, 700));
          const s = await real(c);
          w.__streams.push(s);
          return s;
        };
      });
      await r.page.click('#btn-scan');
      await r.page.click('#cam-cancel');
      await r.page.waitForFunction(() => (window as unknown as { __streams: MediaStream[] }).__streams.length === 1);
      await r.page.waitForTimeout(300);
      const s = await r.page.evaluate(() => ({
        states: (window as unknown as { __streams: MediaStream[] }).__streams.flatMap((x) => x.getTracks().map((t) => t.readyState)),
        attached: (document.getElementById('video') as HTMLVideoElement).srcObject !== null,
        view: document.body.dataset.view,
      }));
      assert.deepEqual(s, { states: ['ended'], attached: false, view: 'start' });
      await r.context.close();
    } finally {
      await cam.close();
    }
  });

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
