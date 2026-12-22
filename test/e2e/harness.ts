// Browser test harness: a local static server on a free port, Chrome via playwright-core, and
// recorders for network requests and Content Security Policy violations.

import { createServer, type Server } from 'node:http';
import { readFileSync, mkdirSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright-core';

export const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const distFile = join(root, 'dist/index.html');
export const outDir = join(root, 'test-output');
mkdirSync(outDir, { recursive: true });

export interface StaticServer {
  url: string;
  paths: string[];
  close(): Promise<void>;
}

export async function startServer(): Promise<StaticServer> {
  const html = readFileSync(distFile);
  const paths: string[] = [];
  const server: Server = createServer((req, res) => {
    paths.push(req.url ?? '');
    if (req.url === '/' || req.url === '/index.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(html);
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('no port');
  return {
    url: `http://127.0.0.1:${addr.port}/`,
    paths,
    close: () => new Promise((r) => server.close(() => r())),
  };
}

export const fileUrl = pathToFileURL(distFile).href;

export async function launch(extraArgs: string[] = []): Promise<Browser> {
  return chromium.launch({ channel: 'chrome', headless: true, args: extraArgs });
}

export interface Recorded {
  page: Page;
  context: BrowserContext;
  requests: string[];
  cspMessages: string[];
  errors: string[];
  violations(): Promise<string[]>;
}

export async function openPage(browser: Browser, url: string, viewport = { width: 390, height: 844 }, extra: { permissions?: string[] } = {}): Promise<Recorded> {
  const context = await browser.newContext({ viewport, permissions: extra.permissions });
  const page = await context.newPage();
  const requests: string[] = [];
  const cspMessages: string[] = [];
  const errors: string[] = [];
  page.on('request', (r) => requests.push(r.url()));
  page.on('console', (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) cspMessages.push(m.text());
  });
  page.on('pageerror', (e) => errors.push(e.message));
  await page.addInitScript(() => {
    const w = window as unknown as { __csp: string[] };
    w.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => w.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  await page.goto(url);
  await page.waitForFunction(() => document.body.dataset.worker && document.body.dataset.worker !== 'pending', null, { timeout: 15000 });
  return {
    page,
    context,
    requests,
    cspMessages,
    errors,
    violations: async () => [...cspMessages, ...(await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp))],
  };
}

/** Every request the page made: the page itself and blob: URLs it created; nothing else. */
export function foreignRequests(requests: string[], pageUrl: string): string[] {
  return requests.filter((u) => u !== pageUrl && !u.startsWith('blob:') && !u.startsWith('data:'));
}

export async function chooseImage(page: Page, name: string, data: Uint8Array, mimeType = 'image/png'): Promise<void> {
  await page.setInputFiles('#file-image', { name, mimeType, buffer: Buffer.from(data) });
}

export async function chooseKeys(page: Page, files: { name: string; text: string }[]): Promise<void> {
  await page.setInputFiles('#file-key', files.map((f) => ({ name: f.name, mimeType: 'application/octet-stream', buffer: Buffer.from(f.text) })));
}

export async function verdict(page: Page, timeout = 20000): Promise<string> {
  await page.waitForSelector('#verdict[data-verdict]', { timeout });
  return (await page.getAttribute('#verdict', 'data-verdict')) ?? '';
}

export async function waitVerdict(page: Page, expected: string, timeout = 20000): Promise<void> {
  await page.waitForSelector(`#verdict[data-verdict="${expected}"]`, { timeout });
}

/** Number of distinct grey levels in the drawn photo (a blank canvas has one). */
export async function photoLevels(page: Page): Promise<{ levels: number; width: number; height: number; cssWidth: number }> {
  await page.waitForSelector('#photo[data-ready="true"]', { timeout: 15000 });
  return page.evaluate(() => {
    const c = document.getElementById('photo') as HTMLCanvasElement;
    const d = c.getContext('2d')!.getImageData(0, 0, c.width, c.height).data;
    const seen = new Set<number>();
    for (let i = 0; i < d.length; i += 4 * 7) seen.add(d[i]);
    return { levels: seen.size, width: c.width, height: c.height, cssWidth: c.getBoundingClientRect().width };
  });
}

/** Drops files on the page the way a browser does, with a DataTransfer holding real File objects. */
export async function dropFiles(page: Page, files: { name: string; type: string; base64: string }[]): Promise<void> {
  await page.evaluate((list) => {
    const dt = new DataTransfer();
    for (const f of list) {
      const bin = atob(f.base64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      dt.items.add(new File([bytes], f.name, { type: f.type }));
    }
    const target = document.querySelector('main') ?? document.body;
    target.dispatchEvent(new DragEvent('dragenter', { dataTransfer: dt, bubbles: true, cancelable: true }));
    target.dispatchEvent(new DragEvent('dragover', { dataTransfer: dt, bubbles: true, cancelable: true }));
    target.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, files);
}
