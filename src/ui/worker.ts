// The heavy work (QR reading, JPEG 2000 decoding) runs in a worker made from a blob: URL of
// this same script, so the page never freezes. If a worker cannot be made, the same code runs
// on the main thread in small steps.

import { decodeJ2k, framePlan, photoPlan, readQr, renderAttempt, warmUp, type Attempt, type DecodedImage, type Pixels } from './decoders.ts';

type Request =
  | { id: number; type: 'hello' }
  | { id: number; type: 'scan'; bitmap: ImageBitmap; mode: 'photo' | 'frame'; budgetMs: number }
  | { id: number; type: 'scan-pixels'; pixels: Pixels; attempt: Attempt }
  | { id: number; type: 'j2k'; bytes: Uint8Array; width: number; height: number };

interface Response {
  id: number;
  ok: boolean;
  text?: string | null;
  image?: DecodedImage;
  offscreen?: boolean;
  error?: string;
}

interface WorkerScope {
  onmessage: ((e: MessageEvent<Request>) => void) | null;
  postMessage(message: Response, transfer?: Transferable[]): void;
}

async function scanBitmap(bitmap: ImageBitmap, mode: 'photo' | 'frame', budgetMs: number): Promise<string | null> {
  const plan = mode === 'photo' ? photoPlan(bitmap.width, bitmap.height) : framePlan();
  const start = performance.now();
  for (const a of plan) {
    if (performance.now() - start > budgetMs) break;
    const px = renderAttempt(bitmap, bitmap.width, bitmap.height, a, (w, h) => new OffscreenCanvas(w, h));
    const text = await readQr(px, a);
    if (text) return text;
  }
  return null;
}

export function startWorker(): void {
  const scope = self as unknown as WorkerScope;
  scope.onmessage = async (e: MessageEvent<Request>) => {
    const m = e.data;
    try {
      if (m.type === 'hello') {
        scope.postMessage({ id: m.id, ok: true, offscreen: typeof OffscreenCanvas !== 'undefined' });
        warmUp();
      } else if (m.type === 'scan') {
        const text = await scanBitmap(m.bitmap, m.mode, m.budgetMs);
        m.bitmap.close();
        scope.postMessage({ id: m.id, ok: true, text });
      } else if (m.type === 'scan-pixels') {
        scope.postMessage({ id: m.id, ok: true, text: await readQr(m.pixels, m.attempt) });
      } else if (m.type === 'j2k') {
        const image = await decodeJ2k(m.bytes, m.width, m.height);
        scope.postMessage({ id: m.id, ok: true, image }, [image.rgba.buffer]);
      }
    } catch (err) {
      scope.postMessage({ id: m.id, ok: false, error: (err as Error).message });
    }
  };
}

const yieldToPage = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

/** The page side: talks to the worker, or does the work itself in steps. */
export class Decoder {
  private worker: Worker | null = null;
  private offscreen = false;
  private nextId = 1;
  private pending = new Map<number, { resolve: (r: Response) => void; reject: (e: Error) => void }>();
  readonly ready: Promise<void>;
  usingWorker = false;

  constructor(selfSource: string | null) {
    this.ready = this.start(selfSource);
  }

  private async start(selfSource: string | null): Promise<void> {
    if (!selfSource || typeof Worker === 'undefined') return;
    let url: string | null = null;
    try {
      url = URL.createObjectURL(new Blob([selfSource], { type: 'text/javascript' }));
      const w = new Worker(url);
      w.onmessage = (e: MessageEvent<Response>) => {
        const p = this.pending.get(e.data.id);
        if (p) {
          this.pending.delete(e.data.id);
          p.resolve(e.data);
        }
      };
      w.onerror = () => this.fail(new Error('worker failed'));
      this.worker = w;
      const hello = await Promise.race([
        this.call({ type: 'hello' }),
        new Promise<null>((r) => setTimeout(() => r(null), 4000)),
      ]);
      if (!hello || !hello.ok) throw new Error('worker did not answer');
      this.offscreen = !!hello.offscreen;
      this.usingWorker = true;
    } catch {
      this.fail(new Error('no worker'));
    } finally {
      if (url) URL.revokeObjectURL(url);
    }
    if (!this.usingWorker) warmUp();
  }

  private fail(e: Error): void {
    if (this.worker) this.worker.terminate();
    this.worker = null;
    this.usingWorker = false;
    for (const p of this.pending.values()) p.reject(e);
    this.pending.clear();
  }

  private call(req: Omit<Request, 'id'> & Record<string, unknown>, transfer: Transferable[] = []): Promise<Response> {
    const w = this.worker;
    if (!w) return Promise.reject(new Error('no worker'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      w.postMessage({ ...req, id }, transfer);
    });
  }

  /** Reads a QR code from a picture. The bitmap is consumed. */
  async scan(bitmap: ImageBitmap, mode: 'photo' | 'frame', budgetMs: number): Promise<string | null> {
    await this.ready;
    if (this.worker && this.offscreen) {
      try {
        const r = await this.call({ type: 'scan', bitmap, mode, budgetMs }, [bitmap]);
        if (r.ok) return r.text ?? null;
      } catch {
        // fall through to the page-side path for the next picture
      }
      return null;
    }
    // without OffscreenCanvas in the worker (or without a worker), prepare each view here
    const plan = mode === 'photo' ? photoPlan(bitmap.width, bitmap.height) : framePlan();
    const start = performance.now();
    try {
      for (const a of plan) {
        if (performance.now() - start > budgetMs) break;
        const px = renderAttempt(bitmap, bitmap.width, bitmap.height, a, (w, h) => Object.assign(document.createElement('canvas'), { width: w, height: h }));
        let text: string | null;
        if (this.worker) {
          const r = await this.call({ type: 'scan-pixels', pixels: px, attempt: a }, [px.data.buffer]);
          text = r.ok ? (r.text ?? null) : null;
        } else {
          await yieldToPage();
          text = await readQr(px, a);
        }
        if (text) return text;
      }
      return null;
    } finally {
      bitmap.close();
    }
  }

  async decodeJ2k(bytes: Uint8Array, width: number, height: number): Promise<DecodedImage> {
    await this.ready;
    if (this.worker) {
      const copy = bytes.slice();
      const r = await this.call({ type: 'j2k', bytes: copy, width, height }, [copy.buffer]);
      if (!r.ok || !r.image) throw new Error(r.error ?? 'could not decode');
      return r.image;
    }
    await yieldToPage();
    return decodeJ2k(bytes, width, height);
  }
}
