// One script for both the page and its worker: the page starts a worker from its own text.

import { startApp } from './app.ts';
import { startWorker } from './worker.ts';

if (typeof document === 'undefined') {
  startWorker();
} else {
  const source = document.currentScript?.textContent ?? null;
  const run = (): void => startApp(source);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run, { once: true });
  else run();
}
