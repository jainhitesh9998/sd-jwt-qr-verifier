// One script for both the page and its worker: the page starts a worker from its own text.

import { startApp } from './app.ts';
import { h } from './dom.ts';
import { startWorker } from './worker.ts';

if (typeof document === 'undefined') {
  startWorker();
} else if (window.top !== window.self) {
  // Another site could put its own text or buttons over a framed result, so the page only runs
  // on its own. (A page cannot forbid framing with a <meta> policy.)
  const refuse = (): void => {
    document.body.replaceChildren(
      h(
        'main',
        { class: 'narrow', id: 'framed' },
        h('h1', {}, 'Open this page on its own'),
        h('p', { class: 'lead' }, 'The card verifier does not work inside another page.'),
        h('p', {}, h('a', { attrs: { href: location.href, target: '_blank', rel: 'noopener' } }, 'Open the card verifier')),
      ),
    );
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', refuse, { once: true });
  else refuse();
} else {
  const source = document.currentScript?.textContent ?? null;
  const run = (): void => startApp(source);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run, { once: true });
  else run();
}
