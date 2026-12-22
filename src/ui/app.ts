// The page: reading a card, asking for the issuer's key only when needed, and showing the result.

import { classifyBytes, classifyText, isImageBytes } from '../core/classify.ts';
import { isJsonObject, type JsonObject } from '../core/json.ts';
import { emptyStore, KeyInputError, mergeStores, parseKeyInput, type KeyStore } from '../core/keys.ts';
import { imageSize, photoFromClaims, sniffImage, type PhotoFound } from '../core/photo.ts';
import { displayRows, holderName, rawForDisplay, type Row } from '../core/present.ts';
import { describeReason } from '../core/reasons.ts';
import { verifyCard, type VerifyResult } from '../core/verify.ts';
import { shortName } from '../core/x509.ts';
import { CameraError, CameraScanner } from './camera.ts';
import { byId, clear, h, icon, show } from './dom.ts';
import { Decoder } from './worker.ts';

type View = 'start' | 'camera' | 'busy' | 'message' | 'result';
type Source = 'camera' | 'photo' | 'text';

interface State {
  store: KeyStore;
  keySources: string[];
  pending: { token: string; source: Source } | null;
  result: VerifyResult | null;
  keyError: string | null;
}

const MAX_IMAGE_FILE = 40 * 1024 * 1024;
const MAX_TEXT_FILE = 300 * 1024;
const BUSY_DELAY_MS = 300;

export function startApp(selfSource: string | null): void {
  const decoder = new Decoder(selfSource);
  const state: State = { store: emptyStore(), keySources: [], pending: null, result: null, keyError: null };

  const views: Record<View, HTMLElement> = {
    start: byId('view-start'),
    camera: byId('view-camera'),
    busy: byId('view-busy'),
    message: byId('view-message'),
    result: byId('view-result'),
  };
  const fileImage = byId<HTMLInputElement>('file-image');
  const fileKey = byId<HTMLInputElement>('file-key');
  const live = byId('live');
  const video = byId<HTMLVideoElement>('video');
  const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
  byId('paste-shortcut').textContent = isMac ? '⌘V' : 'Ctrl+V';

  let keyReplace = false;
  let current: View = 'start';

  // Everything the person does that concerns a card (a picture, text, the camera, going back) gets
  // a number in the order it happened. Work that finishes late may change the page only while its
  // number is still the latest, so an older card can never replace a newer card's result.
  let arrivals = 0;
  let latest = 0;
  let keyOp = 0;
  /** The card work that has started but has no card text yet (0: none). */
  let reading = 0;
  /** A key problem from files dropped together with a card, shown once that very card is checked. */
  let carriedKeyError: { card: number; text: string } | null = null;
  const arrive = (): number => ++arrivals;
  const isCurrent = (n: number): boolean => n === latest;
  function take(n: number): boolean {
    if (n < latest) return false;
    latest = n;
    return true;
  }

  function announce(text: string): void {
    live.textContent = '';
    setTimeout(() => {
      live.textContent = text;
    }, 30);
  }

  function setView(v: View, focus?: HTMLElement | null): void {
    current = v;
    for (const [name, el] of Object.entries(views)) show(el, name === v);
    document.body.dataset.view = v;
    const target = focus ?? views[v].querySelector<HTMLElement>('[data-focus]');
    if (target) {
      if (!target.hasAttribute('tabindex') && !/^(BUTTON|A|INPUT|TEXTAREA)$/.test(target.tagName)) target.setAttribute('tabindex', '-1');
      target.focus({ preventScroll: false });
    }
    if (v !== 'busy') window.scrollTo({ top: 0 });
  }

  /** Shows the busy view only if the work takes longer than 300 ms. */
  async function busy<T>(n: number, label: string, work: () => Promise<T>): Promise<T> {
    const timer = setTimeout(() => {
      if (isCurrent(n)) {
        byId('busy-text').textContent = label;
        setView('busy');
        announce(label);
      }
    }, BUSY_DELAY_MS);
    try {
      return await work();
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- key chip -------------------------------------------------------------------------

  function updateChip(): void {
    const chip = byId('key-chip');
    const count = state.store.keys.length + state.store.cas.length;
    show(chip, count > 0);
    const names = [...new Set(state.keySources)];
    byId('key-chip-label').textContent = names.length > 1 ? 'Issuer keys loaded' : 'Issuer key loaded';
    const file = byId('key-chip-file');
    file.textContent = names.join(', ');
    file.title = names.join(', ');
  }

  function removeKeys(): void {
    keyOp++;
    state.store = emptyStore();
    state.keySources = [];
    state.keyError = null;
    carriedKeyError = null;
    updateChip();
    announce('Issuer key removed.');
    if (state.pending) void verifyPending();
  }

  // ---- messages (could not read, camera problems, not a card) ----------------------------

  interface Action {
    label: string;
    run: () => void;
    primary?: boolean;
    icon?: string;
  }

  function message(kind: 'read' | 'camera' | 'notcard' | 'file', title: string, text: string, actions: Action[]): void {
    const box = byId('message-box');
    box.className = `message message-${kind}`;
    clear(box);
    const heading = h('h1', { id: 'message-title', attrs: { 'data-focus': '' } }, title);
    box.append(
      h('div', { class: 'message-head' }, icon(kind === 'notcard' || kind === 'file' ? 'info' : 'warn', 'icon icon-lg'), heading),
      h('p', { class: 'message-text' }, text),
      h(
        'div',
        { class: 'actions' },
        ...actions.map((a) =>
          h('button', { class: `btn ${a.primary ? 'primary big' : 'secondary'}`, attrs: { type: 'button' }, on: { click: a.run } }, a.icon ? icon(a.icon) : null, a.label),
        ),
      ),
    );
    setView('message', heading);
    announce(`${title}. ${text}`);
  }

  function couldNotRead(source: Source): void {
    if (source === 'photo') {
      message('read', 'Could not read the code', 'No readable code was found in this picture. Take the photo again so the code fills most of the picture, in good light and without glare.', [
        { label: 'Try another photo', run: () => openImagePicker(), primary: true, icon: 'image' },
        { label: 'Back', run: goStart },
      ]);
    } else {
      message('read', 'Could not read the code', 'The camera did not pick up a code. Try again in good light, with the code filling the square.', [
        { label: 'Try again', run: () => void startCamera(), primary: true, icon: 'camera' },
        { label: 'Back', run: goStart },
      ]);
    }
  }

  // ---- start view ----------------------------------------------------------------------

  function goStart(): void {
    take(arrive());
    reading = 0;
    state.pending = null;
    state.result = null;
    state.keyError = null;
    show(byId('paste-form'), false);
    setView('start', byId('btn-scan'));
  }

  function openImagePicker(): void {
    fileImage.value = '';
    fileImage.click();
  }

  function openKeyPicker(replace: boolean): void {
    keyReplace = replace;
    fileKey.value = '';
    fileKey.click();
  }

  // ---- camera --------------------------------------------------------------------------

  let scanner: CameraScanner | null = null;

  async function startCamera(): Promise<void> {
    try {
      CameraScanner.check();
    } catch (e) {
      cameraProblem(e as CameraError);
      return;
    }
    const n = arrive();
    take(n);
    reading = 0;
    state.pending = null;
    state.result = null;
    stopCamera();
    const hint = byId('camera-hint');
    const torchBtn = byId<HTMLButtonElement>('cam-torch');
    const zoomBtn = byId<HTMLButtonElement>('cam-zoom');
    const switchBtn = byId<HTMLButtonElement>('cam-switch');
    show(torchBtn, false);
    show(zoomBtn, false);
    show(switchBtn, false);
    show(byId('cam-photo'), false);
    setView('camera', byId('camera-title'));
    scanner = new CameraScanner(
      {
        video,
        onHint: (text, stage) => {
          hint.textContent = text;
          show(byId('cam-photo'), stage >= 3);
        },
        onControls: (c) => {
          show(torchBtn, c.torch);
          show(zoomBtn, c.zoom);
          show(switchBtn, c.switchable);
          torchBtn.setAttribute('aria-pressed', 'false');
          zoomBtn.setAttribute('aria-pressed', 'false');
        },
      },
      decoder,
    );
    const s = scanner;
    let text: string | null;
    try {
      text = await s.start();
    } catch (e) {
      if (!isCurrent(n)) return;
      if (e instanceof CameraError) cameraProblem(e);
      else couldNotRead('camera');
      return;
    } finally {
      if (scanner === s) scanner = null;
    }
    if (text !== null && isCurrent(n)) {
      announce('Code read.');
      await checkToken(text, 'camera', n);
    }
  }

  function stopCamera(): void {
    if (scanner) scanner.stop();
    scanner = null;
  }

  function cameraProblem(e: CameraError): void {
    const ways: Action[] = [
      { label: 'Choose a photo', run: () => openImagePicker(), primary: true, icon: 'image' },
      { label: 'Paste text', run: () => pasteMode() },
    ];
    const texts: Record<string, [string, string]> = {
      denied: ['Camera blocked', 'Camera access is blocked for this page. Allow the camera in your browser’s settings for this page, or choose a photo of the code instead.'],
      'no-camera': ['No camera found', 'This device has no camera this page can use. Choose a photo of the code instead.'],
      busy: ['Camera in use', 'Another app is using the camera. Close it and try again, or choose a photo of the code instead.'],
      insecure: ['Camera not available here', `${e.message} Choose a photo of the code instead.`],
      unsupported: ['Camera not available', 'This browser cannot use the camera here. Choose a photo of the code instead.'],
      failed: ['Camera did not start', 'The camera could not be started. Choose a photo of the code instead.'],
    };
    const [title, text] = texts[e.problem] ?? texts.failed;
    message('camera', title, text, ways);
  }

  // ---- reading pictures, files and text -------------------------------------------------

  async function bitmapFrom(blob: Blob, head: Uint8Array): Promise<ImageBitmap> {
    const fmt = sniffImage(head);
    let w = 0;
    let hgt = 0;
    if (fmt === 'png' || fmt === 'jpeg' || fmt === 'webp') {
      try {
        [w, hgt] = imageSize(fmt, head);
      } catch {
        w = 0;
      }
    }
    const max = 4096;
    if (w > max || hgt > max) {
      const s = max / Math.max(w, hgt);
      return createImageBitmap(blob, { resizeWidth: Math.round(w * s), resizeHeight: Math.round(hgt * s), resizeQuality: 'high' });
    }
    return createImageBitmap(blob);
  }

  async function handleImage(blob: Blob, n: number): Promise<void> {
    if (!take(n)) return;
    stopCamera();
    reading = 0;
    state.pending = null;
    state.result = null;
    if (blob.size > MAX_IMAGE_FILE) {
      message('file', 'Picture too large', 'This picture is too large to read. Choose a smaller photo of the code.', [{ label: 'Choose a photo', run: openImagePicker, primary: true, icon: 'image' }, { label: 'Back', run: goStart }]);
      return;
    }
    reading = n;
    const text = await busy(n, 'Reading the code…', async () => {
      const head = new Uint8Array(await blob.slice(0, 256 * 1024).arrayBuffer());
      let bitmap: ImageBitmap;
      try {
        bitmap = await bitmapFrom(blob, head);
      } catch {
        return undefined;
      }
      return decoder.scan(bitmap, 'photo', 15000);
    });
    if (!isCurrent(n)) return;
    reading = 0;
    if (text === undefined) {
      message('file', 'Could not open the picture', 'This file could not be opened as a picture. Choose a photo (JPEG, PNG or WebP) of the code.', [
        { label: 'Choose a photo', run: openImagePicker, primary: true, icon: 'image' },
        { label: 'Back', run: goStart },
      ]);
      return;
    }
    if (!text) {
      couldNotRead('photo');
      return;
    }
    await checkToken(text, 'photo', n);
  }

  async function readFileHead(f: File): Promise<Uint8Array> {
    return new Uint8Array(await f.slice(0, 4096).arrayBuffer());
  }

  /** Files dropped, pasted or chosen: sorted by content into keys, pictures and card text. */
  async function handleFiles(files: File[]): Promise<void> {
    const n = arrive();
    const keys: { name: string; data: Uint8Array }[] = [];
    const images: File[] = [];
    const tokens: string[] = [];
    const unknown: string[] = [];
    for (const f of files) {
      const head = await readFileHead(f);
      if (isImageBytes(head)) {
        images.push(f);
        continue;
      }
      if (f.size > MAX_TEXT_FILE) {
        unknown.push(f.name);
        continue;
      }
      const data = new Uint8Array(await f.arrayBuffer());
      const kind = classifyBytes(data);
      if (kind === 'key') keys.push({ name: f.name || 'key file', data });
      else if (kind === 'token') tokens.push(new TextDecoder().decode(data));
      else unknown.push(f.name || 'file');
    }
    if ((images.length || tokens.length) && !take(n)) return;
    if (keys.length) {
      const ok = await addKeys(keys, false, images.length || tokens.length ? n : 0);
      if (!ok && !images.length && !tokens.length) return;
    }
    if (images.length) {
      await handleImage(images[0], n);
      return;
    }
    if (tokens.length) {
      await checkToken(tokens[0], 'text', n);
      return;
    }
    if (unknown.length && !keys.length && take(n)) {
      stopCamera();
      reading = 0;
      state.pending = null;
      message('file', 'File not recognised', `“${unknown[0]}” is not a photo of a code, a card code or a key file. Choose a photo of the code on the card.`, [
        { label: 'Choose a photo', run: openImagePicker, primary: true, icon: 'image' },
        { label: 'Back', run: goStart },
      ]);
    }
  }

  async function handleText(text: string): Promise<void> {
    const n = arrive();
    const kind = classifyText(text);
    if (kind === 'key') {
      await addKeys([{ name: 'pasted text', data: text }], false, 0);
      return;
    }
    await checkToken(text, 'text', n);
  }

  function pasteMode(): void {
    if (current !== 'start') goStart();
    const form = byId('paste-form');
    show(form, true);
    byId<HTMLTextAreaElement>('paste-text').focus();
  }

  // ---- keys -----------------------------------------------------------------------------

  /**
   * Adds key material. While a card waits for its key, the new key is kept only if it fits that
   * card; otherwise the person is told and can try another file without rescanning.
   * `withCard` is the number of the card dropped together with these files, 0 if there was none.
   * Returns true when keys were added.
   */
  async function addKeys(entries: { name: string; data: Uint8Array | string }[], replace: boolean, withCard: number): Promise<boolean> {
    const op = ++keyOp;
    let added = emptyStore();
    const names: string[] = [];
    const errors: string[] = [];
    for (const e of entries) {
      try {
        added = mergeStores(added, await parseKeyInput(e.data, e.name));
        names.push(e.name);
      } catch (err) {
        if (err instanceof KeyInputError) errors.push(entries.length > 1 ? `${e.name}: ${err.message}` : err.message);
        else errors.push(`${e.name}: this could not be read as a key.`);
      }
    }
    if (op !== keyOp) return false;
    const nothing = added.keys.length + added.cas.length === 0;
    if (nothing) {
      const text = errors.join(' ') || 'No key was found.';
      if (withCard) carriedKeyError = { card: withCard, text };
      else showKeyError(text);
      return false;
    }
    const candidate = replace ? added : mergeStores(state.store, added);
    const candidateSources = replace ? names : [...state.keySources, ...names];
    const n = latest;
    const waiting = state.pending && current === 'result' && state.result && state.result.verdict !== 'VERIFIED';
    if (waiting && state.pending && !withCard) {
      const r = await verifyCard(state.pending.token, candidate);
      if (op !== keyOp) return false;
      if (!isCurrent(n)) {
        // another card arrived meanwhile: keep the key and use it for that card
        return finishKeys(candidate, candidateSources, errors, 0);
      }
      const keyHelped = r.verdict === 'VERIFIED' || !r.retryWithKey || r.reason?.code === 'KEY_NEEDED_CA_ONLY';
      if (!keyHelped) {
        state.keyError = errors.length ? errors.join(' ') : wrongKeyText(r);
        renderResult(state.result as VerifyResult, true);
        announce(state.keyError);
        return false;
      }
      state.store = candidate;
      state.keySources = candidateSources;
      state.keyError = errors.length ? errors.join(' ') : null;
      updateChip();
      showResult(r);
      return true;
    }
    return finishKeys(candidate, candidateSources, errors, withCard);
  }

  async function finishKeys(store: KeyStore, sources: string[], errors: string[], withCard: number): Promise<boolean> {
    state.store = store;
    state.keySources = sources;
    state.keyError = errors.length && !withCard ? errors.join(' ') : null;
    updateChip();
    if (errors.length && withCard) carriedKeyError = { card: withCard, text: errors.join(' ') };
    else if (!withCard) {
      // a card on the page is always checked again with the new keys, even if a file was bad
      if (state.pending) await verifyPending();
      else if (errors.length) showKeyError(errors.join(' '));
      else if (reading || current === 'camera') announce('Issuer key loaded.');
      else {
        announce('Issuer key loaded. Now scan the card.');
        if (current !== 'start') goStart();
      }
    }
    return true;
  }

  function wrongKeyText(r: VerifyResult): string {
    switch (r.reason?.code) {
      case 'CHAIN_BROKEN':
        return 'That CA certificate did not issue this card’s signer. Choose the issuer’s CA certificate or key.';
      case 'KEY_ALG_MISMATCH':
        return 'That key is a different type from the one this card was signed with. Choose the issuer’s key file for this card.';
      case 'SIGNATURE_INVALID':
        return 'That key did not confirm this card. Choose the key file for this card’s issuer. If you are sure the key is right, do not accept the card.';
      default:
        return 'That key is not the one this card was signed with. Choose the key file for this card’s issuer.';
    }
  }

  function showKeyError(text: string): void {
    stopCamera();
    if (current === 'result' && state.result) {
      state.keyError = text;
      renderResult(state.result, true);
      announce(text);
    } else {
      take(arrive());
      reading = 0;
      state.pending = null;
      message('file', 'Key not used', text, [
        { label: 'Choose another key file', run: () => openKeyPicker(false), primary: true, icon: 'key' },
        { label: 'Back', run: goStart },
      ]);
    }
  }

  // ---- checking a card -------------------------------------------------------------------

  async function checkToken(text: string, source: Source, n: number): Promise<void> {
    if (!take(n)) return;
    stopCamera();
    reading = 0;
    state.pending = { token: text, source };
    state.result = null;
    state.keyError = carriedKeyError?.card === n ? carriedKeyError.text : null;
    carriedKeyError = null;
    await busy(n, 'Checking the card…', () => verifyPending());
  }

  async function verifyPending(): Promise<void> {
    if (!state.pending) return;
    const n = latest;
    const { token } = state.pending;
    let store: KeyStore;
    let r: VerifyResult;
    do {
      store = state.store; // every change of the keys puts a new store here
      r = await verifyCard(token, store);
      if (!isCurrent(n)) return;
    } while (store !== state.store); // the keys changed meanwhile: check again
    showResult(r);
  }

  function showResult(r: VerifyResult): void {
    state.result = r;
    if (r.reason?.kind === 'not-a-card') {
      message('notcard', 'Not an ID card code', describeReason(r.reason.code).text + ' ' + describeReason(r.reason.code).next + (state.keyError ? ` ${unusedKeyNote(state.keyError)}` : ''), [
        { label: 'Check another card', run: goStart, primary: true },
      ]);
      return;
    }
    renderResult(r, false);
  }

  // ---- result rendering --------------------------------------------------------------------

  function rowsList(rows: Row[], cls = 'fields'): HTMLElement {
    const dl = h('dl', { class: cls });
    for (const r of rows) {
      const dd = h('dd', {});
      if (r.rows) dd.append(rowsList(r.rows, 'fields nested'));
      else dd.textContent = r.value ?? '';
      dl.append(h('div', { class: 'field' }, h('dt', { text: r.label }), dd));
    }
    return dl;
  }

  function verdictBlock(r: VerifyResult): HTMLElement {
    const reason = r.reason ? describeReason(r.reason.code, r.reason.detail) : null;
    let cls: string;
    let ic: string;
    let title: string;
    let sub: string;
    let next: string | null = null;
    switch (r.verdict) {
      case 'VERIFIED':
        cls = 'ok';
        ic = 'check';
        title = 'Verified';
        sub = 'The code on this card is genuine: it was signed with the issuer’s key you added, and nothing in it has been changed since.';
        next = r.claims && photoFromClaims(r.claims as JsonObject)?.image ? 'Now compare the photo below with the printed card and the person.' : null;
        break;
      case 'NOT_VERIFIED':
        cls = 'bad';
        ic = 'cross';
        title = 'Not verified';
        sub = reason?.text ?? 'This card could not be verified.';
        next = reason?.next ?? null;
        break;
      case 'KEY_NEEDED':
        if (r.reason?.code === 'KEY_NOT_NAMED') {
          // a key is loaded and it is not this card's: a warning, not a first step
          cls = 'warn';
          ic = 'warn';
          title = 'Issuer not confirmed';
          sub = reason?.text ?? '';
          next = reason?.next ?? null;
          break;
        }
        cls = 'key';
        ic = 'key';
        title = 'Issuer key needed';
        sub = r.reason?.code === 'KEY_NEEDED' ? 'The code was read. To confirm the card is genuine, add the public key of the organisation that issued it.' : (reason?.text ?? '');
        break;
      default: {
        cls = 'warn';
        ic = 'warn';
        title = 'Signed, but signer not confirmed';
        const by = r.signer?.certificate ? shortName(r.signer.certificate.subject) : null;
        sub = by ? `The card is signed by “${by}”, but nothing yet confirms that this is the issuer.` : (reason?.text ?? '');
        next = 'Do not rely on this card until the issuer’s key confirms it.';
      }
    }
    const heading = h('h1', { class: 'verdict-title', id: 'verdict-title', attrs: { 'data-focus': '', tabindex: '-1' } }, title);
    return h(
      'div',
      { class: `verdict verdict-${cls}`, id: 'verdict', attrs: { role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true', 'data-verdict': r.verdict } },
      icon(ic, 'icon verdict-icon'),
      h('div', { class: 'verdict-body' }, heading, h('p', { class: 'verdict-sub' }, sub), next ? h('p', { class: 'verdict-next', id: 'verdict-next' }, next) : null),
    );
  }

  function keyPanel(r: VerifyResult): HTMLElement {
    const code = r.reason?.code;
    let why: string | null;
    if (code === 'KEY_NEEDED') why = null;
    else if (code === 'KEY_NOT_NAMED') why = 'If the card comes from a different issuer, add that issuer’s key.';
    else if (code === 'KEY_NEEDED_CA_ONLY') why = 'You added a CA certificate. This card does not carry its own certificate, so also add the signer’s certificate or public key.';
    else if (code === 'SIGNER_NOT_TRUSTED') why = 'To confirm who signed it, add the issuer’s CA certificate or key.';
    else if (code === 'CHAIN_BROKEN') why = 'The CA certificate you added did not issue this card’s signer. If you have the issuer’s right CA certificate or key, add it.';
    else if (code === 'KEY_ALG_MISMATCH') why = 'The key you added is a different type from the card’s signature. If you have another key file from the issuer, add it.';
    else why = 'If you are not sure the key you added is the issuer’s, try another key file from the issuer.';
    const textarea = h('textarea', { id: 'key-text', attrs: { rows: '5', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off' } });
    const err = state.keyError ? h('p', { class: 'key-error', attrs: { role: 'alert' } }, icon('warn'), h('span', {}, state.keyError)) : null;
    const names: string[] = [];
    if (r.issuer) names.push(`The card names its issuer as “${r.issuer}”.`);
    if (r.signer?.certificate && code !== 'SIGNER_NOT_TRUSTED') names.push(`It says it was signed by “${shortName(r.signer.certificate.subject)}”.`);
    return h(
      'section',
      { class: 'panel key-panel', id: 'key-panel', attrs: { 'aria-labelledby': 'key-title' } },
      h('h2', { id: 'key-title' }, icon('key'), 'Add the issuer’s key'),
      why ? h('p', {}, why) : null,
      err,
      h('p', { class: 'key-source' }, 'Get the key from the issuer, for example from their official website. Never use a key given to you by the person showing the card.'),
      h(
        'button',
        { class: 'btn primary big', id: 'key-choose', attrs: { type: 'button' }, on: { click: () => openKeyPicker(false) } },
        icon('key'),
        state.store.keys.length + state.store.cas.length > 0 ? 'Choose another key file' : 'Choose key file',
      ),
      h(
        'details',
        { class: 'disclosure' },
        h('summary', {}, 'Or paste the key'),
        h(
          'div',
          { class: 'disclosure-body' },
          h('label', { attrs: { for: 'key-text' } }, 'Paste the key or certificate'),
          textarea,
          h('button', { class: 'btn secondary', id: 'key-use', attrs: { type: 'button' }, on: { click: () => void addKeys([{ name: 'pasted key', data: textarea.value }], false, 0) } }, 'Use this key'),
        ),
      ),
      h(
        'details',
        { class: 'disclosure help' },
        h('summary', {}, 'Which file do I need?'),
        h(
          'div',
          { class: 'disclosure-body' },
          h('p', {}, 'Any of these, from the issuer: a JWKS key set (.json), a single JWK (.json), a PEM public key (.pem), or a signer certificate (.pem, .crt or .cer). If the issuer uses a certificate chain, also add its CA certificate. You can choose several files at once.'),
          h('p', {}, 'Private keys are refused and never kept: you only ever need the public part.'),
          r.keyId ? h('p', { class: 'mono-wrap' }, `Key name on the card (kid): ${r.keyId}`) : null,
        ),
      ),
      names.length ? h('p', { class: 'muted small' }, names.join(' ')) : null,
    );
  }

  function sameChecklist(withPhoto: boolean): HTMLElement {
    const items = withPhoto
      ? ['The face in the photo matches the person in front of you.', 'The photo matches the one printed on the card.', 'The name and date of birth match the printed card.']
      : ['The name and date of birth match the printed card.', 'There is no photo from the code to compare, so also check another document with a photo.'];
    return h('ul', { class: 'checklist', id: 'same-list' }, ...items.map((t) => h('li', {}, icon('dot'), t)));
  }

  function photoFigure(found: PhotoFound | undefined): HTMLElement {
    if (!found) return h('div', { class: 'photo-missing' }, icon('person', 'icon icon-xl'), h('p', {}, 'This card’s code has no photo.'));
    if (!found.image) {
      return h('div', { class: 'photo-missing' }, icon('person', 'icon icon-xl'), h('p', {}, `The photo in the code could not be shown. ${found.error?.message ?? ''} The card itself checked out.`));
    }
    const img = found.image;
    const canvas = h('canvas', { class: 'photo-canvas', id: 'photo', attrs: { role: 'img', 'aria-label': 'Photo of the card holder, from the card’s code', 'data-ready': 'false' } });
    const ratio = img.height / img.width;
    // at least 240 CSS pixels wide on a phone, more on larger screens
    const cssWidth = 300;
    const dpr = Math.min(3, window.devicePixelRatio || 1);
    canvas.width = Math.round(cssWidth * dpr);
    canvas.height = Math.round(cssWidth * ratio * dpr);
    const figure = h('figure', { class: 'photo' }, canvas, h('figcaption', {}, 'Photo stored in the card’s code'));
    void drawPhoto(canvas, found).catch(() => {
      if (!figure.isConnected) return; // another card is on the page now
      figure.replaceWith(h('div', { class: 'photo-missing' }, icon('person', 'icon icon-xl'), h('p', {}, 'The photo in the code could not be shown. The card itself checked out.')));
      document.getElementById('same-list')?.replaceWith(sameChecklist(false));
      document.getElementById('verdict-next')?.remove(); // it asks to compare the photo
    });
    return figure;
  }

  async function drawPhoto(canvas: HTMLCanvasElement, found: PhotoFound): Promise<void> {
    const img = found.image!;
    let source: CanvasImageSource;
    if (img.format === 'jp2' || img.format === 'j2k') {
      const decoded = await decoder.decodeJ2k(img.bytes, img.width, img.height);
      const small = document.createElement('canvas');
      small.width = decoded.width;
      small.height = decoded.height;
      small.getContext('2d')!.putImageData(new ImageData(decoded.rgba, decoded.width, decoded.height), 0, 0);
      source = small;
    } else {
      const type = { jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' }[img.format];
      source = await createImageBitmap(new Blob([img.bytes.slice()], { type }));
    }
    const ctx = canvas.getContext('2d')!;
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
    canvas.dataset.ready = 'true';
  }

  function technical(r: VerifyResult): HTMLElement {
    const body = h('div', { class: 'disclosure-body' });
    body.append(h('h3', {}, 'Checks'));
    const ul = h('ul', { class: 'checks' });
    for (const c of r.checks) ul.append(h('li', { class: c.ok ? 'pass' : 'fail' }, icon(c.ok ? 'tick' : 'cross'), h('span', {}, `${c.ok ? '' : 'Failed: '}${c.text}`)));
    body.append(ul);
    if (r.reason?.detail) body.append(h('p', { class: 'mono-wrap small' }, `Detail: ${r.reason.detail}`));
    if (r.signer?.certificate) {
      const c = r.signer.certificate;
      body.append(
        h('h3', {}, 'Signer certificate'),
        rowsList([
          { key: 's', label: 'Subject', value: c.subject },
          { key: 'i', label: 'Issuer', value: c.issuer },
          { key: 'f', label: 'Valid from', value: c.notBefore },
          { key: 'u', label: 'Valid until', value: c.notAfter },
        ], 'fields compact'),
      );
    }
    if (r.header) body.append(h('h3', {}, 'Header'), h('pre', { class: 'raw' }, JSON.stringify(r.header, null, 2)));
    if (r.claims) body.append(h('h3', {}, 'Claims (after disclosures)'), h('pre', { class: 'raw' }, rawForDisplay(r.claims)));
    return h('details', { class: 'disclosure tech', id: 'technical' }, h('summary', {}, 'Technical details'), body);
  }

  function anotherButton(primary = true): HTMLElement {
    return h('button', { class: `btn ${primary ? 'primary' : 'secondary'} big again`, id: 'again', attrs: { type: 'button' }, on: { click: goStart } }, 'Check another card');
  }

  const unusedKeyNote = (error: string): string => `A key file you added was not used. ${error}`;

  function renderResult(r: VerifyResult, keepFocusOnKeyPanel: boolean): void {
    const root = byId('result-root');
    clear(root);
    root.append(verdictBlock(r));
    if (r.verdict === 'VERIFIED') {
      const claims = r.claims as JsonObject;
      const found = photoFromClaims(claims);
      const name = holderName(claims);
      const details = h(
        'div',
        { class: 'details' },
        name ? h('p', { class: 'holder-name' }, name) : null,
        rowsList(displayRows(claims, { photo: found?.claim })),
        r.hiddenCount > 0
          ? h('p', { class: 'hidden-note' }, icon('info'), h('span', {}, `Up to ${r.hiddenCount} more detail${r.hiddenCount === 1 ? ' is' : 's are'} hidden on this card.`))
          : null,
      );
      root.append(h('div', { class: 'result-main' }, photoFigure(found), details));
      root.append(
        h(
          'section',
          { class: 'panel same-person', attrs: { 'aria-labelledby': 'same-title' } },
          h('h2', { id: 'same-title' }, 'Is this the same person?'),
          sameChecklist(Boolean(found?.image)),
        ),
      );
      const s = r.signer!;
      root.append(h('section', { class: 'signer' }, h('h2', {}, 'Who signed it'), s.trust === 'supplied-key' ? h('p', {}, s.explanation) : h('p', {}, h('strong', {}, s.name), '. ', s.explanation)));
      const notes = r.notes.filter((n) => !n.startsWith('Up to '));
      if (state.keyError) notes.unshift(unusedKeyNote(state.keyError));
      if (notes.length) root.append(h('ul', { class: 'notes' }, ...notes.map((n) => h('li', {}, icon('info'), h('span', {}, n)))));
      root.append(anotherButton(), technical(r));
    } else {
      if (r.retryWithKey) root.append(keyPanel(r));
      else if (state.keyError) root.append(h('ul', { class: 'notes' }, h('li', {}, icon('info'), h('span', {}, unusedKeyNote(state.keyError)))));
      if (r.claims && isJsonObject(r.claims)) {
        const rows = displayRows(r.claims, { photo: photoFromClaims(r.claims)?.claim });
        if (rows.length) {
          root.append(
            h(
              'details',
              { class: 'disclosure unverified' },
              h('summary', {}, 'Unverified contents (do not rely on these)'),
              h('div', { class: 'disclosure-body' }, h('p', { class: 'muted small' }, 'This is what the card claims. It has not been confirmed, so the photo is not shown.'), rowsList(rows, 'fields compact')),
            ),
          );
        }
      }
      root.append(anotherButton(!r.retryWithKey), technical(r));
    }
    if (keepFocusOnKeyPanel && current === 'result') {
      const target = root.querySelector<HTMLElement>('.key-error') ?? root.querySelector<HTMLElement>('#key-choose');
      if (target) {
        if (!target.hasAttribute('tabindex') && target.tagName !== 'BUTTON') target.setAttribute('tabindex', '-1');
        target.focus();
      }
    } else {
      setView('result', byId('verdict-title'));
    }
  }

  // ---- wiring -----------------------------------------------------------------------------

  byId('btn-scan').addEventListener('click', () => void startCamera());
  byId('btn-photo').addEventListener('click', openImagePicker);
  byId('btn-paste').addEventListener('click', pasteMode);
  byId('paste-cancel').addEventListener('click', () => {
    show(byId('paste-form'), false);
    byId('btn-paste').focus();
  });
  byId<HTMLFormElement>('paste-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const text = byId<HTMLTextAreaElement>('paste-text').value;
    void handleText(text);
  });
  byId('busy-cancel').addEventListener('click', goStart);
  byId('cam-cancel').addEventListener('click', () => {
    stopCamera();
    goStart();
  });
  byId('cam-photo').addEventListener('click', () => {
    stopCamera();
    openImagePicker();
  });
  byId('cam-torch').addEventListener('click', async (e) => {
    const on = await scanner?.toggleTorch();
    (e.currentTarget as HTMLElement | null)?.setAttribute('aria-pressed', String(!!on));
  });
  byId('cam-zoom').addEventListener('click', async () => {
    const on = await scanner?.toggleZoom();
    byId('cam-zoom').setAttribute('aria-pressed', String(!!on));
  });
  byId('cam-switch').addEventListener('click', () => void scanner?.switchCamera().catch((err) => {
    stopCamera();
    cameraProblem(err as CameraError);
  }));
  byId('key-change').addEventListener('click', () => openKeyPicker(true));
  byId('key-remove').addEventListener('click', removeKeys);

  fileImage.addEventListener('change', () => {
    const files = [...(fileImage.files ?? [])];
    if (files.length) void handleFiles(files);
  });
  fileKey.addEventListener('change', async () => {
    const files = [...(fileKey.files ?? [])];
    if (!files.length) return;
    const entries: { name: string; data: Uint8Array }[] = [];
    for (const f of files) {
      if (f.size > MAX_TEXT_FILE) {
        showKeyError(`“${f.name}” is too large to be a key file.`);
        return;
      }
      entries.push({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) });
    }
    const replace = keyReplace;
    keyReplace = false;
    await addKeys(entries, replace, 0);
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && current === 'camera') {
      stopCamera();
      goStart();
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && scanner) {
      stopCamera();
      goStart();
    }
  });

  // drag and drop anywhere on the page
  const overlay = byId('drop-overlay');
  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer?.types.includes('Files')) return;
    e.preventDefault();
    dragDepth++;
    show(overlay, true);
  });
  window.addEventListener('dragover', (e) => {
    if (!e.dataTransfer?.types.includes('Files')) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
  });
  window.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) show(overlay, false);
  });
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    dragDepth = 0;
    show(overlay, false);
    const files = [...(e.dataTransfer?.files ?? [])];
    if (files.length) void handleFiles(files);
  });

  // paste a picture or text anywhere (except into a text field)
  document.addEventListener('paste', (e) => {
    const t = e.target as HTMLElement | null;
    if (t && (t.tagName === 'TEXTAREA' || t.tagName === 'INPUT')) return;
    const data = e.clipboardData;
    if (!data) return;
    const files = [...data.files];
    if (files.length) {
      e.preventDefault();
      void handleFiles(files);
      return;
    }
    const text = data.getData('text/plain');
    if (text && text.trim()) {
      e.preventDefault();
      void handleText(text);
    }
  });

  document.body.dataset.ready = 'true';
  document.body.dataset.worker = 'pending';
  void decoder.ready.then(() => {
    document.body.dataset.worker = decoder.usingWorker ? 'yes' : 'no';
  });
  setView('start', null);
}
