// Builds dist/index.html: one self-contained page with the script, styles, WebAssembly and
// licences inlined, and a Content Security Policy that allows exactly that script and style by
// hash. The same source always gives the same bytes.

import { build, transform, type Plugin } from 'esbuild';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = resolve(process.argv[2] ?? join(root, 'dist'));

/** Emscripten glue mentions node's fs and path in code that never runs in a browser. */
const noNodeBuiltins: Plugin = {
  name: 'no-node-builtins',
  setup(b) {
    b.onResolve({ filter: /^(fs|path|crypto|url|module)$/ }, (args) => ({ path: args.path, namespace: 'empty' }));
    b.onLoad({ filter: /.*/, namespace: 'empty' }, () => ({ contents: 'export default {};', loader: 'js' }));
  },
};

function sha256b64(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('base64');
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

interface PackageNotice {
  name: string;
  version: string;
  license: string;
  text: string;
}

function packageNotices(inputs: string[]): PackageNotice[] {
  const dirs = new Set<string>();
  for (const input of inputs) {
    const m = /^(.*?node_modules\/(?:@[^/]+\/)?[^/]+)\//.exec(input.replace(/\\/g, '/'));
    if (m) dirs.add(m[1]);
  }
  const out: PackageNotice[] = [];
  for (const d of [...dirs].sort()) {
    const dir = join(root, d);
    const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { name: string; version: string; license?: string; author?: unknown };
    const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f));
    const text = file ? readFileSync(join(dir, file), 'utf8').trim() : `Licensed under ${pkg.license ?? 'see the package'}; no licence file is shipped in the package.`;
    out.push({ name: pkg.name, version: pkg.version, license: pkg.license ?? 'unknown', text });
  }
  return out;
}

const EMBEDDED = [
  { name: 'zxing-cpp (compiled into zxing-wasm’s WebAssembly)', license: 'Apache-2.0', file: 'zxing-cpp-LICENSE.txt' },
  { name: 'stb_image (compiled into zxing-wasm’s WebAssembly)', license: 'MIT or public domain', file: 'stb-LICENSE.txt' },
  { name: 'OpenJPEG (compiled into @cornerstonejs/codec-openjpeg’s WebAssembly)', license: 'BSD-2-Clause', file: 'openjpeg-LICENSE.txt' },
  { name: 'Emscripten runtime (glue code in the two WebAssembly modules)', license: 'MIT or NCSA', file: 'emscripten-LICENSE.txt' },
];

async function main(): Promise<void> {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string };
  const result = await build({
    entryPoints: [join(root, 'src/ui/main.ts')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: ['es2022', 'chrome109', 'firefox115', 'safari16'],
    minify: true,
    legalComments: 'none',
    charset: 'utf8',
    write: false,
    metafile: true,
    loader: { '.wasm': 'base64' },
    define: { 'process.env.NODE_ENV': '"production"' },
    plugins: [noNodeBuiltins],
    logLevel: 'warning',
  });
  let script = result.outputFiles[0].text.trim();
  // the script is inlined in <script>: it must not be able to end the element early
  if (/<\/script/i.test(script) || /<!--/.test(script) || /<script/i.test(script)) {
    script = script.replace(/<\/script/gi, '<\\/script').replace(/<!--/g, '<\\!--').replace(/<script/gi, '<\\script');
    if (/<\/script|<!--|<script/i.test(script)) throw new Error('the bundle contains HTML that cannot be inlined safely');
  }
  if (/\b(eval|new Function)\s*\(/.test(script)) console.warn('note: the bundle mentions eval or new Function; the CSP forbids both');

  const css = (await transform(readFileSync(join(root, 'src/ui/style.css'), 'utf8'), { loader: 'css', minify: true, target: ['chrome109', 'firefox115', 'safari16'] })).code.trim();

  const inputs = Object.keys(result.metafile.inputs);
  const notices = packageNotices(inputs);
  const parts = [
    'SD-JWT card verifier includes the following third-party software.',
    '',
    ...notices.flatMap((n) => [`==== ${n.name} ${n.version} (${n.license})`, '', n.text, '']),
    ...EMBEDDED.flatMap((e) => [`==== ${e.name} (${e.license})`, '', readFileSync(join(root, 'licenses', e.file), 'utf8').trim(), '']),
  ];
  const noticesText = parts.join('\n').replace(/\r\n/g, '\n');

  const csp = [
    "default-src 'none'",
    `script-src 'sha256-${sha256b64(script)}' 'wasm-unsafe-eval'`,
    `style-src 'sha256-${sha256b64(css)}'`,
    'img-src data: blob:',
    'media-src blob: mediastream:',
    'worker-src blob:',
    "connect-src 'none'",
    "object-src 'none'",
    "frame-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');

  const template = readFileSync(join(root, 'src/ui/index.html'), 'utf8');
  const html = template
    .replace('{{CSP}}', () => csp)
    .replace('{{STYLE}}', () => css)
    .replace('{{VERSION}}', () => escapeHtml(pkg.version))
    .replace('{{NOTICES}}', () => escapeHtml(noticesText))
    .replace('{{SCRIPT}}', () => script);
  if (/\{\{[A-Z]+\}\}/.test(html)) throw new Error('unfilled placeholder');

  if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'index.html'), html);
  writeFileSync(join(outDir, 'THIRD-PARTY-NOTICES.txt'), noticesText + '\n');
  const size = Buffer.byteLength(html);
  const digest = createHash('sha256').update(html).digest('hex');
  console.log(`${relative(process.cwd(), join(outDir, 'index.html'))}: ${(size / 1024).toFixed(0)} KiB, sha256 ${digest}`);
  console.log(`bundled packages: ${notices.map((n) => `${n.name}@${n.version}`).join(', ')}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
