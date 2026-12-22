// Verifying an SD-JWT VC from a card: structure, header, disclosures, claims, key choice,
// signature, and the signer's certificate and trust.

import { b64Decode } from './bytes.ts';
import { ALGS, checkHeaderAlg, describeKey, jwkAlgCompatible, keyFitsAlg, verifyJws, type AlgInfo } from './jose.ts';
import { hasOwn, isJsonObject, type JsonObject } from './json.ts';
import { describeSuppliedKey, type KeyStore, type SuppliedKey } from './keys.ts';
import { CLOCK_SKEW_SECONDS, MAX_X5C_CERTS } from './limits.ts';
import { describeReason, kindOf, VerifyError, type ReasonCode, type ReasonKind } from './reasons.ts';
import { parseSdJwt, processDisclosures, sdHashAlgorithm, type ParsedSdJwt } from './sdjwt.ts';
import { buildChain, checkSignerCertificate, formatDay, namesMatch, parseCertificate, shortName, signedBy, type CertInfo, type ChainResult } from './x509.ts';

export type Verdict = 'VERIFIED' | 'NOT_VERIFIED' | 'KEY_NEEDED' | 'SIGNER_NOT_TRUSTED';

export interface Check {
  ok: boolean;
  text: string;
}

export type Trust =
  /** the signing key or certificate itself was supplied by the user */
  | 'supplied-key'
  /** a key file whose own x5c chain (possibly with its CA) vouches for the key */
  | 'key-file'
  /** the signer certificate chains to a CA certificate the user supplied */
  | 'supplied-ca'
  /** only the certificate inside the card vouches for the key */
  | 'none';

export interface SignerInfo {
  trust: Trust;
  /** a readable name: certificate subject or key id */
  name: string;
  /** the supplied key that verified the signature, if any */
  key?: SuppliedKey;
  certificate?: { subject: string; issuer: string; notBefore: string; notAfter: string };
  /** the CA certificate the chain ends at */
  ca?: { subject: string };
  /** how trust was established, in plain words */
  explanation: string;
}

export interface VerifyResult {
  verdict: Verdict;
  reason?: { code: ReasonCode; kind: ReasonKind; detail?: string };
  checks: Check[];
  notes: string[];
  header?: JsonObject;
  /** claims after disclosures were applied; present once they could be computed */
  claims?: JsonObject;
  hiddenCount: number;
  disclosedCount: number;
  signer?: SignerInfo;
  keyBinding: boolean;
  /** the key id the card names, if any */
  keyId?: string;
  /** true when supplying a different or additional key could change the outcome */
  retryWithKey: boolean;
  issuer?: string;
}

export interface VerifyOptions {
  /** current time in seconds since the epoch */
  now?: number;
}

const NAMED_KEY = 'checked with the key the card names';
const UNNAMED_KEY = 'checked with a key that has no name';
const TYP_CURRENT = 'dc+sd-jwt';
const TYP_OLD = 'vc+sd-jwt';

function normaliseTyp(typ: string): string {
  const t = typ.toLowerCase();
  return t.startsWith('application/') ? t.slice('application/'.length) : t;
}

function dateText(sec: number): string {
  return formatDay(new Date(sec * 1000));
}

interface Ctx {
  checks: Check[];
  notes: string[];
  now: number;
}

function pass(ctx: Ctx, text: string): void {
  ctx.checks.push({ ok: true, text });
}

function checkHeader(parsed: ParsedSdJwt, ctx: Ctx): { alg: string; info: AlgInfo; kid?: string } {
  const h = parsed.header;
  if (hasOwn(h, 'crit')) throw new VerifyError('CRIT_PRESENT');
  if (!hasOwn(h, 'typ') || typeof h.typ !== 'string') throw new VerifyError('TYP_INVALID', 'typ is missing');
  const typ = normaliseTyp(h.typ);
  if (typ === TYP_OLD) {
    ctx.notes.push('The card uses the older type name “vc+sd-jwt”. Newer cards use “dc+sd-jwt”; both mean the same here.');
  } else if (typ !== TYP_CURRENT) {
    throw new VerifyError('TYP_INVALID', h.typ);
  }
  pass(ctx, `Type is ${h.typ}`);
  const info = checkHeaderAlg(h.alg);
  const alg = h.alg as string;
  pass(ctx, `Signature method ${alg} is allowed`);
  if (hasOwn(h, 'b64') && h.b64 !== true) throw new VerifyError('HEADER_INVALID', 'unencoded payloads are not supported');
  let kid: string | undefined;
  if (hasOwn(h, 'kid')) {
    if (typeof h.kid !== 'string' || h.kid.length === 0 || h.kid.length > 1024) throw new VerifyError('HEADER_INVALID', 'kid must be a non-empty string');
    kid = h.kid;
  }
  if (hasOwn(h, 'jku') || hasOwn(h, 'x5u')) ctx.notes.push('The card points to a key on the internet. It was not fetched: this page never goes online.');
  if (hasOwn(h, 'jwk')) ctx.notes.push('The card carries a key of its own. That key is not trusted by itself and was not used.');
  return { alg, info, kid };
}

async function headerChain(parsed: ParsedSdJwt): Promise<CertInfo[]> {
  const h = parsed.header;
  if (!hasOwn(h, 'x5c')) return [];
  const x5c = h.x5c;
  if (!Array.isArray(x5c) || x5c.length === 0 || x5c.length > MAX_X5C_CERTS || !x5c.every((c) => typeof c === 'string')) {
    throw new VerifyError('X5C_INVALID', 'x5c must be a list of certificates');
  }
  const out: CertInfo[] = [];
  for (const c of x5c as string[]) {
    let der: Uint8Array;
    try {
      der = b64Decode(c);
    } catch {
      throw new VerifyError('X5C_INVALID', 'x5c holds invalid base64');
    }
    try {
      out.push(await parseCertificate(der));
    } catch (e) {
      throw new VerifyError('X5C_INVALID', (e as Error).message);
    }
  }
  return out;
}

function checkClaims(claims: JsonObject, ctx: Ctx): void {
  const vct = claims.vct;
  if (typeof vct !== 'string' || vct.length === 0) throw new VerifyError('VCT_INVALID');
  pass(ctx, 'The card states its credential type');
  for (const k of ['iss', 'sub'] as const) {
    if (hasOwn(claims, k) && typeof claims[k] !== 'string') throw new VerifyError('CLAIM_TYPE_INVALID', `${k} must be a string`);
  }
  for (const k of ['exp', 'nbf', 'iat'] as const) {
    if (hasOwn(claims, k) && (typeof claims[k] !== 'number' || !Number.isFinite(claims[k]))) {
      throw new VerifyError('CLAIM_TYPE_INVALID', `${k} must be a number`);
    }
  }
  if (hasOwn(claims, 'cnf') && !isJsonObject(claims.cnf)) throw new VerifyError('CLAIM_TYPE_INVALID', 'cnf must be an object');
  if (hasOwn(claims, 'status') && !isJsonObject(claims.status)) throw new VerifyError('CLAIM_TYPE_INVALID', 'status must be an object');
  const now = ctx.now;
  if (typeof claims.exp === 'number') {
    if (now - CLOCK_SKEW_SECONDS >= claims.exp) throw new VerifyError('EXPIRED', dateText(claims.exp));
    pass(ctx, `Not expired (valid until ${dateText(claims.exp)})`);
  } else {
    ctx.notes.push('The card has no expiry date.');
  }
  if (typeof claims.nbf === 'number') {
    if (claims.nbf > now + CLOCK_SKEW_SECONDS) throw new VerifyError('NOT_YET_VALID', dateText(claims.nbf));
    pass(ctx, `Already valid (from ${dateText(claims.nbf)})`);
  }
  if (typeof claims.iat === 'number') {
    if (claims.iat > now + CLOCK_SKEW_SECONDS) throw new VerifyError('ISSUED_IN_FUTURE', dateText(claims.iat));
    pass(ctx, `Issued in the past (${dateText(claims.iat)})`);
  }
}

function certSummary(c: CertInfo): SignerInfo['certificate'] {
  return { subject: c.subject, issuer: c.issuer, notBefore: formatDay(c.notBefore), notAfter: formatDay(c.notAfter) };
}

function keyMatchesKid(k: SuppliedKey, kid: string): boolean {
  return k.declaredIds.includes(kid) || k.thumbprint === kid;
}

function caMatchesKid(c: CertInfo, kid: string): boolean {
  return c.sha256 === kid || c.thumbprint === kid;
}

async function tryCaKeys(parsed: ParsedSdJwt, alg: string, info: AlgInfo, cas: CertInfo[], kid: string | undefined): Promise<boolean> {
  for (const ca of cas) {
    if (kid !== undefined && !caMatchesKid(ca, kid)) continue;
    if (!keyFitsAlg(ca.jwk, info)) continue;
    if (await verifyJws(alg, ca.jwk, parsed.signingInput, parsed.signature)) return true;
  }
  return false;
}

/**
 * The path from a signer certificate to one of the CA certificates the user added.
 *
 * `confirmed` says that the user also supplied this very signer's key or certificate. Then a CA
 * certificate of an unrelated issuer (left over from an earlier card, say) must not make a
 * genuine card fail: it is set aside with a note, and null is returned. A CA certificate that
 * carries the name of this signer's issuer is never set aside: if the path does not hold
 * together, the card is refused. That includes a certificate added as the issuer's that is not
 * marked as a CA, which is why the other added certificates are looked at too.
 */
async function chainToAddedCa(leaf: CertInfo, intermediates: CertInfo[], store: KeyStore, confirmed: boolean, ctx: Ctx): Promise<ChainResult | null> {
  // a self-signed signer has no issuer, so another certificate of its name is just another signer
  const selfSigned = namesMatch(leaf, leaf) && (await signedBy(leaf, leaf));
  const notMarkedCa = confirmed && !selfSigned ? store.keys.flatMap((k) => (k.cert && k.cert.sha256 !== leaf.sha256 && namesMatch(leaf, k.cert) ? [k.cert] : [])) : [];
  const cas = [...store.cas, ...notMarkedCa];
  if (cas.length === 0) return null;
  try {
    return await buildChain(leaf, intermediates, cas, ctx.now);
  } catch (e) {
    // no certificate in the path names any added CA, so none of them could have ended it: the
    // card is judged as if they had not been added, whatever stopped the path
    const unrelated = !cas.some((ca) => [leaf, ...intermediates].some((c) => namesMatch(c, ca)));
    if (confirmed && unrelated && e instanceof VerifyError) {
      ctx.notes.push(`The CA certificate you added (${cas.map((c) => `“${shortName(c.subject)}”`).join(', ')}) could not be linked to this card’s signer. It was not used for this card.`);
      return null;
    }
    throw e;
  }
}

/** Signature, key choice and trust when the card carries its own certificate (x5c). */
async function withHeaderCertificate(
  parsed: ParsedSdJwt,
  alg: string,
  info: AlgInfo,
  chain: CertInfo[],
  store: KeyStore,
  ctx: Ctx,
): Promise<SignerInfo> {
  const leaf = chain[0];
  if (!keyFitsAlg(leaf.jwk, info)) throw new VerifyError('KEY_ALG_MISMATCH', `${alg} needs a ${info.crv} key; the card’s certificate holds a ${describeKey(leaf.jwk)} key`);
  if (!(await verifyJws(alg, leaf.jwk, parsed.signingInput, parsed.signature))) throw new VerifyError('SIGNATURE_INVALID');
  pass(ctx, 'The signature matches the certificate inside the card');
  checkSignerCertificate(leaf, ctx.now);
  pass(ctx, `The signer certificate is valid now (until ${formatDay(leaf.notAfter)}), is not a CA and may sign`);

  const pinned = store.keys.find((k) => k.thumbprint === leaf.thumbprint);
  const intermediates = [...chain.slice(1), ...(pinned?.chain ?? [])];
  const r = await chainToAddedCa(leaf, intermediates, store, pinned !== undefined, ctx);
  if (r) {
    pass(ctx, `The signer certificate chains to the CA certificate you added (“${shortName(r.anchor.subject)}”)`);
    return {
      trust: 'supplied-ca',
      name: shortName(leaf.subject),
      key: pinned,
      certificate: certSummary(leaf),
      ca: { subject: r.anchor.subject },
      explanation: `Its certificate was issued by the CA certificate you added (“${shortName(r.anchor.subject)}”).`,
    };
  }
  if (pinned) {
    pass(ctx, `The card’s certificate holds the key you added (${describeSuppliedKey(pinned)})`);
    return {
      trust: 'supplied-key',
      name: shortName(leaf.subject),
      key: pinned,
      certificate: certSummary(leaf),
      explanation: `It matches the ${describeSuppliedKey(pinned)} you added from ${pinned.source}.`,
    };
  }
  if (store.keys.length > 0) throw new VerifyError('KEY_NOT_NAMED');
  return {
    trust: 'none',
    name: shortName(leaf.subject),
    certificate: certSummary(leaf),
    explanation: 'Only the certificate inside the card vouches for this signer. Anyone can make such a certificate.',
  };
}

/** Signature, key choice and trust using only the keys the user supplied. */
async function withSuppliedKeys(
  parsed: ParsedSdJwt,
  alg: string,
  info: AlgInfo,
  kid: string | undefined,
  store: KeyStore,
  ctx: Ctx,
): Promise<SignerInfo> {
  if (store.keys.length === 0 && store.cas.length === 0) throw new VerifyError('KEY_NEEDED');
  let candidates: SuppliedKey[];
  let kidMatched = false;
  if (kid !== undefined) {
    const named = store.keys.filter((k) => keyMatchesKid(k, kid));
    if (named.length > 0) {
      candidates = named;
      kidMatched = true;
    } else {
      // a key without any identifier of its own (a bare public key) may still be the right one
      candidates = store.keys.filter((k) => k.declaredIds.length === 0);
      if (candidates.length === 0) {
        if (await tryCaKeys(parsed, alg, info, store.cas, kid)) throw new VerifyError('CERT_IS_CA');
        if (store.keys.length > 0) throw new VerifyError('KEY_NOT_NAMED');
        throw new VerifyError('KEY_NEEDED_CA_ONLY');
      }
    }
  } else {
    candidates = store.keys;
    if (candidates.length === 0) {
      if (await tryCaKeys(parsed, alg, info, store.cas, undefined)) throw new VerifyError('CERT_IS_CA');
      throw new VerifyError('KEY_NEEDED_CA_ONLY');
    }
  }
  const fitting = candidates.filter((k) => keyFitsAlg(k.jwk, info) && jwkAlgCompatible(k.alg, alg));
  if (fitting.length === 0) {
    const k = candidates[0];
    const why = !keyFitsAlg(k.jwk, info) ? `${alg} needs a ${info.crv} key; the key you added is ${describeKey(k.jwk)}` : `the key is for ${k.alg}, the card uses ${alg}`;
    throw new VerifyError('KEY_ALG_MISMATCH', why);
  }
  if (kidMatched) pass(ctx, `The key you added is the one the card names (“${kid}”)`);
  let signer: SuppliedKey | undefined;
  for (const k of fitting) {
    if (await verifyJws(alg, k.jwk, parsed.signingInput, parsed.signature)) {
      signer = k;
      break;
    }
  }
  if (!signer) throw new VerifyError('SIGNATURE_INVALID', kidMatched ? NAMED_KEY : UNNAMED_KEY);
  pass(ctx, `The signature is valid (checked with the ${describeSuppliedKey(signer)} from ${signer.source})`);
  if (kid !== undefined && !kidMatched) {
    ctx.notes.push(`The card names its key “${kid}”. The key you added has no name of its own, and it confirmed the signature.`);
  }
  if (kid === undefined && store.keys.length > 1) {
    ctx.notes.push(`The card does not name its key. Of the keys you added, the ${describeSuppliedKey(signer)} from ${signer.source} confirmed it.`);
  }

  if (!signer.cert) {
    return {
      trust: 'supplied-key',
      name: describeSuppliedKey(signer),
      key: signer,
      explanation: `The issuer’s key you added from ${signer.source} (${describeSuppliedKey(signer)}).`,
    };
  }
  const cert = signer.cert;
  checkSignerCertificate(cert, ctx.now);
  pass(ctx, `The signer certificate is valid now (until ${formatDay(cert.notAfter)}), is not a CA and may sign`);
  const byCa = await chainToAddedCa(cert, signer.chain, store, true, ctx);
  if (byCa) {
    pass(ctx, `The signer certificate chains to the CA certificate you added (“${shortName(byCa.anchor.subject)}”)`);
    return {
      trust: 'supplied-ca',
      name: shortName(cert.subject),
      key: signer,
      certificate: certSummary(cert),
      ca: { subject: byCa.anchor.subject },
      explanation: `Its certificate was issued by the CA certificate you added (“${shortName(byCa.anchor.subject)}”).`,
    };
  }
  if (signer.chain.length > 0) {
    // the key file carries its own chain: check that it holds together, but it is only as
    // trustworthy as the key file itself
    const anchor = signer.chain[signer.chain.length - 1];
    const r = await buildChain(cert, signer.chain.slice(0, -1), [anchor], ctx.now);
    pass(ctx, 'The certificate chain inside the key file holds together');
    return {
      trust: 'key-file',
      name: shortName(cert.subject),
      key: signer,
      certificate: certSummary(cert),
      ca: { subject: r.anchor.subject },
      explanation: `Using the key file you added (${signer.source}). Its certificate chain is inside that file, so it is as trustworthy as the file itself.`,
    };
  }
  return {
    trust: 'supplied-key',
    name: shortName(cert.subject),
    key: signer,
    certificate: certSummary(cert),
    explanation: `It was checked with the ${describeSuppliedKey(signer)} you added from ${signer.source}.`,
  };
}

export async function verifyCard(input: string, store: KeyStore, opts: VerifyOptions = {}): Promise<VerifyResult> {
  const ctx: Ctx = { checks: [], notes: [], now: opts.now ?? Math.floor(Date.now() / 1000) };
  const result: VerifyResult = { verdict: 'NOT_VERIFIED', checks: ctx.checks, notes: ctx.notes, hiddenCount: 0, disclosedCount: 0, keyBinding: false, retryWithKey: false };
  try {
    const parsed = parseSdJwt(input);
    result.header = parsed.header;
    result.keyBinding = parsed.kbJwt !== null;
    pass(ctx, 'The code is a well-formed SD-JWT');
    const { alg, info, kid } = checkHeader(parsed, ctx);
    result.keyId = kid;
    const chain = await headerChain(parsed);

    const hash = sdHashAlgorithm(parsed.payload);
    const processed = await processDisclosures(parsed.payload, parsed.disclosures, hash.webcrypto);
    result.claims = processed.claims;
    result.hiddenCount = processed.hiddenCount;
    result.disclosedCount = processed.disclosedCount;
    if (typeof processed.claims.iss === 'string') result.issuer = processed.claims.iss;
    pass(ctx, `All ${processed.disclosedCount} shown details match the signed card (${hash.name})`);
    checkClaims(processed.claims, ctx);

    const signer = chain.length > 0
      ? await withHeaderCertificate(parsed, alg, info, chain, store, ctx)
      : await withSuppliedKeys(parsed, alg, info, kid, store, ctx);
    result.signer = signer;

    if (processed.hiddenCount > 0) {
      ctx.notes.push(`Up to ${processed.hiddenCount} detail${processed.hiddenCount === 1 ? ' is' : 's are'} hidden on this card. The issuer may add dummy entries, so the real number can be lower.`);
    }
    if (parsed.kbJwt !== null) ctx.notes.push('The card includes a holder proof (key binding). This page does not check it.');
    else if (hasOwn(processed.claims, 'cnf')) ctx.notes.push('The card is tied to a holder key. This page does not ask the holder to prove it.');
    if (hasOwn(processed.claims, 'status')) ctx.notes.push('Revocation is not checked: this page works offline and cannot ask the issuer whether the card was cancelled.');

    if (signer.trust === 'none') {
      result.verdict = 'SIGNER_NOT_TRUSTED';
      result.reason = { code: 'SIGNER_NOT_TRUSTED', kind: 'untrusted' };
      result.retryWithKey = true;
    } else {
      result.verdict = 'VERIFIED';
    }
    return result;
  } catch (e) {
    if (!(e instanceof VerifyError)) throw e;
    const kind = kindOf(e.code);
    result.verdict = kind === 'key' ? 'KEY_NEEDED' : 'NOT_VERIFIED';
    result.reason = { code: e.code, kind, detail: e.detail };
    result.retryWithKey =
      kind === 'key' ||
      e.code === 'KEY_ALG_MISMATCH' ||
      e.code === 'CHAIN_BROKEN' ||
      (e.code === 'SIGNATURE_INVALID' && e.detail === UNNAMED_KEY);
    ctx.checks.push({ ok: false, text: describeReason(e.code, e.detail).text });
    return result;
  }
}

/** Algorithms accepted, for documentation and tests. */
export const ACCEPTED_ALGS = Object.keys(ALGS);
