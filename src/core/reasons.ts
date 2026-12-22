// Every refusal has a code (for tests and logic) and plain words (for people). The page never
// shows the code.

export type ReasonCode =
  // the input is not a card code at all
  | 'INPUT_EMPTY'
  | 'INPUT_TOO_LARGE'
  | 'INPUT_BAD_CHARS'
  | 'NOT_SD_JWT'
  // the card code is damaged or was put together wrongly
  | 'FORMAT_INVALID'
  | 'JSON_DUPLICATE_KEY'
  | 'JSON_TOO_DEEP'
  // header
  | 'TYP_INVALID'
  | 'ALG_NONE'
  | 'ALG_SYMMETRIC'
  | 'ALG_NOT_ALLOWED'
  | 'CRIT_PRESENT'
  | 'HEADER_INVALID'
  | 'X5C_INVALID'
  // disclosures and claims
  | 'SD_ALG_UNSUPPORTED'
  | 'DISCLOSURE_INVALID'
  | 'DISCLOSURE_REPEATED'
  | 'DISCLOSURE_UNREFERENCED'
  | 'DIGEST_REPEATED'
  | 'CLAIM_COLLISION'
  | 'CLAIM_NAME_RESERVED'
  | 'CLAIM_PROTO'
  | 'REGISTERED_CLAIM_DISCLOSED'
  | 'VCT_INVALID'
  | 'CLAIM_TYPE_INVALID'
  | 'EXPIRED'
  | 'NOT_YET_VALID'
  | 'ISSUED_IN_FUTURE'
  // keys and signature
  | 'KEY_NEEDED'
  | 'KEY_NEEDED_CA_ONLY'
  | 'KEY_NOT_NAMED'
  | 'KEY_ALG_MISMATCH'
  | 'SIGNATURE_INVALID'
  | 'ALG_UNAVAILABLE'
  // certificates
  | 'CERT_EXPIRED'
  | 'CERT_NOT_YET_VALID'
  | 'CERT_IS_CA'
  | 'CERT_KEY_USAGE'
  | 'CHAIN_BROKEN'
  | 'CHAIN_CA_INVALID'
  | 'X5C_KEY_MISMATCH'
  // signed with a certificate the user has not confirmed
  | 'SIGNER_NOT_TRUSTED';

export class VerifyError extends Error {
  readonly code: ReasonCode;
  readonly detail: string | undefined;
  constructor(code: ReasonCode, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.detail = detail;
  }
}

/** What kind of outcome a refusal is, which decides the verdict and the next step offered. */
export type ReasonKind = 'not-a-card' | 'invalid' | 'key' | 'untrusted';

export function kindOf(code: ReasonCode): ReasonKind {
  switch (code) {
    case 'INPUT_EMPTY':
    case 'INPUT_TOO_LARGE':
    case 'INPUT_BAD_CHARS':
    case 'NOT_SD_JWT':
      return 'not-a-card';
    case 'KEY_NEEDED':
    case 'KEY_NEEDED_CA_ONLY':
    case 'KEY_NOT_NAMED':
      return 'key';
    case 'SIGNER_NOT_TRUSTED':
      return 'untrusted';
    default:
      return 'invalid';
  }
}

export interface ReasonText {
  /** One sentence: what happened. */
  text: string;
  /** One sentence: what to do next. */
  next: string;
}

const CHANGED_NEXT = 'Do not accept this card. Ask for another proof of identity.';

export function describeReason(code: ReasonCode, detail?: string): ReasonText {
  switch (code) {
    case 'INPUT_EMPTY':
      return { text: 'There was nothing to check.', next: 'Scan the card or paste the text from its code.' };
    case 'INPUT_TOO_LARGE':
      return { text: 'This is far too long to be the code from an ID card.', next: 'Check that you pasted the right text, or scan the card instead.' };
    case 'INPUT_BAD_CHARS':
    case 'NOT_SD_JWT':
      return { text: 'This code is not an ID card that this page can check.', next: 'Make sure you scanned the large code on the ID card, not another code.' };
    case 'FORMAT_INVALID':
    case 'JSON_DUPLICATE_KEY':
    case 'JSON_TOO_DEEP':
    case 'HEADER_INVALID':
    case 'X5C_INVALID':
    case 'DISCLOSURE_INVALID':
    case 'CLAIM_NAME_RESERVED':
    case 'CLAIM_PROTO':
    case 'VCT_INVALID':
    case 'CLAIM_TYPE_INVALID':
      return { text: 'The card’s data is damaged or was not made correctly, so it cannot be trusted.', next: CHANGED_NEXT };
    case 'TYP_INVALID':
      return { text: 'This code is a signed document, but not the kind of ID card this page checks.', next: CHANGED_NEXT };
    case 'ALG_NONE':
      return { text: 'The card has no signature at all.', next: CHANGED_NEXT };
    case 'ALG_SYMMETRIC':
      return { text: 'The card uses a kind of signature that anyone with the checking key could make, so it proves nothing.', next: CHANGED_NEXT };
    case 'ALG_NOT_ALLOWED':
      return { text: `The card uses a signature method that is not accepted${detail ? ` (${detail})` : ''}.`, next: CHANGED_NEXT };
    case 'CRIT_PRESENT':
      return { text: 'The card asks for processing rules that this page does not support, so it cannot be checked safely.', next: CHANGED_NEXT };
    case 'SD_ALG_UNSUPPORTED':
      return { text: 'The card protects its details with a method this page does not accept.', next: CHANGED_NEXT };
    case 'DISCLOSURE_REPEATED':
    case 'DIGEST_REPEATED':
    case 'CLAIM_COLLISION':
    case 'REGISTERED_CLAIM_DISCLOSED':
      return { text: 'The card’s details were put together in a way that is not allowed, so they cannot be trusted.', next: CHANGED_NEXT };
    case 'DISCLOSURE_UNREFERENCED':
      return { text: 'Some details on this card were changed or added after it was issued.', next: CHANGED_NEXT };
    case 'EXPIRED':
      return { text: `This card has expired${detail ? ` (valid until ${detail})` : ''}.`, next: 'Ask the person for a card that is still valid.' };
    case 'NOT_YET_VALID':
      return { text: `This card is not valid yet${detail ? ` (valid from ${detail})` : ''}.`, next: 'Check the date and time on this device, then try again.' };
    case 'ISSUED_IN_FUTURE':
      return { text: 'This card says it was issued in the future.', next: 'Check the date and time on this device, then try again.' };
    case 'KEY_NEEDED':
      return { text: 'To confirm who issued this card, this page needs the issuer’s public key.', next: 'Add the issuer’s key file. Get it from the issuer, not from the person showing the card.' };
    case 'KEY_NEEDED_CA_ONLY':
      return { text: 'You added a CA certificate, but this card does not carry its signer’s certificate, so the CA alone cannot confirm it.', next: 'Also add the signer’s certificate or public key from the issuer.' };
    case 'KEY_NOT_NAMED':
      return { text: 'This card was not signed with the issuer key you added.', next: 'Do not accept it unless a key you get from this card’s issuer confirms it.' };
    case 'KEY_ALG_MISMATCH':
      return { text: `The key does not fit the card’s signature${detail ? ` (${detail})` : ''}.`, next: 'Check that you have the right key from the issuer. If you do, do not accept this card.' };
    case 'SIGNATURE_INVALID':
      return { text: 'The signature does not match. The card was changed after it was issued, or it was not signed with this key.', next: CHANGED_NEXT };
    case 'ALG_UNAVAILABLE':
      return { text: `This browser cannot check this kind of signature${detail ? ` (${detail})` : ''}.`, next: 'Open this page in a current version of Chrome, Edge, Firefox or Safari.' };
    case 'CERT_EXPIRED':
      return { text: `The signer’s certificate has expired${detail ? ` (${detail})` : ''}.`, next: 'Ask the issuer for the current certificate. Do not accept the card until then.' };
    case 'CERT_NOT_YET_VALID':
      return { text: `The signer’s certificate is not valid yet${detail ? ` (${detail})` : ''}.`, next: 'Check the date and time on this device, then try again.' };
    case 'CERT_IS_CA':
      return { text: 'The card was signed directly with a CA (certificate authority) key, which must not sign cards.', next: CHANGED_NEXT };
    case 'CERT_KEY_USAGE':
      return { text: 'The signer’s certificate is not allowed to sign documents.', next: CHANGED_NEXT };
    case 'CHAIN_BROKEN':
      return { text: 'The signer’s certificate was not issued by the CA certificate you added.', next: 'Check that you added the right CA certificate from the issuer. If you did, do not accept this card.' };
    case 'CHAIN_CA_INVALID':
      return { text: `A certificate in the chain is not valid${detail ? ` (${detail})` : ''}.`, next: 'Ask the issuer for current certificates. Do not accept the card until then.' };
    case 'X5C_KEY_MISMATCH':
      return { text: 'The certificate inside the key file does not belong to the key in it.', next: 'Ask the issuer for a correct key file.' };
    case 'SIGNER_NOT_TRUSTED':
      return { text: 'The card is signed, but by a certificate that has not been confirmed as the issuer’s.', next: 'Add the issuer’s CA certificate or key to confirm it. Until then, do not rely on this card.' };
  }
}
