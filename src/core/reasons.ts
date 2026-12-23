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

const CHANGED_NEXT = 'Don’t accept this card. Ask for another ID.';

export function describeReason(code: ReasonCode, detail?: string): ReasonText {
  switch (code) {
    case 'INPUT_EMPTY':
      return { text: 'There was nothing to check.', next: 'Scan the card, or paste the text from its QR code.' };
    case 'INPUT_TOO_LARGE':
      return { text: 'That text is too long to be an ID card code.', next: 'Scan the card instead.' };
    case 'INPUT_BAD_CHARS':
    case 'NOT_SD_JWT':
      return { text: 'We can’t check this code.', next: 'Make sure you scanned the QR code on the ID card.' };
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
      return { text: 'The data on this card is damaged.', next: CHANGED_NEXT };
    case 'TYP_INVALID':
      return { text: 'We can’t check this kind of card.', next: CHANGED_NEXT };
    case 'ALG_NONE':
      return { text: 'This card isn’t signed by anyone.', next: CHANGED_NEXT };
    case 'ALG_SYMMETRIC':
      return { text: 'This card wasn’t made properly, so it can’t be trusted.', next: CHANGED_NEXT };
    case 'ALG_NOT_ALLOWED':
      return { text: 'We can’t check this kind of card.', next: CHANGED_NEXT };
    case 'CRIT_PRESENT':
      return { text: 'We can’t check this kind of card.', next: CHANGED_NEXT };
    case 'SD_ALG_UNSUPPORTED':
      return { text: 'We can’t check this kind of card.', next: CHANGED_NEXT };
    case 'DISCLOSURE_REPEATED':
    case 'DIGEST_REPEATED':
    case 'CLAIM_COLLISION':
    case 'REGISTERED_CLAIM_DISCLOSED':
      return { text: 'This card wasn’t made properly, so it can’t be trusted.', next: CHANGED_NEXT };
    case 'DISCLOSURE_UNREFERENCED':
      return { text: 'The details on this card were changed.', next: CHANGED_NEXT };
    case 'EXPIRED':
      return { text: `This card expired${detail ? ` on ${detail}` : ''}.`, next: 'Don’t accept it. Ask for a card that’s still valid.' };
    case 'NOT_YET_VALID':
      return { text: `This card isn’t valid yet${detail ? `. It’s valid from ${detail}` : ''}.`, next: 'Check the date and time on this device. If they’re right, don’t accept this card.' };
    case 'ISSUED_IN_FUTURE':
      return { text: 'This card has an issue date in the future.', next: 'Check the date and time on this device. If they’re right, don’t accept this card.' };
    case 'KEY_NEEDED':
      return { text: 'This card isn’t verified yet. Add the issuer’s key to finish.', next: 'Get it from the issuer, not from the person showing the card.' };
    case 'KEY_NEEDED_CA_ONLY':
      return { text: 'This card isn’t verified yet. We need one more file from the issuer.', next: 'Add the signing certificate or public key.' };
    case 'KEY_NOT_NAMED':
      return { text: 'This card doesn’t match the issuer key you added.', next: 'Don’t accept it unless the issuer’s own key confirms it.' };
    case 'KEY_ALG_MISMATCH':
      return { text: 'The key doesn’t match this card’s signature.', next: 'Don’t accept this card. If you added a key, check that it’s the right one.' };
    case 'SIGNATURE_INVALID':
      return { text: 'This card was changed, or it didn’t come from this issuer.', next: CHANGED_NEXT };
    case 'ALG_UNAVAILABLE':
      return { text: 'This browser can’t check this card.', next: 'Try the latest Chrome, Edge, Firefox or Safari. Don’t accept the card until it’s verified.' };
    case 'CERT_EXPIRED':
      return { text: 'The signing certificate has expired.', next: 'Don’t accept this card. Ask the issuer for help, then check it again.' };
    case 'CERT_NOT_YET_VALID':
      return { text: 'The signing certificate isn’t valid yet.', next: 'Check the date and time on this device. If they’re right, don’t accept this card.' };
    case 'CERT_IS_CA':
      return { text: 'This card wasn’t made properly, so it can’t be trusted.', next: CHANGED_NEXT };
    case 'CERT_KEY_USAGE':
      return { text: 'This card wasn’t made properly, so it can’t be trusted.', next: CHANGED_NEXT };
    case 'CHAIN_BROKEN':
      return { text: 'This card doesn’t match the issuer certificate you added.', next: 'Check that you have the right certificate. If you do, don’t accept this card.' };
    case 'CHAIN_CA_INVALID':
      return { text: 'One of the certificates behind this card isn’t valid.', next: 'Don’t accept this card. Ask the issuer for help, then check it again.' };
    case 'X5C_KEY_MISMATCH':
      return { text: 'The issuer’s key file has a mistake in it.', next: 'Don’t accept this card until the issuer gives you a correct one.' };
    case 'SIGNER_NOT_TRUSTED':
      return { text: 'We can’t confirm who made this card yet.', next: 'Don’t accept it until the issuer’s key confirms it.' };
  }
}
