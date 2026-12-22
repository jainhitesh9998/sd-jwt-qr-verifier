// Turning claims into rows of plain words for people. No DOM access.

import { hasOwn, isJsonObject, type JsonObject, type JsonValue } from './json.ts';
import type { PhotoClaim } from './photo.ts';

export interface Row {
  key: string;
  label: string;
  value?: string;
  rows?: Row[];
}

const LABELS: Record<string, string> = {
  name: 'Name',
  given_name: 'Given name',
  given_names: 'Given names',
  first_name: 'First name',
  middle_name: 'Middle name',
  family_name: 'Family name',
  last_name: 'Last name',
  surname: 'Surname',
  birth_family_name: 'Family name at birth',
  birthdate: 'Date of birth',
  birth_date: 'Date of birth',
  date_of_birth: 'Date of birth',
  dob: 'Date of birth',
  birth_place: 'Place of birth',
  place_of_birth: 'Place of birth',
  sex: 'Sex',
  gender: 'Gender',
  nationality: 'Nationality',
  nationalities: 'Nationality',
  citizenship: 'Citizenship',
  address: 'Address',
  formatted: 'Address',
  street_address: 'Street',
  house_number: 'House number',
  locality: 'Town or city',
  region: 'Region',
  postal_code: 'Postcode',
  country: 'Country',
  document_number: 'Document number',
  personal_administrative_number: 'Personal number',
  personal_number: 'Personal number',
  issuing_country: 'Issuing country',
  issuing_authority: 'Issuing authority',
  issuing_jurisdiction: 'Issuing region',
  issue_date: 'Issue date',
  issuance_date: 'Issue date',
  expiry_date: 'Expiry date',
  expiration_date: 'Expiry date',
  email: 'Email',
  email_address: 'Email',
  phone_number: 'Phone number',
  age_over_18: 'Over 18',
  age_over_21: 'Over 21',
  age_in_years: 'Age',
  age_birth_year: 'Year of birth',
  iat: 'Issued',
  nbf: 'Valid from',
  exp: 'Valid until',
  iss: 'Issuer',
  sub: 'Subject',
  vct: 'Credential type',
};

/** Shown first, in this order; anything else follows in the card's order. */
const FIRST = [
  'name', 'given_name', 'given_names', 'first_name', 'middle_name', 'family_name', 'last_name', 'surname', 'birth_family_name',
  'birthdate', 'birth_date', 'date_of_birth', 'dob', 'birth_place', 'place_of_birth', 'sex', 'gender', 'nationality', 'nationalities',
  'citizenship', 'address',
];
/** Shown last, in this order. */
const LAST = ['document_number', 'personal_administrative_number', 'issue_date', 'issuance_date', 'expiry_date', 'expiration_date', 'iat', 'nbf', 'exp', 'iss', 'sub', 'vct'];
/** Not shown as details: shown elsewhere or not meant for people. */
const HIDDEN = new Set(['cnf', 'status', 'vct#integrity', 'jti', 'aud']);

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

export function labelFor(key: string): string {
  if (hasOwn(LABELS, key)) return LABELS[key];
  if (/^[a-z]{2,4}$/.test(key)) return key.toUpperCase();
  const words = key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-.]+/g, ' ')
    .trim()
    .toLowerCase();
  return words.length ? words[0].toUpperCase() + words.slice(1) : key;
}

function daysInMonth(y: number, m: number): number {
  return new Date(Date.UTC(y, m, 0)).getUTCDate();
}

/** "1990-04-12" to "12 April 1990"; undefined when the text is not a valid calendar date. */
export function formatIsoDate(text: string): string | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:\d{2})?)?$/.exec(text);
  if (!m) return undefined;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo)) return undefined;
  return `${d} ${MONTHS[mo - 1]} ${y}`;
}

/** Seconds since the epoch to "12 April 1990" in the given time zone (the device's by default). */
export function formatTimestamp(sec: number, timeZone?: string): string {
  const d = new Date(sec * 1000);
  if (Number.isNaN(d.getTime())) return String(sec);
  try {
    const parts = new Intl.DateTimeFormat('en-GB', { timeZone, year: 'numeric', month: 'long', day: 'numeric' }).formatToParts(d);
    const get = (t: string): string => parts.find((p) => p.type === t)?.value ?? '';
    return `${Number(get('day'))} ${get('month')} ${get('year')}`;
  } catch {
    return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  }
}

const TIME_CLAIMS = new Set(['iat', 'nbf', 'exp']);
const MAX_TEXT = 300;

function primitiveText(key: string, v: JsonValue, timeZone?: string): string {
  if (v === null) return '—';
  if (typeof v === 'boolean') return v ? 'Yes' : 'No';
  if (typeof v === 'number') return TIME_CLAIMS.has(key) ? formatTimestamp(v, timeZone) : String(v);
  if (typeof v === 'string') {
    const date = formatIsoDate(v);
    if (date) return date;
    return v.length > MAX_TEXT ? `${v.slice(0, MAX_TEXT)}… (${v.length} characters)` : v;
  }
  return '';
}

function rowFor(key: string, v: JsonValue, depth: number, timeZone?: string): Row {
  const label = labelFor(key);
  if (Array.isArray(v)) {
    if (v.every((x) => !Array.isArray(x) && !isJsonObject(x))) {
      return { key, label, value: v.length ? v.map((x) => primitiveText(key, x, timeZone)).join(', ') : '—' };
    }
    if (depth >= 3) return { key, label, value: `${v.length} items` };
    return { key, label, rows: v.map((x, i) => rowFor(String(i + 1), x, depth + 1, timeZone)).map((r, i) => ({ ...r, label: `${label} ${i + 1}` })) };
  }
  if (isJsonObject(v)) {
    if (depth >= 3) return { key, label, value: `${Object.keys(v).length} details` };
    return { key, label, rows: Object.keys(v).map((k) => rowFor(k, v[k], depth + 1, timeZone)) };
  }
  return { key, label, value: primitiveText(key, v, timeZone) };
}

export interface DisplayOptions {
  photo?: PhotoClaim;
  timeZone?: string;
}

/** Rows for the details list: people's details first, card dates and type last. */
export function displayRows(claims: JsonObject, opts: DisplayOptions = {}): Row[] {
  const keys = Object.keys(claims).filter((k) => !HIDDEN.has(k) && !k.startsWith('_sd'));
  const visible = keys.filter((k) => !(opts.photo && opts.photo.claim === k && !opts.photo.member));
  const first = FIRST.filter((k) => visible.includes(k));
  const last = LAST.filter((k) => visible.includes(k));
  const middle = visible.filter((k) => !first.includes(k) && !last.includes(k));
  return [...first, ...middle, ...last].map((k) => {
    let v = claims[k];
    if (opts.photo && opts.photo.claim === k && opts.photo.member && isJsonObject(v)) {
      const copy: JsonObject = Object.create(null);
      for (const m of Object.keys(v)) if (m !== opts.photo.member) copy[m] = v[m];
      v = copy;
    }
    return rowFor(k, v, 0, opts.timeZone);
  }).filter((r) => r.value !== undefined || (r.rows && r.rows.length > 0));
}

/** The holder's name for a heading, when the card shows one. */
export function holderName(claims: JsonObject): string | undefined {
  const s = (k: string): string | undefined => (typeof claims[k] === 'string' && (claims[k] as string).trim() ? (claims[k] as string).trim() : undefined);
  const full = s('name');
  if (full) return full;
  const given = s('given_name') ?? s('given_names') ?? s('first_name');
  const family = s('family_name') ?? s('last_name') ?? s('surname');
  const parts = [given, family].filter(Boolean);
  return parts.length ? parts.join(' ') : undefined;
}

/** Claims for the raw view, with long strings (the photo) shortened. */
export function rawForDisplay(claims: JsonObject): string {
  return JSON.stringify(
    claims,
    (_k, v: unknown) => (typeof v === 'string' && v.length > 120 ? `${v.slice(0, 40)}… (${v.length} characters)` : v),
    2,
  );
}
