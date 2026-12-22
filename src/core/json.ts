// A strict RFC 8259 JSON parser that rejects duplicate member names, unpaired surrogates and
// non-finite numbers, limits nesting, and builds objects without a prototype so that a member
// named "__proto__" can never reach Object.prototype.

export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export type JsonErrorKind = 'syntax' | 'duplicate' | 'depth';

export class JsonParseError extends Error {
  readonly kind: JsonErrorKind;
  readonly key: string | undefined;
  constructor(kind: JsonErrorKind, message: string, key?: string) {
    super(message);
    this.kind = kind;
    this.key = key;
  }
}

export function isJsonObject(v: unknown): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function newObject(): JsonObject {
  return Object.create(null) as JsonObject;
}

const NUMBER_RE = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;

export function parseJsonStrict(text: string, maxDepth = 64): JsonValue {
  let pos = 0;
  const n = text.length;

  const fail = (msg: string): never => {
    throw new JsonParseError('syntax', `${msg} at ${pos}`);
  };

  const skipWs = (): void => {
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos++;
      else break;
    }
  };

  const parseString = (): string => {
    // assumes text[pos] === '"'
    pos++;
    let out = '';
    let start = pos;
    while (true) {
      if (pos >= n) fail('unterminated string');
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        out += text.slice(start, pos);
        pos++;
        return out;
      }
      if (c < 0x20) fail('control character in string');
      if (c >= 0xd800 && c <= 0xdfff) {
        // raw surrogates only arrive as valid pairs from a strict UTF-8 decode, but check anyway
        if (c <= 0xdbff) {
          const d = text.charCodeAt(pos + 1);
          if (!(d >= 0xdc00 && d <= 0xdfff)) fail('unpaired surrogate');
          pos += 2;
          continue;
        }
        fail('unpaired surrogate');
      }
      if (c === 0x5c) {
        out += text.slice(start, pos);
        pos++;
        if (pos >= n) fail('unterminated escape');
        const e = text[pos];
        pos++;
        switch (e) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            const unit = readHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (text[pos] !== '\\' || text[pos + 1] !== 'u') fail('unpaired surrogate escape');
              pos += 2;
              const low = readHex4();
              if (!(low >= 0xdc00 && low <= 0xdfff)) fail('unpaired surrogate escape');
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              fail('unpaired surrogate escape');
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            fail('invalid escape');
        }
        start = pos;
        continue;
      }
      pos++;
    }
  };

  const readHex4 = (): number => {
    if (pos + 4 > n) fail('short unicode escape');
    let v = 0;
    for (let i = 0; i < 4; i++) {
      const c = text.charCodeAt(pos + i);
      let d: number;
      if (c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x37;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x57;
      else return fail('invalid unicode escape');
      v = (v << 4) | d;
    }
    pos += 4;
    return v;
  };

  const parseNumber = (): number => {
    const start = pos;
    while (pos < n) {
      const c = text[pos];
      if ((c >= '0' && c <= '9') || c === '-' || c === '+' || c === '.' || c === 'e' || c === 'E') pos++;
      else break;
    }
    const lit = text.slice(start, pos);
    if (!NUMBER_RE.test(lit)) fail('invalid number');
    const v = Number(lit);
    if (!Number.isFinite(v)) fail('number out of range');
    return v;
  };

  const parseValue = (depth: number): JsonValue => {
    if (depth > maxDepth) throw new JsonParseError('depth', 'nesting too deep');
    skipWs();
    if (pos >= n) fail('unexpected end');
    const c = text[pos];
    if (c === '{') {
      pos++;
      const obj = newObject();
      skipWs();
      if (text[pos] === '}') {
        pos++;
        return obj;
      }
      while (true) {
        skipWs();
        if (text[pos] !== '"') fail('expected member name');
        const key = parseString();
        if (hasOwn(obj, key)) throw new JsonParseError('duplicate', `duplicate member name "${key}"`, key);
        skipWs();
        if (text[pos] !== ':') fail('expected ":"');
        pos++;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (text[pos] === ',') {
          pos++;
          continue;
        }
        if (text[pos] === '}') {
          pos++;
          return obj;
        }
        fail('expected "," or "}"');
      }
    }
    if (c === '[') {
      pos++;
      const arr: JsonValue[] = [];
      skipWs();
      if (text[pos] === ']') {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[pos] === ',') {
          pos++;
          continue;
        }
        if (text[pos] === ']') {
          pos++;
          return arr;
        }
        fail('expected "," or "]"');
      }
    }
    if (c === '"') return parseString();
    if (c === 't') {
      if (text.startsWith('true', pos)) {
        pos += 4;
        return true;
      }
      fail('invalid literal');
    }
    if (c === 'f') {
      if (text.startsWith('false', pos)) {
        pos += 5;
        return false;
      }
      fail('invalid literal');
    }
    if (c === 'n') {
      if (text.startsWith('null', pos)) {
        pos += 4;
        return null;
      }
      fail('invalid literal');
    }
    if (c === '-' || (c >= '0' && c <= '9')) return parseNumber();
    return fail('unexpected character');
  };

  const value = parseValue(0);
  skipWs();
  if (pos !== n) fail('trailing characters');
  return value;
}

/** JSON text of a parsed value, for display only. */
export function toDisplayJson(value: JsonValue, indent = 2): string {
  return JSON.stringify(value, null, indent);
}
