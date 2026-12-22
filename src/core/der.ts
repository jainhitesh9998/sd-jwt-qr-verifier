// A small, bounds-checked DER reader: definite lengths only, minimal length encoding, limits on
// depth and node count. Used for ISO/IEC 39794-5 records and SubjectPublicKeyInfo.

import { MAX_DER_DEPTH, MAX_DER_NODES } from './limits.ts';

export class DerError extends Error {}

export interface DerNode {
  /** 0 universal, 1 application, 2 context-specific, 3 private */
  cls: number;
  constructed: boolean;
  tag: number;
  /** offset of the identifier octet */
  start: number;
  /** offset of the content */
  contentStart: number;
  /** offset just after the content */
  end: number;
  children: DerNode[];
}

export interface DerLimits {
  maxDepth?: number;
  maxNodes?: number;
}

/**
 * Parses one complete TLV that must span exactly `bytes` (no trailing data), and every
 * constructed node's children must fill it exactly.
 */
export function parseDer(bytes: Uint8Array, limits: DerLimits = {}): DerNode {
  const maxDepth = limits.maxDepth ?? MAX_DER_DEPTH;
  const maxNodes = limits.maxNodes ?? MAX_DER_NODES;
  let nodes = 0;

  const readNode = (pos: number, limit: number, depth: number): DerNode => {
    if (depth > maxDepth) throw new DerError('DER nesting too deep');
    if (++nodes > maxNodes) throw new DerError('too many DER elements');
    const start = pos;
    if (pos >= limit) throw new DerError('truncated DER identifier');
    const id = bytes[pos++];
    const cls = id >> 6;
    const constructed = (id & 0x20) !== 0;
    let tag = id & 0x1f;
    if (tag === 0x1f) {
      tag = 0;
      let count = 0;
      while (true) {
        if (pos >= limit) throw new DerError('truncated DER tag');
        const b = bytes[pos++];
        if (count === 0 && b === 0x80) throw new DerError('non-minimal DER tag');
        tag = tag * 128 + (b & 0x7f);
        if (++count > 4) throw new DerError('DER tag too large');
        if ((b & 0x80) === 0) break;
      }
      if (tag < 31) throw new DerError('non-minimal DER tag');
    }
    if (pos >= limit) throw new DerError('truncated DER length');
    const first = bytes[pos++];
    let len: number;
    if (first < 0x80) {
      len = first;
    } else if (first === 0x80) {
      throw new DerError('indefinite length is not DER');
    } else {
      const count = first & 0x7f;
      if (count > 4) throw new DerError('DER length too large');
      if (pos + count > limit) throw new DerError('truncated DER length');
      if (bytes[pos] === 0) throw new DerError('non-minimal DER length');
      len = 0;
      for (let i = 0; i < count; i++) len = len * 256 + bytes[pos++];
      if (len < 0x80) throw new DerError('non-minimal DER length');
    }
    const contentStart = pos;
    const end = contentStart + len;
    if (end > limit) throw new DerError('DER length beyond its container');
    const node: DerNode = { cls, constructed, tag, start, contentStart, end, children: [] };
    if (constructed) {
      let p = contentStart;
      while (p < end) {
        const child = readNode(p, end, depth + 1);
        node.children.push(child);
        p = child.end;
      }
    }
    return node;
  };

  const root = readNode(0, bytes.length, 0);
  if (root.end !== bytes.length) throw new DerError('trailing data after DER element');
  return root;
}

export function content(bytes: Uint8Array, node: DerNode): Uint8Array {
  return bytes.subarray(node.contentStart, node.end);
}

export function isUniversal(node: DerNode, tag: number): boolean {
  return node.cls === 0 && node.tag === tag;
}

export function decodeOid(value: Uint8Array): string {
  if (value.length === 0) throw new DerError('empty OID');
  const parts: number[] = [];
  let acc = 0;
  let count = 0;
  for (let i = 0; i < value.length; i++) {
    const b = value[i];
    if (count === 0 && b === 0x80) throw new DerError('non-minimal OID');
    acc = acc * 128 + (b & 0x7f);
    count++;
    if (count > 8) throw new DerError('OID arc too large');
    if ((b & 0x80) === 0) {
      parts.push(acc);
      acc = 0;
      count = 0;
    }
  }
  if (count !== 0) throw new DerError('truncated OID');
  const first = parts[0];
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...parts.slice(1)].join('.');
}

/** Depth-first walk in document order; stops when the visitor returns true. */
export function walk(node: DerNode, visit: (n: DerNode, depth: number) => boolean | void, depth = 0): boolean {
  if (visit(node, depth) === true) return true;
  for (const c of node.children) if (walk(c, visit, depth + 1)) return true;
  return false;
}
