// SPDX-License-Identifier: Apache-2.0
/**
 * Minimal deterministic RFC 8949 CBOR encoder/decoder for browser interop
 * with Rust `rnova-proto` (`ciborium`). Rejects trailing garbage bytes strictly.
 */

export type CborValue =
  | number
  | bigint
  | boolean
  | null
  | string
  | Uint8Array
  | CborValue[]
  | { [key: string]: CborValue };

function writeHead(out: number[], major: number, val: number | bigint): void {
  const m = major << 5;
  const n = typeof val === "bigint" ? val : BigInt(val);
  if (n < 24n) {
    out.push(m | Number(n));
  } else if (n <= 0xffn) {
    out.push(m | 24, Number(n));
  } else if (n <= 0xffffn) {
    out.push(m | 25, Number((n >> 8n) & 0xffn), Number(n & 0xffn));
  } else if (n <= 0xffffffffn) {
    out.push(
      m | 26,
      Number((n >> 24n) & 0xffn),
      Number((n >> 16n) & 0xffn),
      Number((n >> 8n) & 0xffn),
      Number(n & 0xffn),
    );
  } else {
    out.push(m | 27);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((n >> shift) & 0xffn));
    }
  }
}

function encodeInto(out: number[], value: CborValue): void {
  if (value === null) {
    out.push(0xf6);
  } else if (typeof value === "boolean") {
    out.push(value ? 0xf5 : 0xf4);
  } else if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error("non-integer numbers unsupported in minimal CBOR");
    if (value >= 0) writeHead(out, 0, value);
    else writeHead(out, 1, -1 - value);
  } else if (typeof value === "bigint") {
    if (value >= 0n) writeHead(out, 0, value);
    else writeHead(out, 1, -1n - value);
  } else if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    writeHead(out, 3, bytes.length);
    for (const b of bytes) out.push(b);
  } else if (value instanceof Uint8Array) {
    writeHead(out, 2, value.length);
    for (const b of value) out.push(b);
  } else if (Array.isArray(value)) {
    writeHead(out, 4, value.length);
    for (const item of value) encodeInto(out, item);
  } else {
    const keys = Object.keys(value);
    writeHead(out, 5, keys.length);
    for (const k of keys) {
      encodeInto(out, k);
      encodeInto(out, value[k]);
    }
  }
}

export function encodeCbor(value: CborValue): Uint8Array {
  const out: number[] = [];
  encodeInto(out, value);
  return new Uint8Array(out);
}

export function decodeCborStrict(bytes: Uint8Array): CborValue {
  let offset = 0;

  function readUint(info: number): number {
    if (info < 24) return info;
    if (info === 24) return bytes[offset++];
    if (info === 25) {
      const v = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      return v;
    }
    if (info === 26) {
      const v = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
      offset += 4;
      return v;
    }
    if (info === 27) {
      const hi = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
      const lo = new DataView(bytes.buffer, bytes.byteOffset + offset + 4, 4).getUint32(0, false);
      offset += 8;
      return hi * 0x100000000 + lo;
    }
    throw new Error(`unsupported CBOR additional info: ${info}`);
  }

  function read(): CborValue {
    if (offset >= bytes.length) throw new Error("unexpected EOF in CBOR");
    const initial = bytes[offset++];
    const major = initial >> 5;
    const info = initial & 0x1f;
    switch (major) {
      case 0:
        return readUint(info);
      case 1:
        return -1 - readUint(info);
      case 2: {
        const len = readUint(info);
        const slice = bytes.slice(offset, offset + len);
        offset += len;
        return slice;
      }
      case 3: {
        const len = readUint(info);
        const text = new TextDecoder().decode(bytes.subarray(offset, offset + len));
        offset += len;
        return text;
      }
      case 4: {
        const len = readUint(info);
        const arr: CborValue[] = [];
        for (let i = 0; i < len; i++) arr.push(read());
        return arr;
      }
      case 5: {
        const len = readUint(info);
        const obj: { [key: string]: CborValue } = {};
        for (let i = 0; i < len; i++) {
          const k = read();
          if (typeof k !== "string") throw new Error("non-string CBOR map key");
          obj[k] = read();
        }
        return obj;
      }
      case 7:
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        throw new Error(`unsupported CBOR simple value: ${info}`);
      default:
        throw new Error(`unsupported CBOR major type: ${major}`);
    }
  }

  const val = read();
  if (offset !== bytes.length) {
    throw new Error(`trailing bytes after CBOR payload (${bytes.length - offset})`);
  }
  return val;
}
