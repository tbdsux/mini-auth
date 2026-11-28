export type CborValue = number | string | Uint8Array<ArrayBuffer> | CborValue[] | Map<CborValue, CborValue>;

/**
 * Decodes one CBOR item starting at `start`, returning it and the offset just past it.
 * Only what WebAuthn needs: integers, byte and text strings, arrays and maps, with definite lengths.
 */
export function decodeCbor(bytes: Uint8Array<ArrayBuffer>, start = 0): { value: CborValue; end: number } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = start;

  const need = (n: number) => {
    if (n > bytes.length - pos) throw new Error("CBOR: unexpected end of data");
  };

  const item = (depth: number): CborValue => {
    if (depth > 16) throw new Error("CBOR: nested too deep");

    need(1);
    const head = bytes[pos++]!;
    const major = head >> 5;
    const info = head & 0x1f;

    if (info > 27) throw new Error("CBOR: indefinite lengths and reserved values are not supported");

    const size = info < 24 ? 0 : 1 << (info - 24);

    need(size);
    let arg = info;

    if (size === 1) arg = view.getUint8(pos);
    else if (size === 2) arg = view.getUint16(pos);
    else if (size === 4) arg = view.getUint32(pos);
    else if (size === 8) {
      const big = view.getBigUint64(pos);

      if (big > Number.MAX_SAFE_INTEGER) throw new Error("CBOR: integer too large");

      arg = Number(big);
    }

    pos += size;

    switch (major) {
      case 0:
        return arg;
      case 1:
        return -1 - arg;
      case 2:
        need(arg);

        return bytes.slice(pos, (pos += arg));
      case 3:
        need(arg);

        return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(pos, (pos += arg)));
      case 4:
        // Every item takes at least one byte, so a count beyond the remaining bytes is malformed.
        need(arg);

        return Array.from({ length: arg }, () => item(depth + 1));

      case 5: {
        need(arg * 2);
        const map = new Map<CborValue, CborValue>();

        for (let i = 0; i < arg; i++) {
          const key = item(depth + 1);

          // CTAP2 and COSE forbid duplicate keys; a later one must not silently replace the first.
          if (map.has(key)) throw new Error("CBOR: duplicate map key");

          map.set(key, item(depth + 1));
        }

        return map;
      }

      default:
        throw new Error(`CBOR: unsupported major type ${major}`);
    }
  };

  return { value: item(0), end: pos };
}
