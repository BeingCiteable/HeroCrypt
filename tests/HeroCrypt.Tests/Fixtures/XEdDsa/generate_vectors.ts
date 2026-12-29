/**
 * Independent affine Edwards arithmetic for public normalized-XEdDSA fixtures.
 *
 * MIT, HeroCrypt contributors. No foreign implementation source copied.
 * Construction reference: Signal XEdDSA and curve25519-java revision
 * 70fae57d6dccff7e78a46203c534314b07dfdd98, additions/xeddsa.c and sign_modified.c.
 * Never use these variable-time test routines or fixture randomness in production.
 *
 * Run with Node 24+: node tests/HeroCrypt.Tests/Fixtures/XEdDsa/generate_vectors.ts
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

type Point = readonly [bigint, bigint];

interface XEdDsaVector {
  private: string;
  clamped: string;
  message: string;
  randomness: string;
  public: string;
  edwards: string;
  sign: number;
  signature: string;
}

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  if (exp < 0n) {
    throw new RangeError("Exponent must be non-negative");
  }
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

function modInv(a: bigint, p: bigint): bigint {
  const normalized = mod(a, p);
  if (normalized === 0n) {
    throw new RangeError("Cannot invert 0 modulo p");
  }
  // P = 2^255 - 19 is prime, so Fermat's little theorem gives the modular inverse.
  return modPow(normalized, p - 2n, p);
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

function bigIntToLeBytes(value: bigint, length: number): Uint8Array {
  if (value < 0n) {
    throw new RangeError("Value must be non-negative");
  }
  const out = new Uint8Array(length);
  let v = value;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) {
    throw new RangeError(`Value does not fit in ${length} bytes`);
  }
  return out;
}

function sha256(data: Uint8Array): Uint8Array {
  return createHash("sha256").update(data).digest();
}

function sha512(data: Uint8Array): Uint8Array {
  return createHash("sha512").update(data).digest();
}

function concatBytes(...arrays: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const arr of arrays) {
    total += arr.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

const D = mod(-121665n * modInv(121666n, P), P);
const Y = mod(4n * modInv(5n, P), P);
const xx = mod((Y * Y - 1n) * modInv(D * Y * Y + 1n, P), P);
let X = modPow(xx, (P + 3n) / 8n, P);
if (mod(X * X, P) !== xx) {
  X = mod(X * modPow(2n, (P - 1n) / 4n, P), P);
}
if ((X & 1n) === 1n) {
  X = P - X;
}
const B: Point = [X, Y];

function add(a: Point, b: Point): Point {
  const [x, y] = a;
  const [u, v] = b;
  const t = mod(D * x * u * y * v, P);
  return [
    mod((x * v + y * u) * modInv(1n + t, P), P),
    mod((y * v + x * u) * modInv(1n - t, P), P),
  ];
}

function mul(k: bigint): Point {
  let q: Point = [0n, 1n];
  let b: Point = B;
  let scalar = k;
  while (scalar > 0n) {
    if ((scalar & 1n) === 1n) {
      q = add(q, b);
    }
    b = add(b, b);
    scalar >>= 1n;
  }
  return q;
}

function encode(q: Point): Uint8Array {
  const [x, y] = q;
  return bigIntToLeBytes(y | ((x & 1n) << 255n), 32);
}

const NONCE_PREFIX = new Uint8Array(32);
NONCE_PREFIX[0] = 0xfe;
NONCE_PREFIX.fill(0xff, 1);

const encoder = new TextEncoder();
const vectors: XEdDsaVector[] = [];

for (let i = 0; i < 16; i++) {
  const raw = sha256(encoder.encode(`XEdDSA public fixture ${i}`));
  const kbytes = new Uint8Array(raw);
  kbytes[0] &= 248;
  kbytes[31] = (kbytes[31] & 127) | 64;
  const k = leBytesToBigInt(kbytes);
  const point = mul(k);
  const sign = Number(point[0] & 1n);
  const a = sign !== 0 ? bigIntToLeBytes(mod(-k, L), 32) : kbytes;
  const publicEd = bigIntToLeBytes(point[1], 32);
  const publicU = bigIntToLeBytes(
    mod((1n + point[1]) * modInv(1n - point[1], P), P),
    32,
  );
  const msg = i === 0 ? new Uint8Array(0) : encoder.encode(`normalized message ${i}`);
  const randomness = sha512(encoder.encode(`fixture randomness ${i}`));
  const r = mod(
    leBytesToBigInt(sha512(concatBytes(NONCE_PREFIX, a, msg, randomness))),
    L,
  );
  const encodedR = encode(mul(r));
  const h = mod(leBytesToBigInt(sha512(concatBytes(encodedR, publicEd, msg))), L);
  const s = mod(r + h * leBytesToBigInt(a), L);
  vectors.push({
    private: toHex(raw),
    clamped: toHex(kbytes),
    message: toHex(msg),
    randomness: toHex(randomness),
    public: toHex(publicU),
    edwards: toHex(publicEd),
    sign,
    signature: toHex(concatBytes(encodedR, bigIntToLeBytes(s, 32))),
  });
}

const signs = new Set(vectors.map((v) => v.sign));
assert.deepEqual(signs, new Set([0, 1]), "Expected both sign values {0, 1}");

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
writeFileSync(
  path.join(scriptDir, "vectors.json"),
  JSON.stringify(vectors, null, 2) + "\n",
  "utf8",
);
