// v3 Double Ratchet KDFs, message key and AAD (SPEC-2.0 §7.1, §7.3).
import { b64uDecode, concat, u32be, utf8 } from "./codec.js";
import { fail } from "./errors.js";
import { jcs } from "./jcs.js";
import { hkdfSha256, hmacSha256, ops, sha256 } from "./primitives.js";
import { LIMITS } from "./constants.js";
import type { AssociatedData, Handshake, MessageHeader } from "./types.js";

const LABEL_RK = utf8("e2ee/s3/rk");

/** KDF_RK(rk, dh) = HKDF(salt = rk, ikm = dh, "e2ee/s3/rk", 64), split 32 | 32. */
export function kdfRk(
  rk: Uint8Array,
  dhOut: Uint8Array,
): [Uint8Array, Uint8Array] {
  const out = hkdfSha256(rk, dhOut, LABEL_RK, 64);
  return [out.slice(0, 32), out.slice(32, 64)];
}

const LABEL_MK = utf8("e2ee/s3/mk");
const ZERO32 = new Uint8Array(32);

/** mk' = HKDF(0^32, mk, "e2ee/s3/mk" ‖ SHA-256(JCS(ad) ‖ IK_A ‖ IK_B), 32) (§7.3). */
export function messageKey(
  mk: Uint8Array,
  ad: AssociatedData,
  ikA: string,
  ikB: string,
): Uint8Array {
  const adHash = sha256(
    concat(
      jcs(ad),
      b64uDecode(ikA) as Uint8Array,
      b64uDecode(ikB) as Uint8Array,
    ),
  );
  return hkdfSha256(ZERO32, mk, concat(LABEL_MK, adHash), 32);
}

/** aad = JCS({ v, suite, ad, header, handshake? }) (§7.3). */
export const aadOf = (m: {
  v: 3;
  suite: string;
  ad: AssociatedData;
  header: MessageHeader;
  handshake?: Handshake | undefined;
}): Uint8Array =>
  jcs({
    v: m.v,
    suite: m.suite,
    ad: m.ad,
    header: m.header,
    ...(m.handshake === undefined ? {} : { handshake: m.handshake }),
  });

// KDF_CK and padding are SPEC 1.x §7.1 and §7.5, unchanged.
const ONE = Uint8Array.of(1);
const TWO = Uint8Array.of(2);

/** KDF_CK(ck) → (ck', mk). */
export function kdfCk(ck: Uint8Array): [Uint8Array, Uint8Array] {
  ops.kdfCk++;
  return [hmacSha256(ck, TWO), hmacSha256(ck, ONE)];
}

const bucketFor = (n: number): number | undefined =>
  LIMITS.PADDING_BUCKETS.find((b) => b >= n);

/** pad(p) = u32be(len) ‖ p ‖ 0^(B − 4 − len). No bucket fits a plaintext over 8,192 bytes. */
export function pad(p: Uint8Array): Uint8Array {
  const b = bucketFor(4 + p.length);
  if (b === undefined)
    return fail("E2EE_PLAINTEXT_TOO_LARGE", "plaintext over 8,192 bytes");
  const out = new Uint8Array(b);
  out.set(u32be(p.length), 0);
  out.set(p, 4);
  return out;
}

/** Strict unpad: the length's minimal bucket is exactly this buffer, and the padding is zero. */
export function unpad(b: Uint8Array): Uint8Array {
  // Fewer than 4 bytes read missing bytes as 0, so len = 0 and the 64-byte minimal bucket fails below.
  const len =
    (((b[0] as number) << 24) |
      ((b[1] as number) << 16) |
      ((b[2] as number) << 8) |
      (b[3] as number)) >>>
    0;
  // A length that does not fit gives a larger minimal bucket, so this also rejects it.
  if (bucketFor(4 + len) !== b.length)
    return fail("E2EE_INVALID_PADDING", "invalid padding");
  for (let i = 4 + len; i < b.length; i++)
    if (b[i] !== 0) fail("E2EE_INVALID_PADDING", "invalid padding");
  return b.slice(4, 4 + len);
}
