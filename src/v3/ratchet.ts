// v3 Double Ratchet KDFs (SPEC-2.0 §7.1).
import { utf8 } from "../codec.js";
import { hkdfSha256 } from "../primitives.js";

const LABEL_RK = utf8("e2ee/s3/rk");

/** KDF_RK(rk, dh) = HKDF(salt = rk, ikm = dh, "e2ee/s3/rk", 64), split 32 | 32. */
export function kdfRk(
  rk: Uint8Array,
  dhOut: Uint8Array,
): [Uint8Array, Uint8Array] {
  const out = hkdfSha256(rk, dhOut, LABEL_RK, 64);
  return [out.slice(0, 32), out.slice(32, 64)];
}
