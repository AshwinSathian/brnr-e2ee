// v3 Double Ratchet KDFs, message key and AAD (SPEC-2.0 §7.1, §7.3).
import { b64uDecode, concat, utf8 } from "../codec.js";
import { jcs } from "../jcs.js";
import { hkdfSha256, sha256 } from "../primitives.js";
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
export { kdfCk, pad, unpad } from "../ratchet.js";
