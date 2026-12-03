// Safety numbers v2 (SPEC-2.0 §11): the libsignal chain of SPEC 1.x §12 over an identity digest.
import { b64uDecode, concat, lp, u16be, utf8 } from "../codec.js";
import { chain, digits30 } from "../fingerprint.js";
import { jcs } from "../jcs.js";
import { ctEqual, sha256 } from "../primitives.js";
import { LIMITS } from "./constants.js";
import { parseStateObject } from "./state.js";
import type { SafetyNumber } from "./types.js";

const LABEL = utf8("e2ee/s3/fp-id");
const raw = (s: string): Uint8Array => b64uDecode(s) as Uint8Array;

/**
 * Fp32(idDigest, deviceId), idDigest = SHA-256("e2ee/s3/fp-id" ‖ role ‖ lp(deviceId) ‖ boxPk ‖ tail), where
 * tail is SHA-256(JCS(founding)) for the initiator and responderPrekeyDigest for the responder.
 */
function fp(
  role: 1 | 2,
  deviceId: string,
  boxPk: string,
  tail: Uint8Array,
): Uint8Array {
  const digest = sha256(
    concat(LABEL, Uint8Array.of(role), lp(utf8(deviceId)), raw(boxPk), tail),
  );
  return chain(digest, deviceId).slice(0, 32);
}

export function safetyNumber(state: unknown): SafetyNumber {
  const s = parseStateObject(state);
  const initiator = s.role === "initiator";
  const [aId, aPk, bId, bPk] = initiator
    ? [s.selfDeviceId, s.selfBoxPk, s.peerDeviceId, s.peerBoxPk]
    : [s.peerDeviceId, s.peerBoxPk, s.selfDeviceId, s.selfBoxPk];
  // The founding binds the initiator's half to this handshake: someone who has the invite and the
  // initiator's boxSk (a quantum attacker) founds with another handshake, so the numbers differ.
  const fA = fp(1, aId, aPk, sha256(jcs(s.founding)));
  const fB = fp(2, bId, bPk, raw(s.responderPrekeyDigest));
  const [local, remote] = initiator ? [fA, fB] : [fB, fA];
  const [l, r] = [digits30(local), digits30(remote)];
  // Stryker disable next-line EqualityOperator: equal halves give the same digits either way
  const digits = l < r ? l + r : r + l;
  return {
    digits,
    groups: digits.match(/.{5}/g) as string[],
    qrPayload: concat(u16be(LIMITS.SAFETY_NUMBER_VERSION), local, remote),
  };
}

/** Never throws. True iff the peer's payload mirrors ours (SPEC 1.x §12, version 2). */
export function verifySafetyNumberPayload(
  local: unknown,
  scanned: unknown,
): boolean {
  try {
    const q = (local as SafetyNumber).qrPayload; // null or undefined throws → false below
    if (
      !(q instanceof Uint8Array) ||
      q.length !== 66 ||
      !(scanned instanceof Uint8Array) ||
      scanned.length !== 66
    )
      return false;
    const version = (b: Uint8Array) =>
      ((b[0] as number) << 8) | (b[1] as number);
    if (
      version(scanned) !== LIMITS.SAFETY_NUMBER_VERSION ||
      version(q) !== LIMITS.SAFETY_NUMBER_VERSION ||
      ctEqual(scanned, q)
    )
      return false;
    const a = ctEqual(scanned.subarray(2, 34), q.subarray(34, 66));
    const b = ctEqual(scanned.subarray(34, 66), q.subarray(2, 34));
    return a && b;
  } catch {
    // Only argument reads can throw here (a Proxy, a getter); the sole library call is ctEqual.
    return false;
  }
}
