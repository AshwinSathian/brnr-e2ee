// Invite commitment and psk (SPEC-2.0 §5.3).
import {
  b64uDecode,
  b64uEncode,
  concat,
  isOpaqueId,
  lp,
  u32be,
  utf8,
} from "../codec.js";
import { E2eeError, fail } from "../errors.js";
import { readParams } from "../parse.js";
import { ctEqual, sha256 } from "../primitives.js";
import { LEN } from "./constants.js";
import { parseBundle, parsePrekey, prekeyKemEk, raw } from "./keys.js";
import type { Bundle, Invite } from "./types.js";

const LABEL = utf8("e2ee/s3/invite");

/** c = SHA-256("e2ee/s3/invite" ‖ lp(convId) ‖ lp(deviceId) ‖ boxPk ‖ u32be(prekeyId) ‖ prekeyPk ‖ SHA-256(kemEk) ‖ lp(suite)). */
export const inviteCommitment = (
  conversationId: string,
  b: Bundle,
): Uint8Array =>
  sha256(
    concat(
      LABEL,
      lp(utf8(conversationId)),
      lp(utf8(b.deviceId)),
      raw(b.boxPk),
      u32be(b.prekeyId),
      raw(b.prekeyPk),
      sha256(raw(b.kemEk)),
      lp(utf8(b.suite)),
    ),
  );

/**
 * SPEC-2.0 §5.3. The bundle must have been built from the prekey: equal prekeyId, prekeyPk and kemEk
 * (the last costs one ML-KEM keygen, and only runs when the first two match).
 */
export function createInvite(params: unknown): Invite {
  const p = readParams(params, ["conversationId", "bundle", "prekey"] as const);
  if (!isOpaqueId(p.conversationId))
    fail("E2EE_INVALID_INPUT", "invalid conversationId");
  const bundle = parseBundle(p.bundle);
  const prekey = parsePrekey(p.prekey);
  if (prekey.conversationId !== p.conversationId)
    fail("E2EE_INVALID_INPUT", "prekey belongs to another conversation");
  if (
    bundle.prekeyId !== prekey.prekeyId ||
    bundle.prekeyPk !== prekey.pk ||
    bundle.kemEk !== b64uEncode(prekeyKemEk(prekey))
  )
    fail("E2EE_INVALID_INPUT", "bundle was not built from this prekey");
  return {
    commitment: b64uEncode(inviteCommitment(p.conversationId, bundle)),
    psk: prekey.psk,
  };
}

/** SPEC-2.0 §5.3: true iff the bundle parses and its commitment equals `commitment` (constant time). Never throws. */
export function verifyBundle(params: unknown): boolean {
  try {
    const p = readParams(params, [
      "conversationId",
      "bundle",
      "commitment",
    ] as const);
    const c = b64uDecode(p.commitment, LEN.commitment);
    if (!isOpaqueId(p.conversationId) || c === null) return false;
    return ctEqual(
      inviteCommitment(p.conversationId, parseBundle(p.bundle)),
      c,
    );
  } catch (e) {
    if (e instanceof E2eeError) return false;
    throw e;
  }
}
