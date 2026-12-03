// Hybrid PQXDH handshake (SPEC-2.0 §6): initiateSession, acceptSession, and the message parser.
import {
  b64uDecode,
  b64uEncode,
  concat,
  isOpaqueId,
  lp,
  u32be,
  utf8,
} from "../codec.js";
import { checkDistinct, type Ctx } from "../context.js";
import { fail } from "../errors.js";
import { jcs } from "../jcs.js";
import { parseStrict, readParams } from "../parse.js";
import {
  ctEqual,
  hkdfSha256,
  hmacSha256,
  kemDecaps,
  kemEncaps,
  kemKeygen,
  sha256,
  x25519Dh,
  x25519PublicKey,
} from "../primitives.js";
import { LEN, LIMITS, SUITE, SUITES } from "./constants.js";
import { inviteCommitment } from "./invite.js";
import {
  fromWireText,
  parseBundle,
  parseIdentity,
  parsePrekey,
  raw,
} from "./keys.js";
import { kdfRk } from "./ratchet.js";
import { messageSchema } from "./schemas.js";
import type { State } from "./state.js";
import type { Handshake, MessageV3, Prekey, SessionState } from "./types.js";

const LABEL_TAG = utf8("e2ee/s3/psk-tag");
const LABEL_X3DH = utf8("e2ee/s3/x3dh");
const FF32 = new Uint8Array(32).fill(0xff);
const ZERO32 = new Uint8Array(32);

const enc = b64uEncode;

/** SPEC 1.x §4.7 parse of MessageV3, plus MAX_WIRE_BYTES. */
export function parseMessage(input: unknown): MessageV3 {
  const m = parseStrict(messageSchema, fromWireText(input), "wire", {
    v: 3,
    nested: (o) => [[o["handshake"], 3]],
    suites: { of: (o) => [o["suite"]], known: SUITES },
  }) as MessageV3;
  // Unreachable: the largest valid message is 13,926 bytes (SPEC-2.0 §15, wire-size-v3.json). Kept because §4.7 requires it.
  // Stryker disable all: unreachable, see above
  if (jcs(m).length > LIMITS.MAX_WIRE_BYTES)
    fail("E2EE_INVALID_INPUT", "message over MAX_WIRE_BYTES");
  // Stryker restore all
  return m;
}

/** §6.1: HMAC(HKDF(0^32, psk, "e2ee/s3/psk-tag"), lp(convId) ‖ IK_A ‖ EK_A ‖ u32be(prekeyId) ‖ SHA-256(kemCt)). */
function pskTag(
  psk: Uint8Array,
  conversationId: string,
  h: Omit<Handshake, "pskTag" | "v">,
): Uint8Array {
  return hmacSha256(
    hkdfSha256(ZERO32, psk, LABEL_TAG, 32),
    concat(
      lp(utf8(conversationId)),
      raw(h.initiatorBoxPk),
      raw(h.initiatorEphPk),
      u32be(h.prekeyId),
      sha256(raw(h.kemCt)),
    ),
  );
}

/** §6.2: SK = HKDF(0^32, 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ SS ‖ psk, info, 32). */
function sharedSecret(p: {
  dh: [Uint8Array, Uint8Array, Uint8Array];
  ss: Uint8Array;
  psk: Uint8Array;
  conversationId: string;
  aId: string;
  ikA: string;
  bId: string;
  ikB: string;
  prekeyId: number;
  spkB: string;
  kemEk: Uint8Array;
  kemCt: string;
}): Uint8Array {
  const info = concat(
    LABEL_X3DH,
    lp(utf8(p.conversationId)),
    lp(utf8(p.aId)),
    raw(p.ikA),
    lp(utf8(p.bId)),
    raw(p.ikB),
    u32be(p.prekeyId),
    raw(p.spkB),
    sha256(p.kemEk),
    sha256(raw(p.kemCt)),
  );
  return hkdfSha256(ZERO32, concat(FF32, ...p.dh, p.ss, p.psk), info, 32);
}

/** §6.3 step 6: SHA-256(u32be(prekeyId) ‖ prekeyPk ‖ SHA-256(kemEk)). */
const prekeyDigest = (prekeyId: number, pk: string, kemEk: Uint8Array) =>
  enc(sha256(concat(u32be(prekeyId), raw(pk), sha256(kemEk))));

function checkConversationId(c: unknown): asserts c is string {
  if (!isOpaqueId(c)) fail("E2EE_INVALID_INPUT", "invalid conversationId");
}

const out = (s: State): SessionState => s as unknown as SessionState;

// ── initiateSession (§6.3) ──────────────────────────────────────────────────

export function initiateSession(ctx: Ctx, params: unknown): SessionState {
  const now = ctx.clock();
  const p = readParams(params, [
    "conversationId",
    "self",
    "peerBundle",
    "commitment",
    "psk",
  ] as const);
  checkConversationId(p.conversationId);
  const self = parseIdentity(p.self);
  // Plain parameters in signature order (SPEC 1.x §4.8); the wire bundle is parsed in step 1.
  const c = b64uDecode(p.commitment, LEN.commitment);
  if (c === null) return fail("E2EE_INVALID_INPUT", "invalid commitment");
  const psk = b64uDecode(p.psk, LEN.psk);
  if (psk === null) return fail("E2EE_INVALID_INPUT", "invalid psk");
  // 1.
  const bundle = parseBundle(p.peerBundle);
  if (!ctEqual(inviteCommitment(p.conversationId, bundle), c))
    fail("E2EE_IDENTITY_MISMATCH", "bundle does not match the commitment");
  // 2.
  if (bundle.boxPk === self.boxPk) fail("E2EE_INVALID_INPUT", "reflection");
  // 3.
  const ek = ctx.draw(32, "ek");
  const m = ctx.draw(32, "encaps");
  const dhs = ctx.draw(32, "dhs");
  checkDistinct(ek, dhs);
  // 4.
  const kemEk = raw(bundle.kemEk);
  const { ct, ss } = kemEncaps(kemEk, m);
  const ephPk = enc(x25519PublicKey(ek));
  const kemCt = enc(ct);
  const sk = sharedSecret({
    dh: [
      x25519Dh(raw(self.boxSk), raw(bundle.prekeyPk)),
      x25519Dh(ek, raw(bundle.boxPk)),
      x25519Dh(ek, raw(bundle.prekeyPk)),
    ],
    ss,
    psk,
    conversationId: p.conversationId,
    aId: self.deviceId,
    ikA: self.boxPk,
    bId: bundle.deviceId,
    ikB: bundle.boxPk,
    prekeyId: bundle.prekeyId,
    spkB: bundle.prekeyPk,
    kemEk,
    kemCt,
  });
  // 5.
  const body = {
    initiatorBoxPk: self.boxPk,
    initiatorEphPk: ephPk,
    prekeyId: bundle.prekeyId,
    kemCt,
  };
  const founding: Handshake = {
    v: 3,
    ...body,
    pskTag: enc(pskTag(psk, p.conversationId, body)),
  };
  // 6. §7.2 initiator: (RK, CKs) = KDF_RK(SK, X25519(DHs.sk, SPK_B)).
  const [rk, cks] = kdfRk(sk, x25519Dh(dhs, raw(bundle.prekeyPk)));
  return out({
    v: 3,
    suite: SUITE,
    role: "initiator",
    conversationId: p.conversationId,
    selfDeviceId: self.deviceId,
    peerDeviceId: bundle.deviceId,
    selfBoxPk: self.boxPk,
    peerBoxPk: bundle.boxPk,
    responderPrekeyDigest: prekeyDigest(
      bundle.prekeyId,
      bundle.prekeyPk,
      kemEk,
    ),
    founding,
    pending: { createdAt: now.iso },
    rk: enc(rk),
    dhs: { pk: enc(x25519PublicKey(dhs)), sk: enc(dhs) },
    dhr: bundle.prekeyPk,
    cks: enc(cks),
    ns: 0,
    nr: 0,
    pn: 0,
    prevRemoteDh: [],
    skipped: [],
    createdAt: now.iso,
  });
}

// ── acceptSession (§6.4) ────────────────────────────────────────────────────

export function acceptSession(ctx: Ctx, params: unknown): SessionState {
  const now = ctx.clock();
  const p = readParams(params, [
    "conversationId",
    "self",
    "message",
    "lookupPrekey",
  ] as const);
  checkConversationId(p.conversationId);
  const self = parseIdentity(p.self);
  const lookupPrekey = p.lookupPrekey;
  if (typeof lookupPrekey !== "function")
    return fail("E2EE_INVALID_INPUT", "lookupPrekey is not a function");
  // 1.
  const message = parseMessage(p.message);
  const h = message.handshake;
  if (h === undefined)
    return fail("E2EE_HANDSHAKE_REQUIRED", "message has no handshake");
  // 2.
  if (
    message.ad.conversationId !== p.conversationId ||
    message.ad.recipientDeviceId !== self.deviceId
  )
    fail("E2EE_AD_MISMATCH", "ad does not address this device");
  // 3.
  if (h.initiatorBoxPk === self.boxPk) fail("E2EE_INVALID_INPUT", "reflection");
  // 4.
  const found: unknown = (lookupPrekey as (id: number) => unknown)(h.prekeyId);
  if (found == null) return fail("E2EE_PREKEY_UNKNOWN", "unknown prekeyId");
  const prekey: Prekey = parsePrekey(found);
  if (
    prekey.prekeyId !== h.prekeyId ||
    enc(x25519PublicKey(raw(prekey.sk))) !== prekey.pk
  )
    fail("E2EE_INVALID_STATE", "lookupPrekey returned a mismatched key");
  // A prekey founds only its own conversation: without this, any invite holder could found any other
  // unfounded conversation of this device with their psk (SPEC-2.0 §5.1).
  if (prekey.conversationId !== p.conversationId)
    fail("E2EE_PREKEY_UNKNOWN", "no such prekey for this conversation");
  // 5. No ML-KEM work before this check.
  const psk = raw(prekey.psk);
  if (!ctEqual(pskTag(psk, p.conversationId, h), raw(h.pskTag)))
    fail("E2EE_DECRYPT_FAILED", "handshake tag");
  // 6.
  const { ek, dk } = kemKeygen(raw(prekey.kemSeed));
  const ss = kemDecaps(dk, raw(h.kemCt));
  const sk = sharedSecret({
    dh: [
      x25519Dh(raw(prekey.sk), raw(h.initiatorBoxPk)),
      x25519Dh(raw(self.boxSk), raw(h.initiatorEphPk)),
      x25519Dh(raw(prekey.sk), raw(h.initiatorEphPk)),
    ],
    ss,
    psk,
    conversationId: p.conversationId,
    aId: message.ad.senderDeviceId,
    ikA: h.initiatorBoxPk,
    bId: self.deviceId,
    ikB: self.boxPk,
    prekeyId: h.prekeyId,
    spkB: prekey.pk,
    kemEk: ek,
    kemCt: h.kemCt,
  });
  // 7. A candidate: §7.2 responder, DHs = SPK_B, RK = SK.
  return out({
    v: 3,
    suite: SUITE,
    role: "responder",
    conversationId: p.conversationId,
    selfDeviceId: self.deviceId,
    peerDeviceId: message.ad.senderDeviceId,
    selfBoxPk: self.boxPk,
    peerBoxPk: h.initiatorBoxPk,
    responderPrekeyDigest: prekeyDigest(h.prekeyId, prekey.pk, ek),
    founding: h,
    rk: enc(sk),
    dhs: { pk: prekey.pk, sk: prekey.sk },
    ns: 0,
    nr: 0,
    pn: 0,
    prevRemoteDh: [],
    skipped: [],
    pendingPrekeyDelete: h.prekeyId,
    createdAt: now.iso,
  });
}
