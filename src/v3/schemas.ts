// v3 structs (SPEC-2.0 §5), strict schemas over the shared parse rules.
import { z } from "zod";
import { b64uDecode, MAX_INT } from "../codec.js";
import { b64, id, int, stamp, xpk } from "../parse.js";
import { LEN, LIMITS, SUITE } from "./constants.js";

export const identitySchema = z.strictObject({
  v: z.literal(3),
  deviceId: id,
  boxPk: xpk,
  boxSk: b64(LEN.key),
});

export const prekeySchema = z.strictObject({
  v: z.literal(3),
  conversationId: id,
  prekeyId: int(1),
  pk: xpk,
  sk: b64(LEN.key),
  kemSeed: b64(LEN.kemSeed),
  psk: b64(LEN.psk),
  createdAt: stamp,
});

export const bundleSchema = z.strictObject({
  v: z.literal(3),
  suite: z.literal(SUITE),
  deviceId: id,
  boxPk: xpk,
  prekeyId: int(1),
  prekeyPk: xpk,
  kemEk: b64(LEN.kemEk),
});

// ── Handshake and message (SPEC-2.0 §6.1, §7.3), wire ───────────────────────

export const handshakeSchema = z.strictObject({
  v: z.literal(3),
  initiatorBoxPk: xpk,
  initiatorEphPk: xpk,
  prekeyId: int(1),
  kemCt: b64(LEN.kemCt),
  pskTag: b64(LEN.digest),
});

export const adSchema = z.strictObject({
  conversationId: id,
  senderDeviceId: id,
  recipientDeviceId: id,
});

export const headerSchema = z.strictObject({
  dh: xpk,
  pn: int(0, MAX_INT),
  n: int(0, MAX_INT - 1),
});

/** Base64url lengths of B + 16 bytes for each bucket B (SPEC 1.x §7.5 wire check, on the string). */
const CT_LENGTHS = LIMITS.PADDING_BUCKETS.map((b) =>
  Math.ceil(((b + 16) * 4) / 3),
);
const ciphertext = z
  .string()
  .refine(
    (s) => CT_LENGTHS.includes(s.length) && b64uDecode(s) !== null,
    "ciphertext length",
  );

export const messageSchema = z.strictObject({
  v: z.literal(3),
  suite: z.literal(SUITE),
  header: headerSchema,
  nonce: b64(LEN.nonce),
  ciphertext,
  ad: adSchema,
  handshake: handshakeSchema.exactOptional(),
});

// ── Session state (SPEC-2.0 §9.1), state ────────────────────────────────────

const key = b64(LEN.key);

export const stateSchema = z.strictObject({
  v: z.literal(3),
  suite: z.literal(SUITE),
  role: z.enum(["initiator", "responder"]),
  conversationId: id,
  selfDeviceId: id,
  peerDeviceId: id,
  selfBoxPk: xpk,
  peerBoxPk: xpk,
  responderPrekeyDigest: b64(LEN.digest),
  founding: handshakeSchema,
  pending: z.strictObject({ createdAt: stamp }).exactOptional(),
  rk: key,
  dhs: z.strictObject({ pk: xpk, sk: key }),
  dhr: xpk.exactOptional(),
  cks: key.exactOptional(),
  ckr: key.exactOptional(),
  ns: int(0),
  nr: int(0),
  pn: int(0),
  prevRemoteDh: z.array(xpk).max(LIMITS.MAX_PREV_REMOTE_DH),
  skipped: z
    .array(
      z.strictObject({
        dh: xpk,
        keys: z
          .array(z.tuple([int(0), key, stamp]))
          .max(LIMITS.MAX_SKIPPED_KEYS),
      }),
    )
    .max(LIMITS.MAX_SKIPPED_KEYS),
  pendingPrekeyDelete: int(1).exactOptional(),
  createdAt: stamp,
});
