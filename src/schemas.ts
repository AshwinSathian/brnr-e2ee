// 1.x wire and state schemas (SPEC §5-§9). The generic parse rules live in parse.ts.
import { z } from "zod";
import { LIMITS } from "./constants.js";
import { b64uDecode, MAX_INT } from "./codec.js";
import { b64, id, int, stamp, xpk } from "./parse.js";

export {
  b64,
  fromJsonText,
  id,
  int,
  invalidCode,
  isPlainObject,
  parseStrict,
  readParams,
  stamp,
  tryParse,
  xpk,
  type Kind,
} from "./parse.js";

const SUITE_RE = /^[a-z0-9-]{1,64}$/;
/** SPEC §5.3: non-empty, unique, ≤ 8 entries, each matching the format rule. */
export const suiteList = z
  .array(z.string().regex(SUITE_RE))
  .min(1)
  .max(8)
  .refine((a) => new Set(a).size === a.length, "duplicate suite");

// ── Key structs (SPEC §5.2), parsed as state ────────────────────────────────

export const accountSchema = z.strictObject({
  v: z.literal(1),
  signPk: b64(32),
  signSk: b64(32),
});

export const deviceSchema = z.strictObject({
  v: z.literal(1),
  deviceId: id,
  signPk: b64(32),
  signSk: b64(32),
  boxPk: xpk,
  boxSk: b64(32),
});

export const spkSchema = z.strictObject({
  v: z.literal(1),
  spkId: int(1),
  pk: xpk,
  sk: b64(32),
  sig: b64(64),
  createdAt: stamp,
  suites: suiteList,
});

export const otpSchema = z.strictObject({
  v: z.literal(1),
  otpId: int(1),
  pk: xpk,
  sk: b64(32),
});

// ── Device bundle (SPEC §5.4), wire ─────────────────────────────────────────

export const bundleSchema = z.strictObject({
  v: z.literal(2),
  suites: suiteList,
  deviceId: id,
  deviceSignPk: b64(32),
  deviceBoxPk: xpk,
  deviceBoxPkSig: b64(64),
  spkId: int(1),
  spkPk: xpk,
  spkSig: b64(64),
  otp: z.strictObject({ otpId: int(1), pk: xpk }).exactOptional(),
  createdAt: stamp,
});

// ── Messages (SPEC §6.1, §7.3, §7.4, §7.6), wire ────────────────────────────

export const SUITE_V1 = "x25519-xchacha20poly1305-sha256-v1" as const;
export const SUITE_V2 = "x25519-xchacha20poly1305-sha256-v2" as const;

/** SPEC §7.5 buckets. */
export const BUCKETS = [64, 128, 256, 512, 1024, 2048, 4096, 8196] as const;

/** Suite v1 handshake (SPEC §6.1). */
export const handshakeSchemaV1 = z.strictObject({
  v: z.literal(2),
  initiatorBoxPk: xpk,
  initiatorEphPk: xpk,
  spkId: int(1),
  otpId: int(1).exactOptional(),
});

/** Suite v2 handshake (SPEC §6.1): adds the initiator's signing key and the responder it targets. */
export const handshakeSchemaV2 = z.strictObject({
  v: z.literal(2),
  initiatorBoxPk: xpk,
  initiatorSignPk: b64(32),
  initiatorEphPk: xpk,
  responderDeviceId: id,
  responderSignPk: b64(32),
  spkId: int(1),
  otpId: int(1).exactOptional(),
});

/** SPEC §6.1: a handshake with an `initiatorSignPk` key has the suite v2 shape. */
export const isHandshakeV2 = (o: object): boolean =>
  Object.hasOwn(o, "initiatorSignPk");

export const handshakeSchemaFor = (o: object) =>
  isHandshakeV2(o) ? handshakeSchemaV2 : handshakeSchemaV1;

export const adSchemaV1 = z.strictObject({
  conversationId: id,
  senderDeviceId: id,
  suite: z.literal(SUITE_V1),
  v: z.literal(2),
});

export const adSchemaV2 = z.strictObject({
  conversationId: id,
  senderDeviceId: id,
  recipientDeviceId: id,
  suite: z.literal(SUITE_V2),
  v: z.literal(2),
});

export const headerSchema = z.strictObject({
  sid: b64(8),
  dh: xpk,
  pn: int(0, MAX_INT),
  n: int(0, MAX_INT - 1),
});

/** Base64url lengths of B + 16 bytes for each bucket B: a canonical string of one of these decodes to it. */
const CT_LENGTHS = BUCKETS.map((b) => Math.ceil(((b + 16) * 4) / 3));

/** SPEC §7.5 wire check: decoded length is B + 16 for some bucket B, checked on the string first. */
const ciphertext = z
  .string()
  .refine(
    (s) => CT_LENGTHS.includes(s.length) && b64uDecode(s) !== null,
    "ciphertext length",
  );

const messageSchemaOf = <
  S extends string,
  A extends z.ZodType,
  H extends z.ZodType,
>(
  suite: S,
  ad: A,
  handshake: H,
) =>
  z.strictObject({
    v: z.literal(2),
    suite: z.literal(suite),
    header: headerSchema,
    nonce: b64(24),
    ciphertext,
    ad,
    handshake: handshake.exactOptional(),
  });

export const messageSchemaV1 = messageSchemaOf(
  SUITE_V1,
  adSchemaV1,
  handshakeSchemaV1,
);
export const messageSchemaV2 = messageSchemaOf(
  SUITE_V2,
  adSchemaV2,
  handshakeSchemaV2,
);

/** SPEC §4.7 rule 4 for messages: the shape is chosen by `suite`; without a v2 suite it is v1's. */
export const messageSchemaFor = (o: Record<string, unknown>) =>
  o["suite"] === SUITE_V2 ? messageSchemaV2 : messageSchemaV1;

// ── Session state (SPEC §9.1), state ────────────────────────────────────────

export const sessionRecordSchema = z.strictObject({
  sid: b64(8),
  role: z.enum(["initiator", "responder"]),
  founding: z.union([handshakeSchemaV1, handshakeSchemaV2]),
  pending: z.strictObject({ createdAt: stamp }).exactOptional(),
  rk: b64(32),
  dhs: z.strictObject({ pk: xpk, sk: b64(32) }),
  dhr: xpk.exactOptional(),
  cks: b64(32).exactOptional(),
  ckr: b64(32).exactOptional(),
  ns: int(0),
  nr: int(0),
  pn: int(0),
  prevRemoteDh: z.array(xpk).max(64),
  createdAt: stamp,
  lastUsedAt: stamp,
  retiredAt: stamp.exactOptional(),
});

export const stateSchema = z.strictObject({
  v: z.literal(2),
  suite: z.string(),
  conversationId: id,
  selfDeviceId: id,
  peerDeviceId: id,
  selfBoxPk: xpk,
  peerBoxPk: xpk,
  selfSignPk: b64(32).exactOptional(),
  peerSignPk: b64(32).exactOptional(),
  activeSid: b64(8),
  sessions: z.array(sessionRecordSchema).min(1).max(3),
  skipped: z
    .array(
      z.strictObject({
        sid: b64(8),
        dh: xpk,
        keys: z
          .array(z.tuple([int(0), b64(32), stamp]))
          .max(LIMITS.MAX_SKIPPED_KEYS),
      }),
    )
    .max(LIMITS.MAX_SKIPPED_KEYS),
  acceptedHandshakes: z.array(b64(32)).max(32),
  pendingOtpDeletes: z.array(int(1)).max(LIMITS.MAX_PENDING_RECORDS),
  pendingReplayRecords: z
    .array(z.strictObject({ spkId: int(1), hsDigest: b64(32) }))
    .max(LIMITS.MAX_PENDING_RECORDS),
});

export const trackerSchema = z.strictObject({
  v: z.literal(1),
  sightings: z.array(stamp).max(4),
  attempts: int(0),
  lastAt: stamp.exactOptional(),
  window: z.array(stamp).max(3),
  lastRefreshAt: stamp.exactOptional(),
  seenAt: stamp.exactOptional(),
});

// ── Signed device list (SPEC §5.5), wire ────────────────────────────────────

export const deviceListEntrySchema = z.strictObject({
  deviceId: id,
  deviceSignPk: b64(32),
  deviceBoxPk: xpk,
  addedAt: stamp,
  revokedAt: stamp.exactOptional(),
});

export const deviceListSchema = z.strictObject({
  v: z.literal(1),
  accountId: id,
  accountSignPk: b64(32),
  epoch: int(1),
  devices: z.array(deviceListEntrySchema).max(LIMITS.MAX_DEVICES),
  sig: b64(64),
});
