// Identities, prekeys and bundles (SPEC-2.0 §5.1, §5.2).
import {
  b64uDecode,
  b64uEncode,
  isIntIn,
  isOpaqueId,
  MAX_INT,
} from "../codec.js";
import { checkDistinct, type Ctx } from "../context.js";
import { fail } from "../errors.js";
import { fromJsonText, parseStrict, readParams } from "../parse.js";
import { kemEkValid, kemKeygen, x25519PublicKey } from "../primitives.js";
import { LIMITS, SUITE, SUITES } from "./constants.js";
import { bundleSchema, identitySchema, prekeySchema } from "./schemas.js";
import type { Bundle, DeviceIdentity, Prekey } from "./types.js";

/** Decode a field that a schema already validated. */
export const raw = (s: string): Uint8Array => b64uDecode(s) as Uint8Array;

export const parseIdentity = (x: unknown): DeviceIdentity =>
  parseStrict(identitySchema, x, "state", { v: 3 });

export const parsePrekey = (x: unknown): Prekey =>
  parseStrict(prekeySchema, x, "state", { v: 3 });

/** SPEC-2.0 §5.2: strict parse, then the FIPS 203 §7.2 check on kemEk → E2EE_INVALID_KEY. */
/**
 * Wire JSON text, refused before JSON.parse when longer than MAX_WIRE_BYTES. A string's UTF-16 length
 * never exceeds its UTF-8 byte length, so this never refuses text that fits.
 */
export function fromWireText(x: unknown): unknown {
  if (typeof x === "string" && x.length > LIMITS.MAX_WIRE_BYTES)
    fail("E2EE_INVALID_INPUT", "wire text over MAX_WIRE_BYTES");
  return fromJsonText(x, "E2EE_INVALID_INPUT");
}

export function parseBundle(x: unknown): Bundle {
  const b = parseStrict(bundleSchema, fromWireText(x), "wire", {
    v: 3,
    suites: { of: (o) => [o["suite"]], known: SUITES },
  });
  if (!kemEkValid(raw(b.kemEk)))
    fail("E2EE_INVALID_KEY", "kemEk fails the encapsulation-key check");
  return b;
}

export function generateIdentity(ctx: Ctx, deviceId: string): DeviceIdentity {
  if (!isOpaqueId(deviceId)) fail("E2EE_INVALID_INPUT", "invalid deviceId");
  const seed = ctx.draw(32, "seed");
  return {
    v: 3,
    deviceId,
    boxPk: b64uEncode(x25519PublicKey(seed)),
    boxSk: b64uEncode(seed),
  };
}

/** SPEC-2.0 §5.1 and §13: draws seed 32, kem-seed 64, psk 32. */
export function generatePrekey(ctx: Ctx, params: unknown): Prekey {
  const now = ctx.clock();
  const { conversationId, prekeyId } = readParams(params, [
    "conversationId",
    "prekeyId",
  ] as const);
  if (!isOpaqueId(conversationId))
    fail("E2EE_INVALID_INPUT", "invalid conversationId");
  if (!isIntIn(prekeyId, 1, MAX_INT))
    fail("E2EE_INVALID_INPUT", "invalid prekeyId");
  const seed = ctx.draw(32, "seed");
  const kemSeed = ctx.draw(64, "kem-seed");
  const psk = ctx.draw(32, "psk");
  checkDistinct(seed, psk);
  checkDistinct(kemSeed.subarray(0, 32), kemSeed.subarray(32));
  return {
    v: 3,
    conversationId,
    prekeyId,
    pk: b64uEncode(x25519PublicKey(seed)),
    sk: b64uEncode(seed),
    kemSeed: b64uEncode(kemSeed),
    psk: b64uEncode(psk),
    createdAt: now.iso,
  };
}

/** The bundle's ML-KEM key, recomputed from the prekey's seed (one keygen). */
export const prekeyKemEk = (prekey: Prekey): Uint8Array =>
  kemKeygen(raw(prekey.kemSeed)).ek;

export function buildBundle(params: unknown): Bundle {
  const p = readParams(params, ["device", "prekey"] as const);
  const device = parseIdentity(p.device);
  const prekey = parsePrekey(p.prekey);
  return {
    v: 3,
    suite: SUITE,
    deviceId: device.deviceId,
    boxPk: device.boxPk,
    prekeyId: prekey.prekeyId,
    prekeyPk: prekey.pk,
    kemEk: b64uEncode(prekeyKemEk(prekey)),
  };
}
