// v3 structs (SPEC-2.0 §5), strict schemas over the shared parse rules.
import { z } from "zod";
import { b64, id, int, stamp, xpk } from "../parse.js";
import { LEN, SUITE } from "./constants.js";

export const identitySchema = z.strictObject({
  v: z.literal(3),
  deviceId: id,
  boxPk: xpk,
  boxSk: b64(LEN.key),
});

export const prekeySchema = z.strictObject({
  v: z.literal(3),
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
