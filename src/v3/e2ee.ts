// createE2ee (v3): binds the injected RNG and clock to the protocol functions.
import { createCtx } from "../context.js";
import { canonicalJson } from "../jcs.js";
import * as invite from "./invite.js";
import * as keys from "./keys.js";
import type { E2ee, E2eeOptions } from "./types.js";

export function createE2ee(opts?: E2eeOptions): E2ee {
  const ctx = createCtx(opts);
  return {
    generateIdentity: (deviceId) => keys.generateIdentity(ctx, deviceId),
    generatePrekey: (prekeyId) => keys.generatePrekey(ctx, prekeyId),
    buildBundle: keys.buildBundle,
    parseBundle: keys.parseBundle,
    createInvite: invite.createInvite,
    verifyBundle: invite.verifyBundle,
    canonicalJson,
  };
}
