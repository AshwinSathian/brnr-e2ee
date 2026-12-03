// createE2ee (v3): binds the injected RNG and clock to the protocol functions.
import { createCtx } from "../context.js";
import { canonicalJson } from "../jcs.js";
import * as invite from "./invite.js";
import * as fingerprint from "./fingerprint.js";
import * as keys from "./keys.js";
import * as report from "./report.js";
import * as session from "./session.js";
import * as state from "./state.js";
import * as x3dh from "./x3dh.js";
import type { E2ee, E2eeOptions } from "./types.js";

export function createE2ee(opts?: E2eeOptions): E2ee {
  const ctx = createCtx(opts);
  return {
    generateIdentity: (deviceId) => keys.generateIdentity(ctx, deviceId),
    generatePrekey: (params) => keys.generatePrekey(ctx, params),
    buildBundle: keys.buildBundle,
    parseBundle: keys.parseBundle,
    createInvite: invite.createInvite,
    verifyBundle: invite.verifyBundle,
    canonicalJson,
    initiateSession: (params) => x3dh.initiateSession(ctx, params),
    acceptSession: (params) => x3dh.acceptSession(ctx, params),
    encrypt: (params) => session.encrypt(ctx, params),
    decrypt: (params) => session.decrypt(ctx, params),
    inspectSession: (s) => state.inspect(s, ctx.clock()),
    parseMessage: x3dh.parseMessage,
    safetyNumber: fingerprint.safetyNumber,
    verifySafetyNumberPayload: fingerprint.verifySafetyNumberPayload,
    buildReportDisclosure: report.buildReportDisclosure,
    verifyReportDisclosureItem: report.verifyReportDisclosureItem,
    parseState: state.parseState,
    serializeState: state.serializeState,
  };
}
