// Public v3 types (SPEC-2.0 §5). B64u strings are base64url without padding.
export type { E2eeOptions, Rng, RngPurpose } from "../types.js";
import type { SuiteId } from "./constants.js";

export type B64u = string;
/** ISO 8601 UTC with milliseconds, SPEC 1.x §4.5. */
export type Timestamp = string;

/** X25519 device identity (SPEC-2.0 §5.1). Secret. */
export interface DeviceIdentity {
  v: 3;
  deviceId: string;
  boxPk: B64u;
  boxSk: B64u;
}

/** A per-conversation prekey (SPEC-2.0 §5.1). Secret; holds the ML-KEM seed, never the expanded key. */
export interface Prekey {
  v: 3;
  prekeyId: number;
  pk: B64u;
  sk: B64u;
  kemSeed: B64u;
  psk: B64u;
  createdAt: Timestamp;
}

/** The responder's published bundle (SPEC-2.0 §5.2). Authenticated only by an invite commitment. */
export interface Bundle {
  v: 3;
  suite: SuiteId;
  deviceId: string;
  boxPk: B64u;
  prekeyId: number;
  prekeyPk: B64u;
  kemEk: B64u;
}

/** What the responder hands the initiator outside the server (SPEC-2.0 §5.3). A bearer secret. */
export interface Invite {
  commitment: B64u;
  psk: B64u;
}

export interface E2ee {
  generateIdentity(deviceId: string): DeviceIdentity;
  generatePrekey(prekeyId: number): Prekey;
  buildBundle(params: { device: DeviceIdentity; prekey: Prekey }): Bundle;
  parseBundle(raw: unknown): Bundle;
  createInvite(params: {
    conversationId: string;
    bundle: Bundle;
    prekey: Prekey;
  }): Invite;
  verifyBundle(params: {
    conversationId: string;
    bundle: unknown;
    commitment: string;
  }): boolean;
  canonicalJson(value: unknown): string;
}
