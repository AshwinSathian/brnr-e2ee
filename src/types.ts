// Public v3 types (SPEC-2.0 §5). B64u strings are base64url without padding.
import type { SuiteId } from "./constants.js";

export type B64u = string;

/** What each RNG draw is for (SPEC-2.0 §13); test RNGs check it. */
export type RngPurpose =
  "health" | "seed" | "ek" | "dhs" | "nonce" | "kem-seed" | "psk" | "encaps";

export interface Rng {
  (n: number, purpose?: RngPurpose): Uint8Array;
}

export interface E2eeOptions {
  rng?: Rng;
  now?: () => Date;
  /**
   * Accept a test RNG from `brnr-e2ee/testing` (deterministic, never secret). Without it,
   * createE2ee refuses one with E2EE_RNG_UNAVAILABLE (SPEC 1.x §15). Tests and vector generation only.
   */
  dangerouslyAllowTestRng?: boolean;
}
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
  /** The one conversation this prekey may found (SPEC-2.0 §5.1). */
  conversationId: string;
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

/** The founding handshake (SPEC-2.0 §6.1). */
export interface Handshake {
  v: 3;
  initiatorBoxPk: B64u;
  initiatorEphPk: B64u;
  prekeyId: number;
  kemCt: B64u;
  pskTag: B64u;
}

export interface MessageHeader {
  dh: B64u;
  pn: number;
  n: number;
}

export interface AssociatedData {
  conversationId: string;
  senderDeviceId: string;
  recipientDeviceId: string;
}

/** A message on the wire (SPEC-2.0 §7.3). */
export interface MessageV3 {
  v: 3;
  suite: SuiteId;
  header: MessageHeader;
  nonce: B64u;
  ciphertext: B64u;
  ad: AssociatedData;
  handshake?: Handshake;
}

/** SPEC-2.0 §9.4: what the app may read from a state. No key material. */
export interface SessionInfo {
  suite: SuiteId;
  role: "initiator" | "responder";
  conversationId: string;
  selfDeviceId: string;
  peerDeviceId: string;
  pending: { createdAt: Timestamp } | null;
  pendingPrekeyDelete: number | null;
  createdAt: Timestamp;
}

export interface DecryptResult {
  state: SessionState;
  plaintext: Uint8Array;
  /** mk' (§7.3), the key the message was opened with. */
  messageKey: Uint8Array;
}

/** Opaque session state (SPEC-2.0 §9). Persist only through serializeState. */
export type SessionState = { readonly v: 3; readonly [k: string]: unknown };

export interface E2ee {
  generateIdentity(deviceId: string): DeviceIdentity;
  generatePrekey(params: { conversationId: string; prekeyId: number }): Prekey;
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
  initiateSession(params: {
    conversationId: string;
    self: DeviceIdentity;
    peerBundle: Bundle;
    commitment: B64u;
    psk: B64u;
  }): SessionState;
  acceptSession(params: {
    conversationId: string;
    self: DeviceIdentity;
    message: MessageV3;
    lookupPrekey: (prekeyId: number) => Prekey | null | undefined;
  }): SessionState;
  encrypt(params: {
    state: SessionState;
    plaintext: Uint8Array;
    ad: AssociatedData;
  }): { state: SessionState; message: MessageV3 };
  decrypt(params: {
    state: SessionState;
    message: MessageV3;
    expectedAd: AssociatedData;
  }): DecryptResult;
  inspectSession(state: SessionState): SessionInfo;
  parseMessage(raw: unknown): MessageV3;
  safetyNumber(state: SessionState): SafetyNumber;
  verifySafetyNumberPayload(local: SafetyNumber, scanned: Uint8Array): boolean;
  buildReportDisclosure(
    items: Array<{
      envelopeId: string;
      message: MessageV3;
      messageKey: Uint8Array;
      plaintext: Uint8Array;
    }>,
  ): ReportDisclosure;
  verifyReportDisclosureItem(item: ReportDisclosure["items"][number]): boolean;
  parseState(text: string): SessionState;
  serializeState(state: SessionState): string;
}

// ── Safety numbers and reports (SPEC-2.0 §11, §12) ──────────────────────────

export interface SafetyNumber {
  digits: string;
  groups: string[];
  /** u16be(2) ‖ localFp32 ‖ remoteFp32: directional, not sorted. */
  qrPayload: Uint8Array;
}

export interface ReportDisclosure {
  v: 3;
  items: Array<{
    envelopeId: string;
    message: MessageV3;
    messageKey: B64u;
    plaintext: string;
  }>;
}

// ── Storage (SPEC-2.0 §10) ──────────────────────────────────────────────────

export interface StoredSession {
  serialized: string;
  version: number;
}

export interface PutSessionOptions {
  /** Prekeys consumed by this session. A transactional store deletes them in the same transaction. */
  deletePrekeyIds?: number[];
}

export interface KeyStore {
  getSession(conversationId: string): Promise<StoredSession | null>;
  /** Throws on a version mismatch; returns the new version. Without transactions, writes the session first. */
  putSession(
    conversationId: string,
    serialized: string,
    expectedVersion: number | null,
    opts?: PutSessionOptions,
  ): Promise<number>;
  deleteSession(conversationId: string, expectedVersion: number): Promise<void>;
  getPrekey(prekeyId: number): Promise<Prekey | undefined>;
  /** Idempotent. */
  deletePrekey(prekeyId: number): Promise<void>;
  withLock<T>(conversationId: string, fn: () => Promise<T>): Promise<T>;
}

export type WithSessionFn<T> = (
  state: SessionState | null,
) => Promise<{ state: SessionState | null; result: T }>;
