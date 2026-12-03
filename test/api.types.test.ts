// Type-level contract test (SPEC-2.0): imports every public name and pins each signature.
import { describe, expect, expectTypeOf, it } from "vitest";
import * as api from "../src/index.js";
import {
  createE2ee,
  E2EE_ERROR_CODES,
  E2eeError,
  isE2eeError,
  LIMITS,
  SUITE,
  SUITES,
  withSession,
  type AssociatedData,
  type B64u,
  type Bundle,
  type DecryptResult,
  type DeviceIdentity,
  type E2ee,
  type E2eeErrorCode,
  type E2eeOptions,
  type Handshake,
  type Invite,
  type KeyStore,
  type MessageHeader,
  type MessageV3,
  type Prekey,
  type PutSessionOptions,
  type ReportDisclosure,
  type Rng,
  type RngPurpose,
  type SafetyNumber,
  type SessionInfo,
  type SessionState,
  type StoredSession,
  type SuiteId,
  type Timestamp,
  type WithSessionFn,
} from "../src/index.js";

describe("public API shape", () => {
  it("runtime exports are exactly these", () => {
    expect(Object.keys(api).sort()).toEqual([
      "E2EE_ERROR_CODES",
      "E2eeError",
      "LIMITS",
      "SUITE",
      "SUITES",
      "createE2ee",
      "isE2eeError",
      "withSession",
    ]);
  });

  it("constants", () => {
    expectTypeOf<SuiteId>().toEqualTypeOf<"x25519-mlkem1024-chacha20poly1305-sha256-v3">();
    expectTypeOf(SUITE).toEqualTypeOf<SuiteId>();
    expectTypeOf(SUITES).toEqualTypeOf<readonly SuiteId[]>();
    expectTypeOf(LIMITS.MAX_SKIP).toEqualTypeOf<1000>();
    expectTypeOf(LIMITS.SAFETY_NUMBER_VERSION).toEqualTypeOf<2>();
    expectTypeOf(E2EE_ERROR_CODES).toEqualTypeOf<readonly E2eeErrorCode[]>();
  });

  it("errors", () => {
    expectTypeOf<
      ConstructorParameters<typeof E2eeError>[0]
    >().toEqualTypeOf<E2eeErrorCode>();
    expectTypeOf<E2eeError["code"]>().toEqualTypeOf<E2eeErrorCode>();
    expectTypeOf(isE2eeError).guards.toEqualTypeOf<E2eeError>();
  });

  it("factories and options", () => {
    expectTypeOf(createE2ee).toEqualTypeOf<(opts?: E2eeOptions) => E2ee>();
    expectTypeOf(withSession<number>).parameters.toEqualTypeOf<
      [E2ee, KeyStore, string, WithSessionFn<number>]
    >();
    expectTypeOf(withSession<number>).returns.toEqualTypeOf<Promise<number>>();
    expectTypeOf<Rng>().toEqualTypeOf<
      (n: number, purpose?: RngPurpose) => Uint8Array
    >();
    expectTypeOf<RngPurpose>().toEqualTypeOf<
      "health" | "seed" | "ek" | "dhs" | "nonce" | "kem-seed" | "psk" | "encaps"
    >();
  });

  it("structs", () => {
    expectTypeOf<DeviceIdentity>().toEqualTypeOf<{
      v: 3;
      deviceId: string;
      boxPk: B64u;
      boxSk: B64u;
    }>();
    expectTypeOf<Prekey>().toEqualTypeOf<{
      v: 3;
      conversationId: string;
      prekeyId: number;
      pk: B64u;
      sk: B64u;
      kemSeed: B64u;
      psk: B64u;
      createdAt: Timestamp;
    }>();
    expectTypeOf<Bundle["suite"]>().toEqualTypeOf<SuiteId>();
    expectTypeOf<Invite>().toEqualTypeOf<{ commitment: B64u; psk: B64u }>();
    expectTypeOf<keyof Handshake>().toEqualTypeOf<
      | "v"
      | "initiatorBoxPk"
      | "initiatorEphPk"
      | "prekeyId"
      | "kemCt"
      | "pskTag"
    >();
    expectTypeOf<MessageHeader>().toEqualTypeOf<{
      dh: B64u;
      pn: number;
      n: number;
    }>();
    expectTypeOf<AssociatedData>().toEqualTypeOf<{
      conversationId: string;
      senderDeviceId: string;
      recipientDeviceId: string;
    }>();
    expectTypeOf<MessageV3["handshake"]>().toEqualTypeOf<
      Handshake | undefined
    >();
    expectTypeOf<SessionState["v"]>().toEqualTypeOf<3>();
    expectTypeOf<SessionInfo["role"]>().toEqualTypeOf<
      "initiator" | "responder"
    >();
    expectTypeOf<DecryptResult["messageKey"]>().toEqualTypeOf<Uint8Array>();
    expectTypeOf<SafetyNumber["qrPayload"]>().toEqualTypeOf<Uint8Array>();
    expectTypeOf<ReportDisclosure["v"]>().toEqualTypeOf<3>();
  });

  it("E2ee methods", () => {
    expectTypeOf<keyof E2ee>().toEqualTypeOf<
      | "generateIdentity"
      | "generatePrekey"
      | "buildBundle"
      | "parseBundle"
      | "createInvite"
      | "verifyBundle"
      | "canonicalJson"
      | "initiateSession"
      | "acceptSession"
      | "encrypt"
      | "decrypt"
      | "inspectSession"
      | "parseMessage"
      | "safetyNumber"
      | "verifySafetyNumberPayload"
      | "buildReportDisclosure"
      | "verifyReportDisclosureItem"
      | "parseState"
      | "serializeState"
    >();
    expectTypeOf<E2ee["generatePrekey"]>().parameters.toEqualTypeOf<
      [{ conversationId: string; prekeyId: number }]
    >();
    expectTypeOf<
      Parameters<E2ee["acceptSession"]>[0]["lookupPrekey"]
    >().toEqualTypeOf<(prekeyId: number) => Prekey | null | undefined>();
    expectTypeOf<E2ee["decrypt"]>().returns.toEqualTypeOf<DecryptResult>();
    expectTypeOf<E2ee["safetyNumber"]>().returns.toEqualTypeOf<SafetyNumber>();
  });

  it("storage", () => {
    expectTypeOf<StoredSession>().toEqualTypeOf<{
      serialized: string;
      version: number;
    }>();
    expectTypeOf<PutSessionOptions>().toEqualTypeOf<{
      deletePrekeyIds?: number[];
    }>();
    expectTypeOf<keyof KeyStore>().toEqualTypeOf<
      | "getSession"
      | "putSession"
      | "deleteSession"
      | "getPrekey"
      | "deletePrekey"
      | "withLock"
    >();
    expectTypeOf<WithSessionFn<number>>().toEqualTypeOf<
      (
        state: SessionState | null,
      ) => Promise<{ state: SessionState | null; result: number }>
    >();
  });
});
