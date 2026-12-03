// Report disclosure (SPEC-2.0 §12: SPEC 1.x §14 with MessageV3).
import {
  b64uDecode,
  b64uEncode,
  copyBytes,
  isOpaqueId,
  utf8DecodeStrict,
  utf8Encode,
} from "../codec.js";
import { E2eeError, fail } from "../errors.js";
import { readParams } from "../parse.js";
import { chachaOpen, ctEqual } from "../primitives.js";
import { aadOf, unpad } from "./ratchet.js";
import type { ReportDisclosure } from "./types.js";
import { parseMessage } from "./x3dh.js";

export function buildReportDisclosure(items: unknown): ReportDisclosure {
  let list: unknown[] = [];
  try {
    if (Array.isArray(items)) list = Array.from(items as unknown[]);
  } catch {
    // A Proxy that throws while being read counts as no items (SPEC 1.x §4.8).
  }
  if (list.length < 1)
    return fail("E2EE_INVALID_INPUT", "at least one item is required");
  return {
    v: 3,
    items: list.map((x) => {
      const p = readParams(x, [
        "envelopeId",
        "message",
        "messageKey",
        "plaintext",
      ] as const);
      if (!isOpaqueId(p.envelopeId))
        fail("E2EE_INVALID_INPUT", "invalid envelopeId");
      const message = parseMessage(p.message);
      const key = copyBytes(p.messageKey);
      if (key === null || key.length !== 32)
        return fail("E2EE_INVALID_INPUT", "messageKey must be 32 bytes");
      const bytes = copyBytes(p.plaintext);
      const plaintext = bytes === null ? null : utf8DecodeStrict(bytes);
      if (plaintext === null)
        return fail("E2EE_INVALID_INPUT", "plaintext is not strict UTF-8");
      return {
        envelopeId: p.envelopeId,
        message,
        messageKey: b64uEncode(key),
        plaintext,
      };
    }),
  };
}

/** Never throws on any input. Opens the message with messageKey and compares the plaintext in constant time. */
export function verifyReportDisclosureItem(item: unknown): boolean {
  try {
    const p = readParams(item, [
      "envelopeId",
      "message",
      "messageKey",
      "plaintext",
    ] as const);
    if (!isOpaqueId(p.envelopeId) || typeof p.plaintext !== "string")
      return false;
    const expected = utf8Encode(p.plaintext);
    const key = b64uDecode(p.messageKey, 32);
    if (expected === null || key === null) return false;
    const m = parseMessage(p.message);
    const padded = chachaOpen(
      key,
      b64uDecode(m.nonce) as Uint8Array,
      b64uDecode(m.ciphertext) as Uint8Array,
      aadOf(m),
    );
    if (padded === null) return false;
    return ctEqual(unpad(padded), expected);
  } catch (e) {
    // Hostile arguments surface as E2eeError (readParams, parseMessage); anything else is a library bug.
    if (e instanceof E2eeError) return false;
    throw e;
  }
}
