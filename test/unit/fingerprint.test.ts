// SPEC-2.0 §11 keeps the 1.x chain. Test values from libsignal rust/protocol/src/fingerprint.rs tests (commit
// b2a5c30f3245c1bcad04b27b1e752a38321c793d, fetched 2026-10-22). Values only; no code copied.
import { describe, expect, it } from "vitest";
import { digits30, fingerprintChain } from "../../src/testing.js";
import { hex, toHex } from "../helpers.js";

const ALICE = hex(
  "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
);
const BOB = hex(
  "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
);
const DISPLAYABLE =
  "300354477692869396892869876765458257569162576843440918079131";
const ALICE_FP =
  "1e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df";
const BOB_FP =
  "d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d";

describe("fingerprint core (D11)", () => {
  it("reproduces libsignal's published values", () => {
    const a = fingerprintChain(ALICE, "+14152222222").slice(0, 32);
    const b = fingerprintChain(BOB, "+14153333333").slice(0, 32);
    expect(toHex(a)).toBe(ALICE_FP);
    expect(toHex(b)).toBe(BOB_FP);
    const [x, y] = [digits30(a), digits30(b)];
    expect(x < y ? x + y : y + x).toBe(DISPLAYABLE);
  });
});
