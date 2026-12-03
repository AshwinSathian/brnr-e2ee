// C8: E2EE_ERROR_CODES is exactly the §14 table of the spec, and the codes 2.0 deleted are gone.
// The table is read from the spec itself, so the code list and the spec can't drift apart.
import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { E2EE_ERROR_CODES, isE2eeError } from "../src/index.js";

const specPath = ["../SPEC-2.0.md", "../SPEC.md"]
  .map((p) => new URL(p, import.meta.url))
  .find((u) => existsSync(u))!;
const spec = readFileSync(specPath, "utf8");
const section = spec.slice(
  spec.indexOf("## 14. Errors"),
  spec.indexOf("## 15. "),
);
const tableCodes = [...section.matchAll(/^\| `(E2EE_[A-Z_]+)` +\|/gm)].map(
  (m) => m[1]!,
);
const deleted = [...section.matchAll(/`(E2EE_[A-Z_]+)`/g)]
  .map((m) => m[1]!)
  .filter((c) => !tableCodes.includes(c));

describe("error codes (SPEC §14)", () => {
  it("the spec table has 16 distinct codes", () => {
    expect(new Set(tableCodes).size).toBe(16);
    expect(tableCodes).toHaveLength(16);
  });

  it("E2EE_ERROR_CODES is exactly the table, in order, and frozen", () => {
    expect([...E2EE_ERROR_CODES]).toEqual(tableCodes);
    expect(Object.isFrozen(E2EE_ERROR_CODES)).toBe(true);
  });

  it("the five deleted codes are listed and recognised nowhere", () => {
    expect(deleted.sort()).toEqual([
      "E2EE_BUNDLE_SIGNATURE_INVALID",
      "E2EE_DEVICE_LIST_INVALID",
      "E2EE_OTP_UNKNOWN",
      "E2EE_SESSION_CONFLICT",
      "E2EE_SPK_UNKNOWN",
    ]);
    for (const code of deleted) {
      expect(E2EE_ERROR_CODES).not.toContain(code);
      expect(isE2eeError({ name: "E2eeError", code })).toBe(false);
    }
  });
});
