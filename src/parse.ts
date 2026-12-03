// Strict parsing (SPEC §4.7, §4.8) and the zod building blocks shared by every struct version.
import { z } from "zod";
import {
  b64uDecode,
  decodeX25519Pk,
  isIntIn,
  isOpaqueId,
  isTimestamp,
  MAX_INT,
} from "./codec.js";
import { E2eeError, fail } from "./errors.js";

export type Kind = "wire" | "state";

export const invalidCode = (kind: Kind) =>
  kind === "state" ? "E2EE_INVALID_STATE" : "E2EE_INVALID_INPUT";

export const b64 = (len: number) =>
  z.string().refine((s) => b64uDecode(s, len) !== null, `base64url(${len})`);
/** An X25519 public key: base64url of 32 bytes, canonical (SPEC §4.2). */
export const xpk = z
  .string()
  .refine((s) => decodeX25519Pk(s) !== null, "X25519 public key");
export const id = z.string().refine(isOpaqueId, "opaque id");
export const stamp = z.string().refine(isTimestamp, "timestamp");
export const int = (lo: number, hi: number = MAX_INT) =>
  z.number().refine((x) => isIntIn(x, lo, hi), `integer in [${lo}, ${hi}]`);

/** SPEC §4.8: the prototype is Object.prototype or null (a throwing Proxy trap is caught by parseStrict). */
export function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** Rule 0 for nested structs: every object inside `v` is plain. Run after the schema, so depth and sizes are bounded. */
function plainDeep(v: unknown): boolean {
  if (Array.isArray(v)) return v.every(plainDeep);
  if (typeof v !== "object" || v === null) return true;
  return isPlainObject(v) && Object.values(v).every(plainDeep);
}

interface ParseRules {
  v: number;
  /** Nested structs whose `v` is checked by rule 2, in depth-first key order. */
  nested?: (o: Record<string, unknown>) => Array<[unknown, number]>;
  /** Suite fields checked by rule 3, and the suite ids that pass it. */
  suites?: {
    of: (o: Record<string, unknown>) => unknown[];
    known: readonly unknown[];
  };
  /** Size caps checked after rule 3 and before the schema walks the input (SPEC §4.7). */
  pre?: (o: Record<string, unknown>) => void;
}

/** A schema, or a choice of schema made from the input after rule 3 (suite-specific shapes, SPEC §6.1). */
type SchemaFor<T> =
  z.ZodType<T> | ((o: Record<string, unknown>) => z.ZodType<T>);

/** SPEC §4.7 rules 0-4, first failure wins. */
export function parseStrict<T>(
  schema: SchemaFor<T>,
  input: unknown,
  kind: Kind,
  rules: ParseRules,
): T {
  try {
    return parseRules(schema, input, kind, rules);
  } catch (e) {
    if (e instanceof E2eeError) throw e;
    // A getter or Proxy on caller input threw while being read (SPEC §4.8).
    return fail(invalidCode(kind), "input could not be read");
  }
}

function parseRules<T>(
  schemaFor: SchemaFor<T>,
  input: unknown,
  kind: Kind,
  rules: ParseRules,
): T {
  if (!isPlainObject(input)) fail(invalidCode(kind), "not an object");
  if (input["v"] !== rules.v)
    fail("E2EE_UNSUPPORTED_VERSION", "unsupported version");
  for (const [nested, v] of rules.nested?.(input) ?? [])
    if (isPlainObject(nested) && nested["v"] !== v)
      fail("E2EE_UNSUPPORTED_VERSION", "unsupported nested version");
  for (const s of rules.suites?.of(input) ?? [])
    if (s !== undefined && !rules.suites?.known.includes(s))
      fail("E2EE_UNSUPPORTED_SUITE", "unsupported suite");
  rules.pre?.(input);
  const schema = typeof schemaFor === "function" ? schemaFor(input) : schemaFor;
  const r = schema.safeParse(input);
  if (!r.success) {
    const path = (r.error.issues[0] as z.core.$ZodIssue).path.join(".");
    fail(
      invalidCode(kind),
      `invalid ${kind} struct at "${path}"`,
      kind === "wire" ? { path } : undefined,
    );
  }
  // zod reads nested fields through the prototype chain, so check them here (SPEC §4.8).
  if (!plainDeep(input))
    fail(invalidCode(kind), "nested struct is not a plain object");
  return r.data;
}

/** safeParse of caller input; a getter or Proxy trap that throws counts as a failed parse (SPEC §4.8). */
export function tryParse<T>(schema: z.ZodType<T>, x: unknown): T | undefined {
  try {
    const r = schema.safeParse(x);
    return r.success ? r.data : undefined;
  } catch {
    return undefined;
  }
}

/** Copies the named fields of a caller's parameter object; a throwing getter → E2EE_INVALID_INPUT (SPEC §4.8). */
export function readParams<K extends string>(
  params: unknown,
  keys: readonly K[],
): Partial<Record<K, unknown>> {
  const out: Partial<Record<K, unknown>> = {};
  try {
    if (typeof params !== "object" || params === null) return out;
    for (const k of keys) out[k] = (params as Record<K, unknown>)[k];
  } catch {
    fail("E2EE_INVALID_INPUT", "parameters could not be read");
  }
  return out;
}

/** Accepts a parsed object or its JSON text (SPEC §4.7, "String input"). */
export function fromJsonText(
  raw: unknown,
  code: "E2EE_INVALID_INPUT" | "E2EE_INVALID_STATE",
): unknown {
  if (typeof raw !== "string") return raw;
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return fail(code, "invalid JSON");
  }
}
