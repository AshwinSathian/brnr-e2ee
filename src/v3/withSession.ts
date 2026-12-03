// withSession (SPEC-2.0 §10): lock, load, flush a crash leftover, run fn, persist, delete the prekey.
import { isOpaqueId } from "../codec.js";
import { fail } from "../errors.js";
import type { E2ee, KeyStore, SessionState, WithSessionFn } from "./types.js";

interface Fields {
  conversationId: string;
  peerDeviceId: string;
  pendingPrekeyDelete?: number;
}
const fields = (s: SessionState): Fields => s as unknown as Fields;

const STORE_METHODS = [
  "getSession",
  "putSession",
  "deleteSession",
  "getPrekey",
  "deletePrekey",
  "withLock",
] as const;

export async function withSession<T>(
  e2ee: E2ee,
  store: KeyStore,
  conversationId: string,
  fn: WithSessionFn<T>,
): Promise<T> {
  if (!isOpaqueId(conversationId))
    fail("E2EE_INVALID_INPUT", "invalid conversationId");
  if (typeof fn !== "function")
    fail("E2EE_INVALID_INPUT", "fn is not a function");
  for (const k of STORE_METHODS)
    if (
      typeof (store as unknown as Record<string, unknown> | null)?.[k] !==
      "function"
    )
      fail("E2EE_INVALID_INPUT", `store.${k} is not a function`);
  return store.withLock(conversationId, async () => {
    // 1.
    const loaded = await store.getSession(conversationId);
    const version = loaded?.version ?? null;
    let state = loaded ? e2ee.parseState(loaded.serialized) : null;
    // 2. Flush a prekey deletion left by an earlier crash, then continue without the field.
    let flushed = false;
    const leftover = state ? fields(state).pendingPrekeyDelete : undefined;
    if (state !== null && leftover !== undefined) {
      await store.deletePrekey(leftover);
      const { pendingPrekeyDelete: _done, ...rest } = fields(state);
      state = rest as unknown as SessionState;
      flushed = true;
    }
    // 3.
    const out: unknown = await fn(state);
    const proto =
      typeof out === "object" && out !== null
        ? (Object.getPrototypeOf(out) as unknown)
        : undefined;
    // A plain object only (SPEC 1.x §4.8): prototype Object.prototype or null.
    if (proto !== Object.prototype && proto !== null)
      return fail("E2EE_INVALID_INPUT", "fn must return { state, result }");
    const o = out as { state?: SessionState | null; result: T };
    // 4. A candidate fails serializeState here, so its prekey keys never reach storage.
    const raw = o.state ?? (flushed ? state : null);
    if (raw !== null) {
      const serialized = e2ee.serializeState(raw);
      // Everything below reads the validated copy, never the caller's object again.
      const S = fields(e2ee.parseState(serialized));
      const loadedPeer = state ? fields(state).peerDeviceId : S.peerDeviceId;
      if (S.conversationId !== conversationId || S.peerDeviceId !== loadedPeer)
        fail(
          "E2EE_INVALID_INPUT",
          "fn returned a state for another conversation or peer",
        );
      const ids =
        S.pendingPrekeyDelete === undefined ? [] : [S.pendingPrekeyDelete];
      await store.putSession(conversationId, serialized, version, {
        deletePrekeyIds: ids,
      });
      // The session is durable: now the prekey can go. The stored copy keeps the field until the next call.
      for (const id of ids) await store.deletePrekey(id);
    }
    // 5.
    return o.result;
  });
}
