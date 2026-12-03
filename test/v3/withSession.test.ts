// SPEC-2.0 §10: withSession. The prekey is deleted only after the session that consumed it is durable,
// and a crash between the two is flushed by the next call.
import { describe, expect, it } from "vitest";
import { withSession } from "../../src/v3/withSession.js";
import type {
  KeyStore,
  MessageV3,
  SessionState,
  WithSessionFn,
} from "../../src/v3/types.js";
import { adOf, CONV, found, party, send } from "./helpers.js";
import { Crash, MemStore } from "./store.js";

const utf8 = (s: string) => new TextEncoder().encode(s);
type S = { pendingPrekeyDelete?: number; peerDeviceId: string };
const view = (s: SessionState | null) => s as unknown as S;

/** A founding message from A, and B with its prekey in a store. */
function setup(transactional = true) {
  const a = party("ws-a");
  const b = party("ws-b");
  found(a, b);
  const store = new MemStore(transactional);
  store.prekeys.set(1, b.prekeys.get(1)!);
  const m = send(a, b, "hello");
  return { a, b, store, m };
}

/** B's receive flow (§8, §10): accept when there is no state, then decrypt. */
const receiveFn =
  ({ a, b, store, m }: ReturnType<typeof setup>, msg: MessageV3 = m) =>
  async (state: SessionState | null) => {
    // §6.4: the caller pre-loads the prekey and passes a synchronous lookup.
    const prekey = state
      ? undefined
      : await store.getPrekey(msg.handshake!.prekeyId);
    const st =
      state ??
      b.e.acceptSession({
        conversationId: CONV,
        self: b.device,
        message: msg,
        lookupPrekey: () => prekey,
      });
    const r = b.e.decrypt({ state: st, message: msg, expectedAd: adOf(a, b) });
    return { state: r.state, result: new TextDecoder().decode(r.plaintext) };
  };

const stored = (store: MemStore) =>
  view(JSON.parse(store.sessions.get(CONV)!.serialized) as never);

describe("withSession (§10)", () => {
  it("accept: persists the session, then deletes the prekey; the stored copy keeps the field as a backup", async () => {
    const w = setup();
    const { b, store } = w;
    expect(await withSession(b.e, store, CONV, receiveFn(w))).toBe("hello");
    expect(store.log).toEqual([
      "put conv-1 v1",
      "deletePrekey 1",
      "deletePrekey 1",
    ]);
    expect(store.prekeys.has(1)).toBe(false);
    expect(stored(store).pendingPrekeyDelete).toBe(1);
    // The next call flushes (idempotently) and persists the cleared copy, even if fn changes nothing.
    let seen: SessionState | null = null;
    await withSession(b.e, store, CONV, async (s) => {
      seen = s;
      return { state: null, result: 0 };
    });
    expect(view(seen).pendingPrekeyDelete).toBeUndefined();
    expect(stored(store).pendingPrekeyDelete).toBeUndefined();
    expect(store.log.slice(3)).toEqual(["deletePrekey 1", "put conv-1 v2"]);
    // And then nothing more to flush: a no-op call writes nothing.
    await withSession(b.e, store, CONV, async () => ({
      state: null,
      result: 0,
    }));
    expect(store.log).toHaveLength(5);
  });

  it("non-transactional crash after the session write: the prekey survives, and the next call deletes it", async () => {
    const w = setup(false);
    const { b, store } = w;
    store.crashAt = "put:after-session";
    await expect(
      withSession(b.e, store, CONV, receiveFn(w)),
    ).rejects.toBeInstanceOf(Crash);
    expect(store.prekeys.has(1)).toBe(true);
    expect(stored(store).pendingPrekeyDelete).toBe(1);
    await withSession(b.e, store, CONV, async () => ({
      state: null,
      result: 0,
    }));
    expect(store.prekeys.has(1)).toBe(false);
    expect(stored(store).pendingPrekeyDelete).toBeUndefined();
  });

  it("crash before withSession's own deletePrekey: putSession already deleted it; the next call persists the cleared field", async () => {
    const w = setup(false);
    const { b, store } = w;
    store.crashAt = "deletePrekey:before";
    await expect(
      withSession(b.e, store, CONV, receiveFn(w)),
    ).rejects.toBeInstanceOf(Crash);
    expect(store.prekeys.has(1)).toBe(false); // deletePrekeyIds, inside putSession
    expect(stored(store).pendingPrekeyDelete).toBe(1);
    await withSession(b.e, store, CONV, async () => ({
      state: null,
      result: 0,
    }));
    expect(stored(store).pendingPrekeyDelete).toBeUndefined();
    expect(store.log.slice(-2)).toEqual(["deletePrekey 1", "put conv-1 v2"]);
  });

  it("a crash before the session is written keeps the prekey, so the founding message can be accepted again", async () => {
    const w = setup();
    const { b, store } = w;
    store.crashAt = "put:before";
    await expect(
      withSession(b.e, store, CONV, receiveFn(w)),
    ).rejects.toBeInstanceOf(Crash);
    expect(store.sessions.has(CONV)).toBe(false);
    expect(store.prekeys.has(1)).toBe(true);
    expect(await withSession(b.e, store, CONV, receiveFn(w))).toBe("hello");
  });

  it("an error thrown by fn persists nothing and propagates unchanged", async () => {
    const { b, store } = setup();
    const boom = new Error("boom");
    await expect(
      withSession(b.e, store, CONV, async () => {
        throw boom;
      }),
    ).rejects.toBe(boom);
    expect(store.log).toEqual([]);
  });

  it("an error from putSession propagates unchanged, and no prekey is deleted", async () => {
    const w = setup();
    const { b, store } = w;
    const err = new Error("version mismatch");
    const failing = {
      ...bind(store),
      putSession: async () => {
        throw err;
      },
    };
    await expect(withSession(b.e, failing, CONV, receiveFn(w))).rejects.toBe(
      err,
    );
    expect(store.prekeys.has(1)).toBe(true);
    expect(store.log).toEqual([]);
  });

  it("fn's result must be a plain object; its state must belong to this conversation and peer", async () => {
    const { a, b, store } = setup();
    await expectCodeAsync(
      withSession(b.e, store, CONV, (async () => new Map()) as never),
      "E2EE_INVALID_INPUT",
    );
    // A's state for conv-1, saved under another conversation id.
    await expectCodeAsync(
      withSession(a.e, store, "conv-2", async () => ({
        state: a.state,
        result: 0,
      })),
      "E2EE_INVALID_INPUT",
    );
    // A state with another peer replacing a stored one.
    const s1 = new MemStore();
    await withSession(a.e, s1, CONV, async () => ({
      state: a.state,
      result: 0,
    }));
    const c = party("ws-c");
    const b2 = party("ws-b2");
    found(c, b2);
    await expectCodeAsync(
      withSession(a.e, s1, CONV, async () => ({ state: c.state, result: 0 })),
      "E2EE_INVALID_INPUT",
    );
  });

  it("a candidate state is refused (its prekey keys never reach storage)", async () => {
    const { b, store, m } = setup();
    const cand = b.e.acceptSession({
      conversationId: CONV,
      self: b.device,
      message: m,
      lookupPrekey: (id) => b.prekeys.get(id),
    });
    await expectCodeAsync(
      withSession(b.e, store, CONV, async () => ({ state: cand, result: 0 })),
      "E2EE_INVALID_STATE",
    );
    expect(store.sessions.size).toBe(0);
  });

  it("argument checks run before the lock", async () => {
    const { b, store } = setup();
    const fn: WithSessionFn<number> = async () => ({ state: null, result: 0 });
    await expectCodeAsync(
      withSession(b.e, store, "a b", fn),
      "E2EE_INVALID_INPUT",
    );
    await expectCodeAsync(
      withSession(b.e, store, CONV, null as never),
      "E2EE_INVALID_INPUT",
    );
    for (const k of [
      "getSession",
      "putSession",
      "deleteSession",
      "getPrekey",
      "deletePrekey",
      "withLock",
    ])
      await expectCodeAsync(
        withSession(b.e, { ...bind(store), [k]: undefined } as never, CONV, fn),
        "E2EE_INVALID_INPUT",
      );
  });

  it("the lock serialises concurrent sends: no ratchet fork", async () => {
    const a = party("lock-a");
    const b = party("lock-b");
    found(a, b);
    const store = new MemStore();
    await withSession(a.e, store, CONV, async () => ({
      state: a.state,
      result: 0,
    }));
    const sendOne = () =>
      withSession(a.e, store, CONV, async (s) => {
        const r = a.e.encrypt({
          state: s!,
          plaintext: utf8("x"),
          ad: adOf(a, b),
        });
        return { state: r.state, result: r.message.header.n };
      });
    expect(await Promise.all([sendOne(), sendOne(), sendOne()])).toEqual([
      0, 1, 2,
    ]);
    // Without the lock the same code forks (each call reads version 1).
    const loose = new MemStore(true, false);
    await withSession(a.e, loose, CONV, async () => ({
      state: a.state,
      result: 0,
    }));
    const r = await Promise.allSettled([
      withSession(a.e, loose, CONV, async (s) => ({
        state: a.e.encrypt({ state: s!, plaintext: utf8("x"), ad: adOf(a, b) })
          .state,
        result: 0,
      })),
      withSession(a.e, loose, CONV, async (s) => ({
        state: a.e.encrypt({ state: s!, plaintext: utf8("y"), ad: adOf(a, b) })
          .state,
        result: 0,
      })),
    ]);
    expect(r.filter((x) => x.status === "rejected")).toHaveLength(1);
  });
});

function bind(store: MemStore): KeyStore {
  return {
    getSession: store.getSession.bind(store),
    putSession: store.putSession.bind(store),
    deleteSession: store.deleteSession.bind(store),
    getPrekey: store.getPrekey.bind(store),
    deletePrekey: store.deletePrekey.bind(store),
    withLock: store.withLock.bind(store),
  };
}

async function expectCodeAsync(p: Promise<unknown>, code: string) {
  let caught: unknown = null;
  try {
    await p;
  } catch (e) {
    caught = e;
  }
  expect((caught as { code?: string } | null)?.code).toBe(code);
}
