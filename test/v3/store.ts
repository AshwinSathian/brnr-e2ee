// In-memory reference KeyStore for v3 (SPEC-2.0 §10), transactional or not, with crash injection and
// an operation log, so tests can assert what reached storage and in which order.
import type {
  KeyStore,
  Prekey,
  PutSessionOptions,
  StoredSession,
} from "../../src/v3/types.js";

export class Crash extends Error {
  constructor(readonly point: string) {
    super(`crash at ${point}`);
  }
}

export type CrashPoint =
  | "put:before" // nothing written
  | "put:after-session" // non-transactional: session written, prekeys not yet deleted
  | "put:after" // everything written, caller never sees the version
  | "deletePrekey:before";

const tick = () => new Promise<void>((r) => setTimeout(r, 0));

export class MemStore implements KeyStore {
  readonly sessions = new Map<string, StoredSession>();
  readonly prekeys = new Map<number, Prekey>();
  readonly log: string[] = [];
  crashAt: CrashPoint | null = null;
  private locks = new Map<string, Promise<unknown>>();

  constructor(
    readonly transactional = true,
    readonly lockEnabled = true,
  ) {}

  private crash(p: CrashPoint): void {
    if (this.crashAt === p) {
      this.crashAt = null;
      throw new Crash(p);
    }
  }

  async getSession(conversationId: string): Promise<StoredSession | null> {
    await tick();
    const s = this.sessions.get(conversationId);
    return s ? { ...s } : null;
  }

  async putSession(
    conversationId: string,
    serialized: string,
    expectedVersion: number | null,
    opts: PutSessionOptions = {},
  ): Promise<number> {
    await tick();
    this.crash("put:before");
    const cur = this.sessions.get(conversationId);
    if ((cur?.version ?? null) !== expectedVersion)
      throw new Error("version mismatch");
    const version = (cur?.version ?? 0) + 1;
    this.sessions.set(conversationId, { serialized, version });
    this.log.push(`put ${conversationId} v${version}`);
    if (this.transactional) {
      for (const id of opts.deletePrekeyIds ?? []) this.drop(id);
    } else {
      this.crash("put:after-session");
      for (const id of opts.deletePrekeyIds ?? []) this.drop(id);
    }
    this.crash("put:after");
    return version;
  }

  async deleteSession(
    conversationId: string,
    expectedVersion: number,
  ): Promise<void> {
    await tick();
    if (this.sessions.get(conversationId)?.version !== expectedVersion)
      throw new Error("version mismatch");
    this.sessions.delete(conversationId);
    this.log.push(`deleteSession ${conversationId}`);
  }

  async getPrekey(prekeyId: number): Promise<Prekey | undefined> {
    await tick();
    return this.prekeys.get(prekeyId);
  }

  async deletePrekey(prekeyId: number): Promise<void> {
    await tick();
    this.crash("deletePrekey:before");
    this.drop(prekeyId);
  }

  private drop(id: number): void {
    this.prekeys.delete(id);
    this.log.push(`deletePrekey ${id}`);
  }

  withLock<T>(conversationId: string, fn: () => Promise<T>): Promise<T> {
    if (!this.lockEnabled) return fn();
    const prev = this.locks.get(conversationId) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    this.locks.set(
      conversationId,
      run.catch(() => undefined),
    );
    return run;
  }
}
