/**
 * The `/1` call path (spec agent-delegation §9.1, §10, §11): a session token from the verifier, kept fresh, and a
 * request proof on every forwarded call. The daemon uses it for every RP route.
 */
import type { ConstraintRefusalAction } from "./constraint-refusal.js";
import type { AgentKey } from "./key.js";
import type { SessionExchangeError, SessionToken } from "./session.js";

/** Headers for one call (§10): `Authorization: Delegation <token>` and `Agent-Proof`. */
export interface CallAuth {
  callHeaders(method: string, htu: string, body: Uint8Array): Promise<Record<string, string>>;
  /** §11 `use_fresh_time`: the RP's clock minus ours, in seconds. */
  setClockOffset(seconds: number): void;
  state(): SessionState;
  /** The RP refused a call for the delegation's constraints (§10 `constraint_denied`, §11.1 `drop`/`keep`). */
  refused?(action: ConstraintRefusalAction, reason: string, keys: string[], keysTotal?: number): void;
}

export type SessionState =
  | { status: "starting" }
  | { status: "active"; expiresAt: string }
  /** The token is capped at the delegation's end and can't be refreshed further: a new delegation is needed. */
  | { status: "ending"; expiresAt: string }
  | { status: "retrying"; expiresAt?: string; lastError: string }
  | { status: "dropped"; error: string }
  /** §11.1 `keep`: the RP doesn't understand a limit. The VC stays; this process stops presenting it. */
  | { status: "held"; reason: string; keys: string[]; keysTotal?: number };

/** No usable token: the daemon answers the MCP client locally (§9.1). */
export class SessionUnavailable extends Error {
  constructor(
    readonly error: "verifier_unreachable" | "delegation_dropped" | "delegation_ended" | "delegation_held" | "session_starting",
    message: string,
  ) {
    super(message);
  }
}

export const REFRESH_AHEAD_MS = 60_000;
export const BACKOFF_MAX_MS = 30_000;
/** A longer Retry-After is capped: the verifier retries an early VC only up to 1 h ahead (§9). */
export const RETRY_AFTER_MAX_MS = 3_600_000;
/** With a token in hand, a Retry-After wait ends this long before the token's exp. */
export const TOKEN_EXPIRY_MARGIN_MS = 5_000;

export interface DelegationSessionOptions {
  key: AgentKey;
  /** One exchange (§9); throws `SessionExchangeError` on a refusal. */
  exchange: () => Promise<SessionToken>;
  /** Named in the message after `exp` (§9.1). */
  verifier: string;
  now?: () => number;
  /** Schedules the next attempt; returns a cancel function. */
  schedule?: (ms: number, fn: () => void) => () => void;
  /** The session became `dropped` or `held`, so the caller can persist it. */
  onStopped?: (state: Extract<SessionState, { status: "dropped" | "held" }>) => void;
}

export class DelegationSessionAuth implements CallAuth {
  private token?: SessionToken;
  private offset = 0;
  private current: SessionState = { status: "starting" };
  private backoff = 1_000;
  private cancel?: () => void;
  private stopped = false;
  private readonly now: () => number;
  private readonly schedule: (ms: number, fn: () => void) => () => void;

  constructor(private readonly o: DelegationSessionOptions) {
    this.now = o.now ?? Date.now;
    this.schedule =
      o.schedule ??
      ((ms, fn) => {
        const t = setTimeout(fn, ms);
        t.unref?.();
        return () => clearTimeout(t);
      });
  }

  /** The first exchange; later ones schedule themselves. */
  start(): Promise<void> {
    return this.refresh();
  }

  stop(): void {
    this.stopped = true;
    this.cancel?.();
  }

  state(): SessionState {
    return this.current;
  }

  setClockOffset(seconds: number): void {
    this.offset = seconds;
  }

  /** §11.1: `drop` makes the VC unusable, as `invalid_delegation` does; `keep` holds it unpresented. Both stop refreshing. */
  refused(action: ConstraintRefusalAction, reason: string, keys: string[], keysTotal?: number): void {
    this.stop();
    const s: Extract<SessionState, { status: "dropped" | "held" }> = action === "drop"
      ? { status: "dropped", error: `constraint_denied: ${reason}` }
      : { status: "held", reason, keys, ...(keysTotal !== undefined ? { keysTotal } : {}) };
    this.current = s;
    this.o.onStopped?.(s);
  }

  async callHeaders(method: string, htu: string, body: Uint8Array): Promise<Record<string, string>> {
    const t = this.token;
    if (this.current.status === "dropped") {
      throw new SessionUnavailable("delegation_dropped", `the delegation was refused: ${this.current.error}`);
    }
    if (this.current.status === "held") {
      const { reason, keys, keysTotal } = this.current;
      // §10: keys is capped at 16; keysTotal says how many there were.
      const more = keysTotal !== undefined && keysTotal > keys.length ? ` and ${keysTotal - keys.length} more` : "";
      throw new SessionUnavailable("delegation_held",
        `the RP doesn't understand this delegation's constraints (${reason}${keys.length ? ": " + keys.join(",") + more : ""}); ` +
        "the delegation is kept and not presented again until the RP is updated or a new one is approved");
    }
    // Never past exp, and never extended here (§9.1).
    if (t && this.current.status === "ending" && this.now() >= t.expiresAt.getTime()) {
      throw new SessionUnavailable("delegation_ended", "the delegation has ended; approve a new one in the wallet");
    }
    if (!t || this.now() >= t.expiresAt.getTime()) {
      throw new SessionUnavailable(
        t ? "verifier_unreachable" : "session_starting",
        `no valid session token from the verifier ${this.o.verifier}; retrying`,
      );
    }
    const proof = await this.o.key.requestProof(method, htu, {
      sessionToken: t.accessToken,
      // §11: bh on every request that has a body.
      body: body.length > 0 ? body : undefined,
      iat: Math.floor(this.now() / 1000) + this.offset,
    });
    return { authorization: `Delegation ${t.accessToken}`, "agent-proof": proof };
  }

  private async refresh(): Promise<void> {
    if (this.stopped) return;
    try {
      const t = await this.o.exchange();
      // Stopped while the exchange was in flight (a §11.1 refusal): don't bring the session back (metapass-saas).
      if (this.stopped) return;
      const previous = this.token;
      this.token = t;
      this.backoff = 1_000;
      this.current = { status: "active", expiresAt: t.expiresAt.toISOString() };
      // A token capped at the delegation's end can't be extended: exchanging again returns the same exp, so stop
      // instead of spinning through the last minute (minipaas, on #41).
      if (previous && t.expiresAt.getTime() <= previous.expiresAt.getTime()) {
        this.current = { status: "ending", expiresAt: t.expiresAt.toISOString() };
        return;
      }
      const remaining = t.expiresAt.getTime() - this.now();
      this.next(remaining > REFRESH_AHEAD_MS ? remaining - REFRESH_AHEAD_MS : Math.max(1_000, remaining / 2));
    } catch (e) {
      if (this.stopped) return;
      const err = e as Partial<SessionExchangeError>;
      if (err.dropVc) {
        const s = { status: "dropped" as const, error: String(err.message ?? e) };
        this.current = s;
        this.o.onStopped?.(s);
        return;
      }
      this.current = { status: "retrying", expiresAt: this.token?.expiresAt.toISOString(), lastError: String(err.message ?? e) };
      // §9: wait at least the verifier's Retry-After, so an early VC costs one exchange, not one every 30 s.
      const after = err.retryAfterSeconds;
      let wait = after === undefined ? this.backoff : Math.min(Math.max(after * 1000, this.backoff), RETRY_AFTER_MAX_MS);
      // A token still in hand is not left to expire while waiting: try again before its exp (Briefick, metapass-saas).
      const left = this.token ? this.token.expiresAt.getTime() - this.now() : 0;
      if (left > 0) wait = Math.min(wait, Math.max(this.backoff, left - TOKEN_EXPIRY_MARGIN_MS));
      this.next(wait);
      this.backoff = Math.min(this.backoff * 2, BACKOFF_MAX_MS);
    }
  }

  private next(ms: number): void {
    if (this.stopped) return;
    this.cancel = this.schedule(ms, () => void this.refresh());
  }
}

export function isCallAuth(a: unknown): a is CallAuth {
  return typeof (a as CallAuth | null)?.callHeaders === "function";
}
