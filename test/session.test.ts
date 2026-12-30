import { describe, it, expect, afterEach } from "vitest";
import http from "node:http";
import { createHash } from "node:crypto";
import { decodeProtectedHeader, decodeJwt, jwtVerify, importJWK } from "jose";
import { AgentKey } from "../src/key.js";
import { exchangeSessionToken, RETRY_AFTER_UNEXPLAINED_MAX_S, SessionExchangeError } from "../src/session.js";

/** spec agent-delegation §11: the request proof, wire-compatible with platform-java AgentRequestProof. */
describe("requestProof", () => {
  it("has the §11 header and binds the body and the token", async () => {
    const key = await AgentKey.generate();
    const body = Buffer.from('{"rp":"paas"}', "utf8");
    const token = "eyJ0eXAiOiJkZWxlZ2F0aW9uLXNlc3Npb24rand0In0.e30.sig";
    const proof = await key.requestProof("POST", "https://sso.example.com/agent/token", { body, sessionToken: token, jti: "j1", iat: 1_800_000_000 });
    expect(decodeProtectedHeader(proof)).toEqual({ typ: "agent-request+jwt", alg: "ES256", kid: key.did + "#0" });
    const p = decodeJwt(proof);
    expect(p).toEqual({
      htm: "POST",
      htu: "https://sso.example.com/agent/token",
      iat: 1_800_000_000,
      jti: "j1",
      ath: createHash("sha256").update(Buffer.from(token, "ascii")).digest("base64url"),
      bh: createHash("sha256").update(body).digest("base64url"),
    });
    await jwtVerify(proof, await importJWK(key.publicJwk, "ES256"));
  });

  it("refuses a session token that is not printable ASCII (Node ascii ≠ Java US_ASCII)", async () => {
    const key = await AgentKey.generate();
    await expect(key.requestProof("POST", "https://x", { sessionToken: "abc.déf.ghi" })).rejects.toThrow("ASCII");
  });

  it("omits ath and bh when there is no token or body", async () => {
    const key = await AgentKey.generate();
    const p = decodeJwt(await key.requestProof("GET", "https://rp.example.com/mcp"));
    expect(p.ath).toBeUndefined();
    expect(p.bh).toBeUndefined();
    expect(typeof p.jti).toBe("string");
  });
});

interface Hit { path: string; headers: http.IncomingHttpHeaders; body: Buffer }

async function verifierStub(tokenAnswer: (h: Hit) => [number, unknown] | [number, unknown, Record<string, string>]) {
  const hits: Hit[] = [];
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const hit = { path: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks) };
      hits.push(hit);
      const [status, json, headers] = hit.path === "/agent/nonce" ? [200, { c_nonce: "n-1", expires_in: 60 }] : tokenAnswer(hit);
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(json));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, hits, close: () => new Promise<void>((r) => srv.close(() => r())) };
}

/** A minimal SD-JWT VC: an issuer JWT and one disclosure. The stub doesn't verify it; this tests the client. */
function vc(claims: Record<string, unknown> = {}): string {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64({ alg: "ES256", typ: "dc+sd-jwt" })}.${b64({ iss: "did:jwk:x", _sd: [], ...claims })}.sig~${b64(["s", "note", "x"])}~`;
}

const stubs: { close: () => Promise<void> }[] = [];
afterEach(async () => {
  for (const s of stubs.splice(0)) await s.close();
});

describe("exchangeSessionToken (§9)", () => {
  it("presents with the c_nonce and proves over the exact bytes it sends", async () => {
    const key = await AgentKey.generate();
    const s = await verifierStub(() => [200, { access_token: "tok", expires_in: 300 }]);
    stubs.push(s);
    const t = await exchangeSessionToken({ verifierUrl: s.url, verifierDid: "did:web:sso.example.com", vc: vc(), rp: "paas", key });
    expect(t.accessToken).toBe("tok");
    expect(t.expiresIn).toBe(300);
    expect(s.hits.map((h) => h.path)).toEqual(["/agent/nonce", "/agent/token"]);
    const tokenHit = s.hits[1];
    const sent = JSON.parse(tokenHit.body.toString("utf8"));
    expect(sent.rp).toBe("paas");
    const kb = sent.vp_token.slice(sent.vp_token.lastIndexOf("~") + 1);
    expect(decodeJwt(kb)).toMatchObject({ aud: "did:web:sso.example.com", nonce: "n-1" });
    const proof = decodeJwt(tokenHit.headers["agent-proof"] as string);
    expect(proof.htm).toBe("POST");
    expect(proof.htu).toBe(s.url + "/agent/token");
    expect(proof.bh).toBe(createHash("sha256").update(tokenHit.body).digest("base64url"));
    expect(proof.ath).toBeUndefined();
    expect(tokenHit.headers["content-encoding"]).toBeUndefined();
  });

  it("does not follow a redirect", async () => {
    const key = await AgentKey.generate();
    const target = await verifierStub(() => [200, { access_token: "tok", expires_in: 300 }]);
    stubs.push(target);
    const srv = http.createServer((req, res) => {
      res.writeHead(307, { location: target.url + (req.url ?? "") });   // a working verifier: following would succeed
      res.end();
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    stubs.push({ close: () => new Promise<void>((r) => srv.close(() => r())) });
    const url = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
    await expect(exchangeSessionToken({ verifierUrl: url, vc: vc(), rp: "paas", key })).rejects.toThrow();
    expect(target.hits).toEqual([]);
  });

  it("tells a dropped VC from a retry", async () => {
    const key = await AgentKey.generate();
    for (const [status, error, drop] of [
      [400, "invalid_delegation", true],
      [400, "invalid_nonce", false],
      [401, "invalid_proof", false],
      [503, "temporarily_unavailable", false],
    ] as const) {
      const s = await verifierStub(() => [status, { error, reasons: ["r"] }]);
      stubs.push(s);
      const e = await exchangeSessionToken({ verifierUrl: s.url, vc: vc(), rp: "paas", key }).catch((x) => x);
      expect(e).toBeInstanceOf(SessionExchangeError);
      expect([e.status, e.error, e.dropVc]).toEqual([status, error, drop]);
    }
  });

  it("reads Retry-After seconds from a 503 or 429, and nothing else", async () => {
    const key = await AgentKey.generate();
    for (const [status, header, want] of [
      [503, "300", 300],
      [429, " 7 ", 7],
      [503, "0", 0],
      [503, "Wed, 21 Oct 2026 07:28:00 GMT", undefined],
      [503, "-5", undefined],
      [503, "1.5", undefined],
      [503, "99999999999", undefined],
      [400, "60", undefined],
    ] as const) {
      const s = await verifierStub(() => [status, { error: "e" }, { "retry-after": header }]);
      stubs.push(s);
      const e = await exchangeSessionToken({ verifierUrl: s.url, vc: vc(), rp: "paas", key }).catch((x) => x);
      expect(e.retryAfterSeconds, `${status} Retry-After: ${header}`).toBe(want);
    }
  });

  /** A proxy's 503 with a long Retry-After must not stall the agent: only our own early VC explains a long wait. */
  it("honours a Retry-After over 5 min only up to when its own VC starts", async () => {
    expect(RETRY_AFTER_UNEXPLAINED_MAX_S, "the longest wait a 503 can impose without an early VC").toBe(300);
    const key = await AgentKey.generate();
    const now = Math.floor(Date.now() / 1000);
    for (const [label, claims, want] of [
      ["a VC already valid", { iat: now - 60 }, 300],
      ["no iat or nbf", {}, 300],
      ["iat 1 h ahead", { iat: now + 3600 }, [3599, 3600]],
      ["nbf 20 min ahead", { iat: now, nbf: now + 1200 }, [1199, 1200]],
    ] as const) {
      const s = await verifierStub(() => [503, { error: "temporarily_unavailable" }, { "retry-after": "3600" }]);
      stubs.push(s);
      const e = await exchangeSessionToken({ verifierUrl: s.url, vc: vc(claims), rp: "paas", key }).catch((x) => x);
      const got = e.retryAfterSeconds as number;
      if (typeof want === "number") expect(got, label).toBe(want);
      else expect(got >= want[0] && got <= want[1], `${label}: ${got}`).toBe(true);
    }
  });
});
