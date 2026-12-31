import { describe, it, expect, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectAfterApprovalLine, droppedVcLine, main, notServedLine, restartHint, sharingStoreMessage, vcDigest, type DaemonSessionView } from "../src/cli.js";
import { ensureToken, saveConfig } from "../src/config.js";
import { startDaemon, type DaemonTarget } from "../src/daemon.js";
import { openStore } from "../src/keystore.js";
import { AgentKey } from "../src/key.js";
import { slotKey } from "../src/routes.js";

const pending = (alias: string, routes?: string[]): DaemonSessionView => ({
  alias, connected: false, pendingReason: "위임 대기",
  ...(routes ? { routes: routes.map((route) => ({ alias, route, connected: true })) } : {}),
});

describe("status: an RP the running daemon does not serve", () => {
  it("names an RP added after the daemon started, with the restart hint", () => {
    const line = notServedLine([pending("briefick")], "pdem", null, false);
    expect(line, "an RP missing from the daemon's targets must be reported").not.toBeNull();
    expect(line).toContain("이 RP");
    expect(line, "the line must tell how to restart").toContain(restartHint());
  });

  it("names a route saved after the daemon started", () => {
    const line = notServedLine([pending("pdem", ["pdem.read"])], "pdem", "pdem.write", false);
    expect(line, "a route missing from the daemon's routes must be reported").toContain("경로 pdem.write");
  });

  it("names a route of an RP that was v0 when a /1-aware daemon started (no routes on its target)", () => {
    expect(notServedLine([pending("other", []), pending("pdem")], "pdem", "read", false)).toContain("경로 read");
  });

  it("says nothing about routes to a daemon too old to report any", () => {
    expect(notServedLine([pending("other"), pending("pdem")], "pdem", "read", false)).toBeNull();
  });

  it("says nothing when the daemon serves the RP and the route", () => {
    expect(notServedLine([pending("pdem")], "pdem", null, false)).toBeNull();
    expect(notServedLine([pending("pdem", ["pdem.read"])], "pdem", "pdem.read", false)).toBeNull();
  });

  it("says nothing when the daemon can't be asked: stopped, older build or wrong token", () => {
    expect(notServedLine(null, "pdem", null, false)).toBeNull();
  });

  it("says nothing for an RP left out at start for a store clash: a restart would not serve it", () => {
    expect(notServedLine([pending("briefick")], "pdem", null, true)).toBeNull();
  });
});

describe("status: the line reaches the output", () => {
  const closers: Array<() => unknown> = [];
  afterEach(async () => {
    for (const f of closers.splice(0).reverse()) await f();
  });

  it("an RP added after the daemon started is reported once, on that RP only", async () => {
    const d = mkdtempSync(join(tmpdir(), "mpa-stale-"));
    closers.push(() => rmSync(d, { recursive: true, force: true }));
    const keyFile = join(d, "key.json");
    const token = ensureToken(d);
    // The daemon started with briefick only, as it does before `add pdem`.
    const daemon = await startDaemon({
      targets: [{ alias: "briefick", targetMcpUrl: "http://127.0.0.1:1/mcp", auth: null, pendingReason: "위임 대기" }],
      token, port: 0,
    });
    closers.push(() => daemon.close());
    saveConfig(d, { port: daemon.port, rps: [
      { alias: "briefick", url: "https://briefick.example.com", verifierUrl: "https://verifier.example.com" },
      { alias: "pdem", url: "https://pdem.example.com", verifierUrl: "https://verifier.example.com" },
    ] });
    const out: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((...a) => void out.push(a.join(" ")));
    closers.push(() => spy.mockRestore());
    expect(await main(["status", "--key-file", keyFile])).toBe(0);
    const stale = out.flatMap((l, i) => (l.includes("실행 중인 데몬이") ? [i] : []));
    expect(stale.length, "exactly one RP is unknown to the daemon:\n" + out.join("\n")).toBe(1);
    expect(out[stale[0] - 1], "the line must follow pdem's delegation line:\n" + out.join("\n")).toMatch(/^\s+pdem\s/);
  });

  async function statusWith(daemonTargets: DaemonTarget[], rps: Array<{ alias: string; url: string; verifierUrl: string }>,
    credentials: Record<string, string> = {}, extra: Record<string, unknown> = {}): Promise<string[]> {
    const d = mkdtempSync(join(tmpdir(), "mpa-stale-"));
    closers.push(() => rmSync(d, { recursive: true, force: true }));
    const keyFile = join(d, "key.json");
    const daemon = await startDaemon({ targets: daemonTargets, token: ensureToken(d), port: 0 });
    closers.push(() => daemon.close());
    saveConfig(d, { port: daemon.port, rps });
    const key = await AgentKey.generate();
    openStore({ backend: "file", keyFile }).save({ privateJwk: await key.exportPrivateJwk(), credentials, ...extra } as never);
    const out: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((...a) => void out.push(a.join(" ")));
    closers.push(() => spy.mockRestore());
    expect(await main(["status", "--key-file", keyFile])).toBe(0);
    return out;
  }
  const target = (alias: string, routes?: string[]): DaemonTarget => ({
    alias, targetMcpUrl: "http://127.0.0.1:1/mcp", auth: null, pendingReason: "위임 대기",
    ...(routes ? { routes: new Map(routes.map((r) => [r, { alias, targetMcpUrl: "http://127.0.0.1:1/mcp", auth: null }])) } : {}),
  });

  it("a route saved after the daemon started is reported under that route only", async () => {
    const url = "https://pdem.example.com";
    const out = await statusWith([target("pdem", ["read"])],
      [{ alias: "pdem", url, verifierUrl: "https://verifier.example.com" }],
      { [slotKey(url, "read")]: "vc-read", [slotKey(url, "write")]: "vc-write" });
    const stale = out.flatMap((l, i) => (l.includes("실행 중인 데몬이") ? [i] : []));
    expect(stale.length, "exactly one route is unknown to the daemon:\n" + out.join("\n")).toBe(1);
    expect(out[stale[0]], out.join("\n")).toContain("경로 write");
    expect(out[stale[0] - 1], "the line must follow pdem/write:\n" + out.join("\n")).toMatch(/^\s+pdem\/write\s/);
  });

  it("an RP unknown to the daemon is reported once, not under each of its routes", async () => {
    const url = "https://pdem.example.com";
    const out = await statusWith([target("briefick", [])],
      [{ alias: "briefick", url: "https://briefick.example.com", verifierUrl: "https://verifier.example.com" },
        { alias: "pdem", url, verifierUrl: "https://verifier.example.com" }],
      { [slotKey(url, "read")]: "vc-read", [slotKey(url, "write")]: "vc-write" });
    const stale = out.filter((l) => l.includes("실행 중인 데몬이"));
    expect(stale.length, "one line for the RP:\n" + out.join("\n")).toBe(1);
    expect(stale[0]).toContain("이 RP");
  });

  it("an RP left out at start for a store clash gets no restart line", async () => {
    // Same RP address, another verifier: the daemon starts only the first (splitSharingStore).
    const out = await statusWith([target("pdem")], [
      { alias: "pdem", url: "https://pdem.example.com", verifierUrl: "https://verifier.example.com" },
      { alias: "pdem2", url: "https://pdem.example.com", verifierUrl: "https://other-verifier.example.com" },
    ]);
    expect(out.filter((l) => l.includes("실행 중인 데몬이")), "a restart would not serve a clashed RP:\n" + out.join("\n"))
      .toEqual([]);
  });

  const clashRps = [
    { alias: "pdem", url: "https://pdem.example.com", verifierUrl: "https://verifier.example.com" },
    { alias: "pdem2", url: "https://pdem.example.com", verifierUrl: "https://other-verifier.example.com" },
  ];

  it("an RP left out at start for a store clash says why, once, right after its own line", async () => {
    const out = await statusWith([target("pdem")], clashRps);
    const lines = out.flatMap((l, i) => (l.includes(sharingStoreMessage(clashRps[0])) ? [i] : []));
    expect(lines.length, "one clash line, for pdem2 only:\n" + out.join("\n")).toBe(1);
    expect(out[lines[0] - 1], "the clash line must follow pdem2's line:\n" + out.join("\n")).toMatch(/^\s+pdem2\s/);
  });

  it("a clashed RP with several routes says why once, under its first route", async () => {
    const url = clashRps[0].url;
    const out = await statusWith([target("pdem", ["read", "write"])], clashRps,
      { [slotKey(url, "read")]: "vc-read", [slotKey(url, "write")]: "vc-write" });
    const lines = out.flatMap((l, i) => (l.includes("시작하지 않습니다") ? [i] : []));
    expect(lines.length, "one clash line:\n" + out.join("\n")).toBe(1);
    expect(out[lines[0] - 1], out.join("\n")).toMatch(/^\s+pdem2\/read\s/);
  });

  it("a refused VC saved after the daemon started is named as refused, with no restart hint", async () => {
    const url = "https://pdem.example.com";
    const nowS = Math.floor(Date.now() / 1000);
    // Three days left: the delegation line alone would read "✓ 위임 유효".
    const vcWrite = `h.${Buffer.from(JSON.stringify({ exp: nowS + 3 * 86400 })).toString("base64url")}.s~`;
    const out = await statusWith([target("pdem", ["read"])],
      [{ alias: "pdem", url, verifierUrl: "https://verifier.example.com" }],
      { [slotKey(url, "read")]: "vc-read", [slotKey(url, "write")]: vcWrite },
      { dropped: { [url]: [{ digest: vcDigest(vcWrite), exp: nowS + 3600 }] } });
    expect(out.join("\n"), "a refused VC must not read as valid").not.toMatch(/pdem\/write\s+✓/);
    expect(out.filter((l) => l.includes("실행 중인 데몬이")), "a restart would not use a refused VC:\n" + out.join("\n")).toEqual([]);
    const refused = out.filter((l) => l.includes("재시작해도 같음"));
    expect(refused.length, "one refused line:\n" + out.join("\n")).toBe(1);
    expect(refused[0], "the refusal replaces pdem/write's delegation line:\n" + out.join("\n")).toMatch(/^\s+pdem\/write\s/);
    expect(out.filter((l) => /^\s+pdem\/write\s/.test(l) && l.includes("위임")).length,
      "no second delegation line (e.g. '✓ 위임 유효') for the refused VC:\n" + out.join("\n")).toBe(1);
  });

  it("an RP unknown to the daemon keeps its restart line when one of its routes holds a refused VC", async () => {
    const url = "https://pdem.example.com";
    const out = await statusWith([target("briefick", [])],
      [{ alias: "briefick", url: "https://briefick.example.com", verifierUrl: "https://verifier.example.com" },
        { alias: "pdem", url, verifierUrl: "https://verifier.example.com" }],
      { [slotKey(url, "read")]: "vc-read", [slotKey(url, "write")]: "vc-write" },
      { dropped: { [url]: [{ digest: vcDigest("vc-read"), exp: null }] } });
    const restart = out.flatMap((l, i) => (l.includes("실행 중인 데몬이") ? [i] : []));
    expect(restart.length, "the other route still needs the restart:\n" + out.join("\n")).toBe(1);
    expect(out[restart[0] - 1], "under the route a restart would use, not the refused one:\n" + out.join("\n"))
      .toMatch(/^\s+pdem\/write\s/);
    expect(out[restart[0]], "a usable route needs only the restart, not a new approval:\n" + out.join("\n"))
      .not.toContain(collectAfterApprovalLine());
    expect(out.filter((l) => l.includes("재시작해도 같음")), out.join("\n")).toHaveLength(1);
  });

  it("an RP unknown to the daemon whose every VC was refused is told to approve, then restart to collect", async () => {
    const url = "https://pdem.example.com";
    const out = await statusWith([target("briefick", [])],
      [{ alias: "briefick", url: "https://briefick.example.com", verifierUrl: "https://verifier.example.com" },
        { alias: "pdem", url, verifierUrl: "https://verifier.example.com" }],
      { [slotKey(url, "read")]: "vc-read", [slotKey(url, "write")]: "vc-write" },
      { dropped: { [url]: [{ digest: vcDigest("vc-read"), exp: null }, { digest: vcDigest("vc-write"), exp: null }] } });
    // Only `up` starts an RP's pickup, so a new approval for this RP is collected only after a restart (metapass-saas).
    const lines = out.flatMap((l, i) => (l.includes("실행 중인 데몬이") ? [i] : []));
    expect(lines.length, "one RP-level line:\n" + out.join("\n")).toBe(1);
    expect(out[lines[0]], "approve first, then restart:\n" + out.join("\n")).toContain(collectAfterApprovalLine());
    expect(out[lines[0] - 1], "after the last refused route:\n" + out.join("\n")).toMatch(/^\s+pdem\/write\s/);
    expect(out.filter((l) => l.includes("재시작해도 같음")), out.join("\n")).toHaveLength(2);
  });

  it("a refused VC in the legacy per-RP slot is named as refused too, and the RP told to approve, then restart", async () => {
    const url = "https://pdem.example.com";
    const out = await statusWith([target("briefick", [])],
      [{ alias: "briefick", url: "https://briefick.example.com", verifierUrl: "https://verifier.example.com" },
        { alias: "pdem", url, verifierUrl: "https://verifier.example.com" }],
      { [url]: "vc-legacy" },
      { dropped: { [url]: [{ digest: vcDigest("vc-legacy"), exp: null }] } });
    const refused = out.filter((l) => l.includes("재시작해도 같음"));
    expect(refused.length, out.join("\n")).toBe(1);
    expect(refused[0], "in place of pdem's delegation line:\n" + out.join("\n")).toMatch(/^\s+pdem\s/);
    expect(out.filter((l) => l.includes("실행 중인 데몬이")), out.join("\n")).toEqual([`  ${"".padEnd(10)} ${collectAfterApprovalLine()}`]);
  });
});

describe("a refused VC", () => {
  const url = "https://pdem.example.com";
  const nowS = 1_900_000_000;

  it("is named only while its entry is live, and only for its own VC", () => {
    const list = { [url]: [{ digest: vcDigest("vc-a"), exp: nowS + 10 }, { digest: vcDigest("vc-old"), exp: nowS - 10 }] };
    expect(droppedVcLine(list, url, "vc-a", nowS)).toContain("재시작해도 같음");
    expect(droppedVcLine(list, url, "vc-b", nowS), "another VC is not refused").toBeNull();
    expect(droppedVcLine(list, url, "vc-old", nowS), "an expired entry no longer applies").toBeNull();
    expect(droppedVcLine(list, "https://other.example.com", "vc-a", nowS), "the list is per RP").toBeNull();
    expect(droppedVcLine(list, url, undefined, nowS)).toBeNull();
  });

  describe("credentials import", () => {
    const closers: Array<() => unknown> = [];
    afterEach(() => {
      for (const f of closers.splice(0).reverse()) f();
    });

    async function importInto(dropped: Record<string, unknown>): Promise<{ code: number; err: string[]; saved: unknown }> {
      const d = mkdtempSync(join(tmpdir(), "mpa-dropped-"));
      closers.push(() => rmSync(d, { recursive: true, force: true }));
      const keyFile = join(d, "key.json");
      const store = openStore({ backend: "file", keyFile });
      store.save({ privateJwk: await (await AgentKey.generate()).exportPrivateJwk(), dropped } as never);
      const vcFile = join(d, "vc.txt");
      writeFileSync(vcFile, "aaa.bbb.ccc~");
      const err: string[] = [];
      const e = vi.spyOn(console, "error").mockImplementation((...a) => void err.push(a.join(" ")));
      const l = vi.spyOn(console, "log").mockImplementation(() => {});
      closers.push(() => { e.mockRestore(); l.mockRestore(); });
      const code = await main(["credentials", "import", "--url", url, "--route", "read", "--key-file", keyFile, vcFile]);
      return { code, err, saved: store.load()?.credentials?.[slotKey(url, "read")] };
    }

    it("refuses a VC this agent saw refused, and saves nothing", async () => {
      const r = await importInto({ [url]: [{ digest: vcDigest("aaa.bbb.ccc~"), exp: null }] });
      expect(r.code, r.err.join("\n")).not.toBe(0);
      expect(r.err.join("\n")).toContain("재시작해도 같음");
      expect(r.saved, "a refused VC must not replace the stored one").toBeUndefined();
    });

    it("still saves a VC that was not refused", async () => {
      const r = await importInto({ [url]: [{ digest: vcDigest("another~"), exp: null }] });
      expect(r.code, r.err.join("\n")).toBe(0);
      expect(r.saved).toBe("aaa.bbb.ccc~");
    });
  });
});
