import { describe, it, expect, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main, notServedLine, restartHint, type DaemonSessionView } from "../src/cli.js";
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
    credentials: Record<string, string> = {}): Promise<string[]> {
    const d = mkdtempSync(join(tmpdir(), "mpa-stale-"));
    closers.push(() => rmSync(d, { recursive: true, force: true }));
    const keyFile = join(d, "key.json");
    const daemon = await startDaemon({ targets: daemonTargets, token: ensureToken(d), port: 0 });
    closers.push(() => daemon.close());
    saveConfig(d, { port: daemon.port, rps });
    const key = await AgentKey.generate();
    openStore({ backend: "file", keyFile }).save({ privateJwk: await key.exportPrivateJwk(), credentials } as never);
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
});
