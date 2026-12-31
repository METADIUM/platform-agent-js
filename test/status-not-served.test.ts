import { describe, it, expect, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main, notServedLine, restartHint, type DaemonSessionView } from "../src/cli.js";
import { ensureToken, saveConfig } from "../src/config.js";
import { startDaemon } from "../src/daemon.js";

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
});
