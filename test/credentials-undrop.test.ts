import { describe, it, expect, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main, vcDigest } from "../src/cli.js";
import { openStore } from "../src/keystore.js";
import { AgentKey } from "../src/key.js";
import { slotKey } from "../src/routes.js";

const url = "https://pdem.example.com";
const other = "https://briefick.example.com";
const vc = "aaa.bbb.ccc~";

describe("credentials undrop", () => {
  const closers: Array<() => unknown> = [];
  afterEach(() => {
    for (const f of closers.splice(0).reverse()) f();
  });

  async function setup(dropped: Record<string, unknown> | undefined, extra: Record<string, unknown> = {}) {
    const d = mkdtempSync(join(tmpdir(), "mpa-undrop-"));
    closers.push(() => rmSync(d, { recursive: true, force: true }));
    const keyFile = join(d, "key.json");
    const store = openStore({ backend: "file", keyFile });
    store.save({ privateJwk: await (await AgentKey.generate()).exportPrivateJwk(), ...(dropped ? { dropped } : {}), ...extra } as never);
    const out: string[] = [];
    const err: string[] = [];
    const l = vi.spyOn(console, "log").mockImplementation((...a) => void out.push(a.join(" ")));
    const e = vi.spyOn(console, "error").mockImplementation((...a) => void err.push(a.join(" ")));
    closers.push(() => { l.mockRestore(); e.mockRestore(); });
    return { d, keyFile, store, out, err };
  }

  it("clears the refused record of that RP only, and nothing else in the store", async () => {
    const credentials = { [slotKey(url, "read")]: "kept-vc~", [slotKey(other, "read")]: "other-vc~" };
    const held = { [slotKey(url, "write")]: { credential: "held-vc~", error: "constraint_unknown" } };
    const t = await setup({
      [url]: [{ digest: vcDigest(vc), exp: null }, { digest: vcDigest("x~"), exp: null }],
      [other]: [{ digest: vcDigest("y~"), exp: null }],
    }, { credentials, held });
    expect(await main(["credentials", "undrop", "--url", url + "/", "--key-file", t.keyFile])).toBe(0);
    const dropped = t.store.load()?.dropped;
    expect(dropped?.[url], "the RP's entries must be gone").toBeUndefined();
    expect(dropped?.[other], "another RP's entries must stay").toHaveLength(1);
    expect(t.out.join("\n")).toContain("2건");
    expect(t.store.load()?.credentials, "stored VCs are not the refused record").toEqual(credentials);
    expect(t.store.load()?.held, "held VCs are not the refused record").toEqual(held);
    // The refused VC was deleted when it was dropped: the line must not promise a restart alone brings it back.
    expect(t.out.join("\n"), "the line must say how the VC comes back").toContain("credentials import");
  });

  it("refuses --route: the record is kept per RP", async () => {
    const t = await setup({ [url]: [{ digest: vcDigest(vc), exp: null }] });
    expect(await main(["credentials", "undrop", "--url", url, "--route", "read", "--key-file", t.keyFile])).not.toBe(0);
    expect(t.store.load()?.dropped?.[url], "nothing cleared on a refused call").toHaveLength(1);
  });

  it("says there is nothing to clear, and changes nothing", async () => {
    const t = await setup({ [other]: [{ digest: vcDigest("y~"), exp: null }] });
    expect(await main(["credentials", "undrop", "--url", url, "--key-file", t.keyFile])).toBe(0);
    expect(t.out.join("\n")).toContain("거절 기록 없음");
    expect(t.store.load()?.dropped?.[other]).toHaveLength(1);
  });

  it("needs --url", async () => {
    const t = await setup(undefined);
    expect(await main(["credentials", "undrop", "--key-file", t.keyFile])).not.toBe(0);
    expect(t.err.join("\n")).toContain("credentials undrop --url");
  });

  it("lets a VC that import refused be imported afterwards", async () => {
    const t = await setup({ [url]: [{ digest: vcDigest(vc), exp: null }] });
    const vcFile = join(t.d, "vc.txt");
    writeFileSync(vcFile, vc);
    const imp = () => main(["credentials", "import", "--url", url, "--route", "read", "--key-file", t.keyFile, vcFile]);
    expect(await imp(), "refused before undrop").not.toBe(0);
    expect(await main(["credentials", "undrop", "--url", url, "--key-file", t.keyFile])).toBe(0);
    expect(await imp(), t.err.join("\n")).toBe(0);
    expect(t.store.load()?.credentials?.[slotKey(url, "read")]).toBe(vc);
  });
});
