import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  assetName,
  checksumFor,
  downloadVerified,
  isNewer,
  latestRelease,
  parseVersion,
  planUpgrade,
  UpgradeError,
} from "../src/upgrade.js";

/**
 * The decisions `upgrade` makes before it touches the network. Everything here is pure, so a
 * failure means the command would have done the wrong thing — not that a download flaked.
 */
describe("which asset", () => {
  it("names the four targets the release workflow builds", () => {
    expect(assetName("darwin", "arm64")).toBe("metapass-agent-darwin-arm64");
    expect(assetName("linux", "x64")).toBe("metapass-agent-linux-x64");
  });

  it("🔴 refuses a target nothing is built for, instead of constructing a 404", () => {
    expect(() => assetName("win32", "x64")).toThrow(/no release binary is built for win32-x64/);
    expect(() => assetName("darwin", "ia32")).toThrow(UpgradeError);
  });
});

describe("which version is newer", () => {
  it("compares components numerically, not as text", () => {
    // 🔴 The whole point. "0.5.10" < "0.5.9" as strings, and the upgrade would stop being offered
    // exactly once the patch number reached double digits — silently, and only for some users.
    expect(isNewer("0.5.10", "0.5.9")).toBe(true);
    expect(isNewer("v0.5.10", "0.5.9")).toBe(true);
    expect(isNewer("0.9.0", "0.10.0")).toBe(false);
  });

  it("treats equal versions as not newer, both spellings", () => {
    expect(isNewer("v0.5.6", "0.5.6")).toBe(false);
  });

  it("handles a shorter version without treating the missing part as larger", () => {
    expect(isNewer("1.0", "1.0.0")).toBe(false);
    expect(isNewer("1.0.1", "1.0")).toBe(true);
  });

  it("🔴 refuses an unreadable version rather than scoring it zero", () => {
    // A version that parses as 0.0.0 would make every release look newer, or none.
    expect(() => parseVersion("abc")).toThrow(/cannot read/);
    expect(() => parseVersion("v1.x.3")).toThrow(/cannot read/);
  });
});

describe("what the command decides to do", () => {
  const released = ["SHA256SUMS", "SHA256SUMS.minisig", "metapass-agent-darwin-arm64", "install.sh"];
  const base = { currentVersion: "0.5.4", latestTag: "v0.5.6", latestAssets: released, platform: "darwin", arch: "arm64" };

  it("🔴 refuses to replace anything when this is npx, not the binary", () => {
    // There is no single file to replace; execPath is the user's node.
    const plan = planUpgrade({ ...base, sea: false });
    expect(plan.action).toBe("not-a-binary");
    expect(plan).toMatchObject({ message: expect.stringContaining("npx @metadium-did/platform-agent-js@latest") });
  });

  it("does nothing when already on the latest", () => {
    expect(planUpgrade({ ...base, sea: true, currentVersion: "0.5.6" })).toMatchObject({ action: "up-to-date" });
  });

  it("🔴 waits while the release has no files yet, instead of a bare 404", () => {
    // The release-binaries workflow runs on `published`: for a few minutes the release has no assets.
    const plan = planUpgrade({ ...base, sea: true, latestAssets: [] });
    expect(plan).toMatchObject({ action: "not-ready", to: "0.5.6" });
    expect(plan).toMatchObject({ missing: ["SHA256SUMS", "SHA256SUMS.minisig", "metapass-agent-darwin-arm64"] });
    expect(plan).toMatchObject({ message: expect.stringContaining("몇 분 뒤 다시 실행하세요") });
  });

  it("🔴 waits when only this target's binary is missing", () => {
    const plan = planUpgrade({ ...base, sea: true, latestAssets: released.filter((n) => !n.endsWith("darwin-arm64")) });
    expect(plan).toMatchObject({ action: "not-ready", missing: ["metapass-agent-darwin-arm64"] });
  });

  it("goes on to the signed download when the API gave no asset list", () => {
    expect(planUpgrade({ ...base, sea: true, latestAssets: null })).toMatchObject({ action: "replace" });
  });

  it("does not ask an up-to-date binary to wait for a release it does not need", () => {
    expect(planUpgrade({ ...base, sea: true, currentVersion: "0.5.6", latestAssets: [] })).toMatchObject({
      action: "up-to-date",
    });
  });

  it("plans a replacement with the target's asset", () => {
    expect(planUpgrade({ ...base, sea: true })).toMatchObject({
      action: "replace",
      from: "0.5.4",
      to: "0.5.6",
      asset: "metapass-agent-darwin-arm64",
    });
  });

  it("🔴 does not offer a downgrade when the release is older than the binary", () => {
    expect(planUpgrade({ ...base, sea: true, currentVersion: "0.6.0" })).toMatchObject({ action: "up-to-date" });
  });
});

describe("reading the signed checksum list", () => {
  const sums = [
    "1111111111111111111111111111111111111111111111111111111111111111  metapass-agent-linux-x64",
    "2222222222222222222222222222222222222222222222222222222222222222  metapass-agent-darwin-arm64",
    "3333333333333333333333333333333333333333333333333333333333333333  install.sh",
  ].join("\n");

  it("takes the line for this asset and not a prefix of another", () => {
    expect(checksumFor(sums, "metapass-agent-darwin-arm64")).toBe("2".repeat(64));
  });

  it("🔴 throws when the asset has no entry, rather than installing an unlisted file", () => {
    expect(() => checksumFor(sums, "metapass-agent-darwin-x64")).toThrow(/no entry for/);
  });
});

describe("what upgrade prints while it works", () => {
  // The real v0.5.6 list and signature (see minisign.test.ts), so the signature step passes for real.
  const root = join(import.meta.dirname, "..");
  const sums = readFileSync(join(root, "test/fixtures/SHA256SUMS.v0.5.6"), "utf8");
  const sig = readFileSync(join(root, "test/fixtures/SHA256SUMS.v0.5.6.minisig"), "utf8");
  const pub = readFileSync(join(root, "minisign.pub"), "utf8");

  it("prints every progress line in Korean, like the rest of the command", async () => {
    const lines: string[] = [];
    const io = {
      fetchText: async (url: string) => (url.endsWith(".minisig") ? sig : sums),
      // Not the real binary, so the run stops at the checksum: every line before it is printed.
      fetchBinary: async () => Buffer.from("not the release binary"),
      publicKeyTexts: [pub],
      log: (line: string) => lines.push(line),
    };
    const plan = { action: "replace" as const, from: "0.5.5", to: "0.5.6", asset: "metapass-agent-linux-x64", target: "linux-x64" };
    const dest = join(mkdtempSync(join(tmpdir(), "upgrade-")), "metapass-agent");
    await expect(downloadVerified(plan, dest, io)).rejects.toThrow(/checksum mismatch/);
    expect(lines.length, "signature fetched, signature verified, binary fetched").toBe(3);
    for (const line of lines) {
      expect(line, "a progress line went back to English").toMatch(/[가-힣]/);
    }
  });
});

describe("reading the latest release", () => {
  const fetchOf = (body: unknown) => ({ fetchText: async () => JSON.stringify(body) });

  it("returns the tag and the names of the files it has", async () => {
    const rel = await latestRelease(fetchOf({ tag_name: "v0.12.1", assets: [{ name: "SHA256SUMS", size: 370 }, { name: "install.sh" }] }));
    expect(rel).toEqual({ tag: "v0.12.1", assets: ["SHA256SUMS", "install.sh"] });
  });

  it("🔴 reads a missing assets field as unknown (null), not as an empty list", async () => {
    expect(await latestRelease(fetchOf({ tag_name: "v0.12.1" }))).toEqual({ tag: "v0.12.1", assets: null });
  });

  it("leaves out a file that is still uploading", async () => {
    const rel = await latestRelease(
      fetchOf({ tag_name: "v0.12.1", assets: [{ name: "SHA256SUMS", state: "uploaded" }, { name: "SHA256SUMS.minisig", state: "starter" }] }),
    );
    expect(rel.assets).toEqual(["SHA256SUMS"]);
  });

  it("skips an entry that is not an object instead of throwing", async () => {
    expect((await latestRelease(fetchOf({ tag_name: "v0.12.1", assets: [null, 7, { name: "SHA256SUMS" }] }))).assets).toEqual([
      "SHA256SUMS",
    ]);
  });

  it("reads a release with no assets yet as an empty list", async () => {
    expect(await latestRelease(fetchOf({ tag_name: "v0.12.1", assets: [] }))).toEqual({ tag: "v0.12.1", assets: [] });
  });
});
