import { describe, it, expect, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, existsSync, statSync, chmodSync, writeFileSync, readFileSync, readdirSync, symlinkSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join, dirname } from "node:path";
import { AgentKey } from "../src/key.js";
import {
  defaultKeyFile,
  loadStore,
  saveStore,
  openStore,
  loadKeychainStore,
  saveKeychainStore,
  storeKeyAccount,
  LEGACY_TOMBSTONE,
  TAKE_LEGACY_ENV,
  type ExecFn,
  type KeyStore,
} from "../src/keystore.js";

const dirs: string[] = [];
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "mpa-ks-"));
  dirs.push(d);
  return join(d, "key.json");
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  delete process.env.METAPASS_AGENT_KEY_FILE;
  delete process.env[TAKE_LEGACY_ENV];
});

describe("keystore (키 영속)", () => {
  it("save→load 라운드트립 + 같은 did:jwk 복원", async () => {
    const file = tmp();
    const key = await AgentKey.generate();
    saveStore(file, { privateJwk: key.exportPrivateJwk(), registrations: { "https://a": true } });

    const loaded = loadStore(file);
    expect(loaded?.registrations?.["https://a"]).toBe(true);
    const back = await AgentKey.fromPrivateJwk(loaded!.privateJwk);
    expect(back.did).toBe(key.did); // 재실행 시 같은 에이전트
  });

  it("파일 권한 0600(개인키 보호)", async () => {
    const file = tmp();
    const key = await AgentKey.generate();
    saveStore(file, { privateJwk: key.exportPrivateJwk() });
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it("없는 파일 → null", () => {
    expect(loadStore(tmp())).toBeNull();
  });

  it("defaultKeyFile — env 우선, 기본은 ~/.metapass-agent/key.json", () => {
    expect(defaultKeyFile()).toBe(join(homedir(), ".metapass-agent", "key.json"));
    process.env.METAPASS_AGENT_KEY_FILE = "/tmp/x/y.json";
    expect(defaultKeyFile()).toBe("/tmp/x/y.json");
  });

  it("느슨한 권한(0644)이면 로드 거부 — chmod 안내", async () => {
    const file = tmp();
    const key = await AgentKey.generate();
    saveStore(file, { privateJwk: key.exportPrivateJwk() });
    chmodSync(file, 0o644);
    expect(() => loadStore(file)).toThrow(/chmod 600/);
  });

  it("덮어쓰기 시에도 0600 보정(기존 모드 유지 방지)", async () => {
    const file = tmp();
    const key = await AgentKey.generate();
    saveStore(file, { privateJwk: key.exportPrivateJwk() });
    chmodSync(file, 0o644);
    saveStore(file, { privateJwk: key.exportPrivateJwk() });
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });
});

/**
 * 가짜 키체인 — security/secret-tool 계약(인자·stdin·종료코드)을 흉내낸다.
 * security: items by account; `-w` with no value reads stdin and keeps 128 bytes, exit 0 (as measured).
 * `argv` records every command line, so a test can look for secrets in it.
 */
function fakeKeychain(opts: { keep?: number } = {}): { exec: ExecFn; secrets: Map<string, string>; argv: string[] } {
  const secrets = new Map<string, string>();
  const argv: string[] = [];
  const exec: ExecFn = (cmd, args, input) => {
    argv.push([cmd, ...args].join(" "));
    if (cmd === "security") {
      const account = args[args.indexOf("-a") + 1];
      if (args[0] === "add-generic-password") {
        if (!args.includes("-U") && secrets.has(account)) return { status: 45, stdout: "", stderr: "already exists" };
        const w = args.indexOf("-w");
        const fromArgv = w < args.length - 1 ? args[w + 1] : undefined;
        const value = fromArgv ?? (input ?? "").split("\n")[0].slice(0, opts.keep ?? 128);
        secrets.set(account, value);
        return { status: 0, stdout: "", stderr: "" };
      }
      if (args[0] === "delete-generic-password") {
        return secrets.delete(account) ? { status: 0, stdout: "", stderr: "" } : { status: 44, stdout: "", stderr: "not found" };
      }
      const v = secrets.get(account);
      return v !== undefined ? { status: 0, stdout: v + "\n", stderr: "" } : { status: 44, stdout: "", stderr: "not found" };
    }
    if (cmd === "secret-tool") {
      if (args[0] === "store") {
        secrets.set("metapass-agent", input ?? "");
        return { status: 0, stdout: "", stderr: "" };
      }
      const v = secrets.get("metapass-agent");
      return v ? { status: 0, stdout: v, stderr: "" } : { status: 1, stdout: "", stderr: "" };
    }
    return { status: null, stdout: "", stderr: "" };
  };
  return { exec, secrets, argv };
}

describe("keychain 백엔드", () => {
  it("darwin(security) save→load 라운드트립, 미존재는 null", async () => {
    const { exec } = fakeKeychain();
    const key = await AgentKey.generate();
    const opts = { exec, platform: "darwin" as const, storeFile: tmp() };
    expect(loadKeychainStore(opts)).toBeNull();
    saveKeychainStore({ privateJwk: key.exportPrivateJwk(), registrations: { "https://a": true } }, opts);
    const loaded = loadKeychainStore(opts);
    expect(loaded?.registrations?.["https://a"]).toBe(true);
    expect((await AgentKey.fromPrivateJwk(loaded!.privateJwk)).did).toBe(key.did);
  });

  it("linux(secret-tool) — 비밀값은 stdin으로 전달", async () => {
    const { exec, secrets } = fakeKeychain();
    const key = await AgentKey.generate();
    const opts = { exec, platform: "linux" as const };
    const data: KeyStore = { privateJwk: key.exportPrivateJwk() };
    saveKeychainStore(data, opts);
    expect(secrets.get("metapass-agent")).toBe(JSON.stringify(data));
    expect(loadKeychainStore(opts)?.privateJwk.x).toBe(key.publicJwk.x);
  });

  it("도구 미설치(status null) → 안내 예외", () => {
    const exec: ExecFn = () => ({ status: null, stdout: "", stderr: "" });
    expect(() => loadKeychainStore({ exec, platform: "darwin" })).toThrow(/찾을 수 없습니다/);
  });

  it("openStore — 미지원 플랫폼 keychain 조기 거부, file 기본", () => {
    expect(() => openStore({ backend: "keychain", platform: "win32" })).toThrow(/미지원 플랫폼/);
    const s = openStore({ keyFile: tmp() });
    expect(s.backend).toBe("file");
    expect(s.load()).toBeNull();
  });
});

/** A store that exists but can't be read must never be answered with a new key (that replaces the agent's identity). */
describe("an unreadable key store is refused, never regenerated (metapass-saas F3, #44)", () => {
  const broken: [string, string][] = [
    ["a half-written file", '{"privateJwk":{"kty":"EC","crv":"P-256","x":"ab'],
    ["an empty file", ""],
    ["JSON without a key", '{"credentials":{}}'],
  ];

  it.each(broken)("file backend: %s — `did` fails and the file is left as it was", async (_name, content) => {
    const file = tmp();
    writeFileSync(file, content, { mode: 0o600 });
    const { main } = await import("../src/cli.js");
    await expect(main(["did", "--key-file", file])).rejects.toThrow(/새 키를 만들지 않습니다/);
    expect(readFileSync(file, "utf8"), "the unreadable file was overwritten").toBe(content);
  });

  it("keychain backend: an unparsable item is refused, not read as «no key»", () => {
    const exec: ExecFn = () => ({ status: 0, stdout: "not json", stderr: "" });
    expect(() => loadKeychainStore({ exec, platform: "darwin" })).toThrow(/새 키를 만들지 않습니다/);
  });

  it("a missing store is still «no key yet»", () => {
    expect(loadStore(tmp())).toBeNull();
  });

  it("save replaces the file whole and leaves no temp file behind", async () => {
    const file = tmp();
    const key = await AgentKey.generate();
    saveStore(file, { privateJwk: key.exportPrivateJwk() });
    saveStore(file, { privateJwk: key.exportPrivateJwk(), credentials: { a: "b" } });
    expect(loadStore(file)?.credentials).toEqual({ a: "b" });
    expect(readdirSync(join(file, "..")), "a temp file was left beside the key").toEqual(["key.json"]);
    if (process.platform !== "win32") expect(statSync(file).mode & 0o777).toBe(0o600);
  });
});

describe("a keychain that can't be read is not «no key» (metapass-saas, #47)", () => {
  const exit = (status: number, stderr = ""): ExecFn => () => ({ status, stdout: "", stderr });
  it.each([36, 128, 51])("macOS: security exit %i throws", (status) => {
    expect(() => loadKeychainStore({ exec: exit(status, "locked"), platform: "darwin" })).toThrow(/새 키를 만들지 않습니다/);
  });
  it("macOS: exit 44 (item not found) is «no key yet»", () => {
    expect(loadKeychainStore({ exec: exit(44, "could not be found"), platform: "darwin", storeFile: tmp() })).toBeNull();
  });
  it("Linux: secret-tool exit 1 with nothing on stderr is «no key yet»; with an error it throws", () => {
    expect(loadKeychainStore({ exec: exit(1), platform: "linux" })).toBeNull();
    expect(() => loadKeychainStore({ exec: exit(1, "Cannot autolaunch D-Bus"), platform: "linux" })).toThrow(/새 키를 만들지 않습니다/);
  });
});

describe("keychain migration from an unreadable key.json (metapass-saas, #47)", () => {
  it("throws and writes nothing to the keychain", async () => {
    const { migrateLegacyKeyFile } = await import("../src/cli.js");
    const file = tmp();
    writeFileSync(file, '{"privateJwk":', { mode: 0o600 });
    let saved = false;
    const keychain = { backend: "keychain" as const, location: "kc", load: () => null, save: () => { saved = true; } };
    expect(() => migrateLegacyKeyFile(keychain, file)).toThrow(/새 키를 만들지 않습니다/);
    expect(saved, "an unreadable key.json was migrated").toBe(false);
  });

  it("a readable key.json is migrated once", async () => {
    const { migrateLegacyKeyFile } = await import("../src/cli.js");
    const file = tmp();
    const key = await AgentKey.generate();
    saveStore(file, { privateJwk: key.exportPrivateJwk() });
    let saved: KeyStore | undefined;
    const keychain = { backend: "keychain" as const, location: "kc", load: () => saved ?? null, save: (s: KeyStore) => { saved = s; } };
    migrateLegacyKeyFile(keychain, file);
    expect(saved?.privateJwk).toEqual(key.exportPrivateJwk());
  });
});

/** Spec §19: no secret on a command line. macOS keeps only a store key in the keychain; the store is a sealed file. */
describe("macOS keychain: no secret in argv (spec §19)", () => {
  /** The directory named to take the pre-0.12 item. */
  const darwin = (exec: ExecFn) => {
    const storeFile = tmp();
    process.env[TAKE_LEGACY_ENV] = dirname(storeFile);
    return { exec, platform: "darwin" as const, storeFile };
  };

  it("no command line carries the store, the private key or the store key", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    const store: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk(), credentials: { "https://a": "vc~x~" } };
    saveKeychainStore(store, opts);
    saveKeychainStore(store, opts);
    expect(loadKeychainStore(opts)).toEqual(store);
    const storeKey = kc.secrets.get(storeKeyAccount(opts.storeFile))!;
    expect(storeKey, "the store key is not 32 bytes base64url").toMatch(/^[A-Za-z0-9_-]{43}$/);
    for (const line of kc.argv) {
      expect(line, "a secret went on the command line").not.toContain(storeKey);
      expect(line, "the private key went on the command line").not.toContain(String(store.privateJwk.d));
    }
  });

  it("the sealed file holds no plaintext, and a changed byte is refused, not read as «no key»", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    const store: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    saveKeychainStore(store, opts);
    const sealed = readFileSync(opts.storeFile, "utf8");
    expect(sealed, "the private key is readable in the file").not.toContain(String(store.privateJwk.d));
    if (process.platform !== "win32") expect(statSync(opts.storeFile).mode & 0o777).toBe(0o600);
    const s = JSON.parse(sealed);
    s.ct = (s.ct[0] === "A" ? "B" : "A") + s.ct.slice(1);
    writeFileSync(opts.storeFile, JSON.stringify(s), { mode: 0o600 });
    expect(() => loadKeychainStore(opts)).toThrow(/새 키를 만들지 않습니다/);
  });

  it("a store key that does not read back is refused, and the old item and file are left as they were", async () => {
    const kc = fakeKeychain({ keep: 20 });
    const opts = darwin(kc.exec);
    const old = JSON.stringify({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    kc.secrets.set("default", old);
    const next: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    expect(() => saveKeychainStore(next, opts)).toThrow(/다시 읽으니 다릅니다/);
    expect(kc.secrets.get("default"), "the old store was dropped").toBe(old);
    expect(existsSync(opts.storeFile), "a file sealed with an unconfirmed key was written").toBe(false);
    expect(kc.secrets.has(storeKeyAccount(opts.storeFile)), "the bad key was left in the keychain").toBe(false);
    expect(JSON.stringify(loadKeychainStore(opts)), "the old store can't be opened after the failed save").toBe(old);
  });

  it("an item from before 0.12 (the whole store) is read, then moved to the sealed file and replaced by a tombstone", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    const store: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk(), registrations: { "https://a": true } };
    kc.secrets.set("default", JSON.stringify(store));
    expect(loadKeychainStore(opts)).toEqual(store);
    saveKeychainStore(store, opts);
    expect(kc.secrets.get("default"), "the plaintext item was kept after the move").toBe(LEGACY_TOMBSTONE);
    expect(() => JSON.parse(LEGACY_TOMBSTONE), "an older binary would read the tombstone as a store").toThrow();
    expect(loadKeychainStore(opts)).toEqual(store);
  });

  it("a save that stopped after storing the key, before the file, still reads the old item", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    const store: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    kc.secrets.set("default", JSON.stringify(store));
    kc.secrets.set(storeKeyAccount(opts.storeFile), "k".repeat(43));
    expect(loadKeychainStore(opts)).toEqual(store);
  });

  it("the store key fits what security reads from stdin", async () => {
    const { SECURITY_PROMPT_MAX_BYTES } = await import("../src/keystore.js");
    const kc = fakeKeychain({ keep: SECURITY_PROMPT_MAX_BYTES });
    const opts = darwin(kc.exec);
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, opts);
    expect(kc.secrets.get(storeKeyAccount(opts.storeFile))!.length).toBeLessThanOrEqual(SECURITY_PROMPT_MAX_BYTES);
  });
});

/** A store key without its file, or a file without its key, is a store that can't be read, not «no key yet» (A2A security). */
describe("macOS keychain: a half pair is refused, never regenerated", () => {
  const darwin = (exec: ExecFn) => ({ exec, platform: "darwin" as const, storeFile: tmp() });

  it("the file without its key: refused, and the file is left as it was", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, opts);
    const sealed = readFileSync(opts.storeFile, "utf8");
    kc.secrets.delete(storeKeyAccount(opts.storeFile));
    expect(() => loadKeychainStore(opts)).toThrow(/새 키를 만들지 않습니다/);
    expect(readFileSync(opts.storeFile, "utf8")).toBe(sealed);
  });

  it("a save with the file but not its key: refused, and the file is left as it was", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, opts);
    const sealed = readFileSync(opts.storeFile, "utf8");
    kc.secrets.delete(storeKeyAccount(opts.storeFile));
    const next: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    expect(() => saveKeychainStore(next, opts)).toThrow(/새 키를 만들지 않습니다/);
    expect(readFileSync(opts.storeFile, "utf8"), "the sealed file was overwritten under a new key").toBe(sealed);
  });

  it("the key without its file, and no older item: refused", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, opts);
    rmSync(opts.storeFile);
    expect(() => loadKeychainStore(opts)).toThrow(/새 키를 만들지 않습니다/);
  });

  it("a tag cut to 4 bytes is refused", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, opts);
    const s = JSON.parse(readFileSync(opts.storeFile, "utf8"));
    s.tag = Buffer.from(s.tag, "base64url").subarray(0, 4).toString("base64url");
    writeFileSync(opts.storeFile, JSON.stringify(s), { mode: 0o600 });
    expect(() => loadKeychainStore(opts)).toThrow(/새 키를 만들지 않습니다/);
  });
});

/** `add` tells users to keep two agents in two key-file directories: each has its own store key (metapass-saas, #73). */
describe("macOS keychain: one store key per key-file directory", () => {
  const darwin = (exec: ExecFn) => ({ exec, platform: "darwin" as const, storeFile: join(tmp(), "..", "keychain-store.enc") });

  it("a second directory starts empty and leaves the first one's store as it was", async () => {
    const kc = fakeKeychain();
    const a = darwin(kc.exec);
    const b = darwin(kc.exec);
    const storeA: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    saveKeychainStore(storeA, a);
    expect(loadKeychainStore(b), "the second directory read the first one's store").toBeNull();
    const storeB: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    saveKeychainStore(storeB, b);
    expect(loadKeychainStore(a)).toEqual(storeA);
    expect(loadKeychainStore(b)).toEqual(storeB);
    expect(storeKeyAccount(a.storeFile)).not.toBe(storeKeyAccount(b.storeFile));
  });

  it("a key another first save made is used, never replaced", async () => {
    const kc = fakeKeychain();
    const opts = darwin(kc.exec);
    const theirs = "t".repeat(43);
    const inner = kc.exec;
    // Another process adds its key between this save's lookup and its add.
    let raced = false;
    const exec: ExecFn = (cmd, args, input) => {
      if (!raced && args[0] === "add-generic-password" && args.includes(storeKeyAccount(opts.storeFile))) {
        raced = true;
        kc.secrets.set(storeKeyAccount(opts.storeFile), theirs);
      }
      return inner(cmd, args, input);
    };
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, { ...opts, exec });
    expect(kc.secrets.get(storeKeyAccount(opts.storeFile)), "the other save's key was replaced").toBe(theirs);
    expect(loadKeychainStore({ ...opts, exec })).not.toBeNull();
  });

  it("the tombstone a newer save left is «no older store» for another directory", async () => {
    const kc = fakeKeychain();
    kc.secrets.set("default", LEGACY_TOMBSTONE);
    expect(loadKeychainStore(darwin(kc.exec))).toBeNull();
  });
});

describe("macOS keychain: the pre-0.12 item goes only to a directory that used it (A2A security)", () => {
  const fresh = (exec: ExecFn) => ({ exec, platform: "darwin" as const, storeFile: tmp() });

  it("a directory set up after the upgrade does not take it, and the item is left as it was", async () => {
    const kc = fakeKeychain();
    const old = JSON.stringify({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    kc.secrets.set("default", old);
    expect(() => loadKeychainStore(fresh(kc.exec))).toThrow(/새 키를 만들지 않습니다/);
    expect(kc.secrets.get("default")).toBe(old);
  });

  it("a first save leaves a tombstone even where there was no older item", async () => {
    const kc = fakeKeychain();
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, fresh(kc.exec));
    expect(kc.secrets.get("default"), "an older binary would read «no key» and make a new one").toBe(LEGACY_TOMBSTONE);
  });

  it("when another first save already sealed this directory, this one stops instead of overwriting it", async () => {
    const kc = fakeKeychain();
    const opts = fresh(kc.exec);
    const theirs: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    const inner = kc.exec;
    let raced = false;
    // The other process finishes its whole first save between this save's lookup and its add.
    const exec: ExecFn = (cmd, args, input) => {
      if (!raced && args[0] === "add-generic-password" && args.includes(storeKeyAccount(opts.storeFile))) {
        raced = true;
        saveKeychainStore(theirs, { ...opts, exec: inner });
      }
      return inner(cmd, args, input);
    };
    const mine: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    expect(() => saveKeychainStore(mine, { ...opts, exec })).toThrow(/다시 실행하세요/);
    expect(loadKeychainStore(opts), "the other save's store was overwritten").toEqual(theirs);
  });
});

describe("macOS keychain: an agent's directory whose shared pre-0.12 store went elsewhere (metapass-saas)", () => {
  const used = (exec: ExecFn) => {
    const storeFile = join(tmp(), "..", "keychain-store.enc");
    writeFileSync(join(storeFile, "..", "agent.json"), '{"rps":[{"alias":"a"}]}');
    return { exec, platform: "darwin" as const, storeFile };
  };
  for (const [label, legacy] of [["the tombstone", LEGACY_TOMBSTONE], ["no older item", null]] as const) {
    it(`an agent.json, no store and ${label}: refused, not a new key`, () => {
      const kc = fakeKeychain();
      if (legacy) kc.secrets.set("default", legacy);
      expect(() => loadKeychainStore(used(kc.exec))).toThrow(/agent\.json 은 있지만/);
    });
  }

  it("the same with a key file about to be moved in: «no store yet», so the move can run", async () => {
    const kc = fakeKeychain();
    kc.secrets.set("default", LEGACY_TOMBSTONE);
    const opts = used(kc.exec);
    const keyFile = join(opts.storeFile, "..", "key.json");
    saveStore(keyFile, { privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    expect(loadKeychainStore({ ...opts, keyFile })).toBeNull();
  });
});

/** The pre-0.12 item has no owner on record: it goes to the default directory, or to the one directory named. */
describe("macOS keychain: the pre-0.12 item goes to one directory, never by guessing", () => {
  const home = process.env.HOME;
  afterEach(() => { process.env.HOME = home; });
  const legacyIn = async (kc: ReturnType<typeof fakeKeychain>) => {
    const store: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk(), credentials: { "https://a": "vc~x~" } };
    kc.secrets.set("default", JSON.stringify(store));
    return store;
  };
  /** A home of its own, so the default directory is one the test owns. */
  const defaultDir = () => {
    process.env.HOME = dirname(tmp());
    expect(homedir(), "homedir() does not follow HOME here").toBe(process.env.HOME);
    return join(process.env.HOME, ".metapass-agent");
  };

  it("the default directory takes it with nothing set", async () => {
    const kc = fakeKeychain();
    const store = await legacyIn(kc);
    const opts = { exec: kc.exec, platform: "darwin" as const, storeFile: join(defaultDir(), "keychain-store.enc") };
    expect(loadKeychainStore(opts)).toEqual(store);
  });

  it("another directory with agent.json does not: it is told to name itself", async () => {
    const kc = fakeKeychain();
    await legacyIn(kc);
    defaultDir();
    const storeFile = tmp();
    writeFileSync(join(dirname(storeFile), "agent.json"), '{"rps":[{"alias":"a"}]}');
    expect(() => loadKeychainStore({ exec: kc.exec, platform: "darwin", storeFile }))
      .toThrow(`${TAKE_LEGACY_ENV}=${dirname(storeFile)}`);
    expect(kc.secrets.get("default"), "a refused load changed the item").not.toBe(LEGACY_TOMBSTONE);
  });

  it(`the directory named in ${TAKE_LEGACY_ENV} takes it, through a symlink too, and then the default one does not`, async () => {
    const kc = fakeKeychain();
    const store = await legacyIn(kc);
    const dflt = defaultDir();
    const storeFile = tmp();
    const link = join(dirname(dirname(storeFile)), `link-${Date.now()}`);
    symlinkSync(dirname(storeFile), link);
    dirs.push(link);
    process.env[TAKE_LEGACY_ENV] = link;
    expect(loadKeychainStore({ exec: kc.exec, platform: "darwin", storeFile })).toEqual(store);
    mkdirSync(dflt, { recursive: true });
    expect(() => loadKeychainStore({ exec: kc.exec, platform: "darwin", storeFile: join(dflt, "keychain-store.enc") }))
      .toThrow(new RegExp(TAKE_LEGACY_ENV));
  });

  it(`${TAKE_LEGACY_ENV}=1 names no directory`, async () => {
    const kc = fakeKeychain();
    await legacyIn(kc);
    defaultDir();
    process.env[TAKE_LEGACY_ENV] = "1";
    expect(() => loadKeychainStore({ exec: kc.exec, platform: "darwin", storeFile: tmp() })).toThrow(/새 키를 만들지 않습니다/);
  });

  it("a key.json with the item's key: the item is taken (it has the credentials), then tombstoned (metapass-saas)", async () => {
    const kc = fakeKeychain();
    const store = await legacyIn(kc);
    const keyFile = join(defaultDir(), "key.json");
    saveStore(keyFile, { privateJwk: store.privateJwk });
    const opts = { exec: kc.exec, platform: "darwin" as const, storeFile: join(dirname(keyFile), "keychain-store.enc"), keyFile };
    const loaded = loadKeychainStore(opts);
    expect(loaded, "the stale key.json won over the item").toEqual(store);
    saveKeychainStore(loaded!, opts);
    expect(kc.secrets.get("default"), "the item was left for another directory to take").toBe(LEGACY_TOMBSTONE);
  });

  it("a key.json with another key, in the default directory: «no store yet», and the item is left", async () => {
    const kc = fakeKeychain();
    const theirs = await legacyIn(kc);
    const keyFile = join(defaultDir(), "key.json");
    saveStore(keyFile, { privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    const opts = { exec: kc.exec, platform: "darwin" as const, storeFile: join(dirname(keyFile), "keychain-store.enc"), keyFile };
    expect(loadKeychainStore(opts)).toBeNull();
    expect(kc.secrets.get("default")).toBe(JSON.stringify(theirs));
  });
});

/** The pre-0.12 item belongs to the directory that used it: no other directory takes it or tombstones it (A2A security). */
describe("macOS keychain: a live pre-0.12 item is left to its owner", () => {
  it("a file-backend directory moving to the keychain gets «no store yet» (its key.json moves in) and leaves the item", async () => {
    const kc = fakeKeychain();
    const theirs = JSON.stringify({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    kc.secrets.set("default", theirs);
    const keyFile = tmp();
    writeFileSync(join(keyFile, "..", "agent.json"), '{"rps":[{"alias":"b"}]}');
    const mine: KeyStore = { privateJwk: (await AgentKey.generate()).exportPrivateJwk() };
    saveStore(keyFile, mine);
    const opts = { exec: kc.exec, platform: "darwin" as const, storeFile: join(keyFile, "..", "keychain-store.enc"), keyFile };
    expect(loadKeychainStore(opts), "it took another directory's store").toBeNull();
    saveKeychainStore(mine, opts);
    expect(kc.secrets.get("default"), "another directory's store was tombstoned").toBe(theirs);
    expect(loadKeychainStore(opts)).toEqual(mine);
    // As the README advises: the key file goes once moved. A later save still leaves the item (A2A security).
    rmSync(keyFile);
    saveKeychainStore(mine, opts);
    expect(kc.secrets.get("default"), "a save after key.json was deleted tombstoned another directory's store").toBe(theirs);
  });

  it("a save from the directory the item goes to, with another key, does not tombstone it either", async () => {
    const kc = fakeKeychain();
    const theirs = JSON.stringify({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    kc.secrets.set("default", theirs);
    const storeFile = join(tmp(), "..", "keychain-store.enc");
    process.env[TAKE_LEGACY_ENV] = dirname(storeFile);
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, { exec: kc.exec, platform: "darwin", storeFile });
    expect(kc.secrets.get("default")).toBe(theirs);
  });

  it("a save from a directory that may not take the item does not tombstone it", async () => {
    const kc = fakeKeychain();
    const theirs = JSON.stringify({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() });
    kc.secrets.set("default", theirs);
    const opts = { exec: kc.exec, platform: "darwin" as const, storeFile: join(tmp(), "..", "keychain-store.enc") };
    saveKeychainStore({ privateJwk: (await AgentKey.generate()).exportPrivateJwk() }, opts);
    expect(kc.secrets.get("default")).toBe(theirs);
  });
});
