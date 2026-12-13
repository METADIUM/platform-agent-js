/**
 * 에이전트 키 로컬 영속 — 최초 1회 생성 후 재사용(재실행마다 새 did:jwk 방지).
 *
 * 백엔드 2종(`openStore`):
 * - `file`(기본): `~/.metapass-agent/key.json`(파일 0600, 기본 디렉터리 0700).
 *   로드 시 권한 검사 — 소유자 외 접근 가능(0600 아님)이면 ssh처럼 **거부**한다.
 * - `keychain`: OS 자격증명 저장소(macOS Keychain `security` / Linux libsecret `secret-tool`).
 *   평문 파일을 남기지 않는다. 기존 key.json이 있으면 최초 1회 자동 이관.
 *   macOS 는 키체인에 32바이트 키만 두고, 저장소는 그 키로 봉인한 `keychain-store.enc` 에 둔다
 *   (`security` 는 큰 값을 명령줄로만 받는다 — spec §19 «no secrets in argv»).
 *
 * 개인키는 저장소에만 있고 네트워크로 나가지 않는다.
 */
import { homedir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { spawnSync, type SpawnSyncOptionsWithStringEncoding } from "node:child_process";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import type { JWK } from "jose";

export interface KeyStore {
  /** 에이전트 개인 JWK(ES256/P-256). */
  privateJwk: JWK;
  /** URL별 등록 여부 — 재등록 스킵 판단. */
  registrations?: Record<string, boolean>;
  /** URL별 회수한 위임 VC(SD-JWT VC) — 프록시/세션 재기동 시 재회수 방지. */
  credentials?: Record<string, string>;
  /** URL별, an RP refused this VC with §11.1 `keep`: not presented again while it is the stored one. */
  held?: Record<string, HeldCredential>;
  /** URL별, VCs an RP refused with §11.1 `drop` (digest, and the VC's `exp` to forget it by); pickup would hand them back. */
  dropped?: Record<string, DroppedVc[]>;
  /** URL별, the user's names for routes (§15): default route (first scope) → name. */
  routeNames?: Record<string, Record<string, string>>;
}

export interface DroppedVc {
  digest: string;
  /** The VC's `exp` (epoch s), or null when it has none; kept until then, so the list is bounded by live VCs. */
  exp: number | null;
}

export interface HeldCredential {
  credential: string;
  reason: string;
  keys: string[];
  keysTotal?: number;
}

/** 기본 키 파일 경로. `METAPASS_AGENT_KEY_FILE` 우선. */
export function defaultKeyFile(): string {
  return process.env.METAPASS_AGENT_KEY_FILE || join(homedir(), ".metapass-agent", "key.json");
}

/** 소유자 외 접근 가능한 권한이면 거부(개인키 파일) — Windows는 POSIX 모드가 없어 스킵. */
function assertOwnerOnly(file: string): void {
  if (process.platform === "win32") return;
  const mode = statSync(file).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `키 파일 권한이 안전하지 않습니다: ${file} (0${mode.toString(8)}) — 소유자 외 읽기/쓰기 가능. ` +
        `'chmod 600 ${file}' 후 다시 실행하세요`,
    );
  }
}

/** A store that exists but can't be read. Never answered with a new key: that would replace the agent's identity. */
export class KeyStoreUnreadable extends Error {
  /** The store's tool failed (a locked keychain, no D-Bus yet at boot), not its content: a later try may succeed. */
  constructor(message: string, readonly retryable = false) {
    super(message);
  }
}

function parseStore(raw: string, where: string): KeyStore {
  let s: unknown;
  try {
    s = JSON.parse(raw);
  } catch {
    throw unreadable(where, "JSON 이 아닙니다");
  }
  if (!s || typeof s !== "object" || !(s as KeyStore).privateJwk) throw unreadable(where, "privateJwk 가 없습니다");
  return s as KeyStore;
}

function unreadable(where: string, why: string, retryable = false): KeyStoreUnreadable {
  return new KeyStoreUnreadable(
    `키 저장소를 읽을 수 없습니다(${where}): ${why}. 새 키를 만들지 않습니다 — 에이전트 신원과 위임이 사라집니다. ` +
      "백업에서 복구하거나, 새 에이전트로 시작하려면 그 항목을 치운 뒤 다시 실행하세요",
    retryable,
  );
}

export function loadStore(file: string): KeyStore | null {
  if (!existsSync(file)) return null;
  assertOwnerOnly(file);
  return parseStore(readFileSync(file, "utf8"), file);
}

export function saveStore(file: string, store: KeyStore): void {
  writeOwnerOnly(file, JSON.stringify(store));
}

/** Creates the directory; the default one (~/.metapass-agent) is 0700. Returns whether it is the default one. */
function ensureDir(dir: string): boolean {
  const isDefaultDir = dir === join(homedir(), ".metapass-agent");
  mkdirSync(dir, { recursive: true, mode: isDefaultDir ? 0o700 : undefined });
  return isDefaultDir;
}

function writeOwnerOnly(file: string, content: string): void {
  // 기본 디렉터리(~/.metapass-agent)는 0700 — 사용자 지정 경로의 상위는 공용 디렉터리(/tmp 등)일 수
  // 있으므로 손대지 않는다(파일 0600으로 내용은 보호됨).
  const dir = dirname(file);
  const isDefaultDir = ensureDir(dir);
  // Write beside it, then rename: a reader (or a crash) never sees a half-written key file.
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(tmp, content, { mode: 0o600 });
    if (process.platform !== "win32") chmodSync(tmp, 0o600);
    renameSync(tmp, file);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
  if (process.platform !== "win32" && isDefaultDir) chmodSync(dir, 0o700); // 구버전(0755)으로 만들어진 기본 디렉터리 보정
}

// ── OS 키체인 백엔드 (macOS security / Linux secret-tool) ──────────────────────

/** 외부 명령 실행 훅 — 테스트에서 가짜 키체인으로 대체 가능. */
export type ExecFn = (
  cmd: string,
  args: string[],
  input?: string,
) => { status: number | null; stdout: string; stderr: string };

/** `spawnSync` honours `detached` (setsid) though its type omits it. Without it, a run from a terminal hung (2026-12-13). */
export const SPAWN_NO_TTY = { encoding: "utf8", detached: true } as const;

const defaultExec: ExecFn = (cmd, args, input) => {
  // detached = a new session with no controlling terminal: `security … -w` then reads the secret from stdin.
  // With a terminal it reads /dev/tty instead and waits for a person (measured 2026-12-13).
  const r = spawnSync(cmd, args, { ...SPAWN_NO_TTY, input } as SpawnSyncOptionsWithStringEncoding);
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
};

const KEYCHAIN_SERVICE = "metapass-agent";
/** Before 0.12: the whole store as JSON, written with `-w <json>` on the command line. Read, then removed. */
const LEGACY_ACCOUNT = "default";
/** macOS: the key a directory's store file is sealed with, one per directory. The store never goes through `security`. */
const STORE_KEY_PREFIX = "store-key:";
/** What a newer save leaves in the legacy item: not JSON, so an older binary refuses it instead of making a new key. */
export const LEGACY_TOMBSTONE = "moved: metapass-agent 0.12+ keeps this store sealed in keychain-store.enc; do not downgrade";
/** errSecDuplicateItem, from `security add-generic-password` without -U (measured 2026-12-13). */
const SECURITY_DUPLICATE_ITEM = 45;
/** `security … -w` reading stdin keeps 128 bytes and drops the rest, with exit 0 (measured 2026-12-13). */
export const SECURITY_PROMPT_MAX_BYTES = 128;
/** 32 random bytes, base64url. */
const STORE_KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SEALED_AAD = Buffer.from("metapass-agent keychain-store v1");

export interface KeychainOptions {
  exec?: ExecFn;
  /** 대상 플랫폼(기본 process.platform) — 테스트용. */
  platform?: NodeJS.Platform;
  /** macOS: the sealed store file. Default `keychain-store.enc` beside the default key file. */
  storeFile?: string;
  /** The file backend's key file. While it exists, the CLI moves it into this store, so «no store yet» is right. */
  keyFile?: string;
}

function defaultSealedFile(): string {
  return join(dirname(defaultKeyFile()), "keychain-store.enc");
}

function toolMissing(cmd: string): Error {
  return new Error(`키체인 도구(${cmd})를 찾을 수 없습니다 — file 백엔드를 사용하거나 도구를 설치하세요`);
}

function assertSupported(platform: NodeJS.Platform): void {
  if (platform !== "darwin" && platform !== "linux") {
    throw new Error(`keychain 백엔드 미지원 플랫폼: ${platform} — file 백엔드를 사용하세요`);
  }
}

/** macOS `find-generic-password`: the value, null for «no such item» (44), or a throw for anything else. */
function securityFind(exec: ExecFn, account: string): string | null {
  const r = exec("security", ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"]);
  if (r.status === null) throw toolMissing("security");
  // Only 44 (errSecItemNotFound) means «none». A locked or denied keychain (36, 128, …) must not read as
  // «no key», or a new key would replace it (metapass-saas).
  if (r.status === 44) return null;
  if (r.status !== 0) throw unreadable(`security exit ${r.status}`, r.stderr.trim() || "키체인 오류", true);
  return r.stdout.replace(/\n$/, "");
}

function seal(key: Buffer, store: KeyStore): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(SEALED_AAD);
  const ct = Buffer.concat([c.update(JSON.stringify(store), "utf8"), c.final()]);
  return JSON.stringify({ v: 1, iv: iv.toString("base64url"), ct: ct.toString("base64url"), tag: c.getAuthTag().toString("base64url") });
}

function unseal(key: Buffer, raw: string, where: string): KeyStore {
  let plain: string;
  try {
    const s = JSON.parse(raw) as { v?: unknown; iv?: string; ct?: string; tag?: string };
    if (s.v !== 1 || !s.iv || !s.ct || !s.tag) throw new Error("format");
    const iv = Buffer.from(s.iv, "base64url");
    const tag = Buffer.from(s.tag, "base64url");
    // Node takes a GCM tag as short as 4 bytes unless told the length: a cut tag would be far easier to forge.
    if (iv.length !== 12 || tag.length !== 16) throw new Error("format");
    const d = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    d.setAAD(SEALED_AAD);
    d.setAuthTag(tag);
    plain = Buffer.concat([d.update(Buffer.from(s.ct, "base64url")), d.final()]).toString("utf8");
  } catch {
    throw unreadable(where, "키체인의 키로 열 수 없습니다(파일 손상 또는 다른 키)");
  }
  return parseStore(plain, where);
}

/**
 * The keychain account of a key-file directory's store key. Two agents in two directories (as `add` tells users to
 * do) each have their own; the directory is resolved through symlinks so one directory has one name.
 */
export function storeKeyAccount(file: string): string {
  const dir = dirname(resolve(file));
  const real = existsSync(dir) ? realpathSync(dir) : dir;
  return `${STORE_KEY_PREFIX}${createHash("sha256").update(real).digest("hex").slice(0, 16)}`;
}

function readStoreKey(exec: ExecFn, account: string): string | null {
  const k = securityFind(exec, account);
  if (k !== null && !STORE_KEY_PATTERN.test(k)) throw unreadable(`macOS Keychain(${KEYCHAIN_SERVICE}/${account})`, "키 형식이 아닙니다");
  return k;
}

/** Names the one directory that takes the pre-0.12 item, when it is not the default one. */
export const TAKE_LEGACY_ENV = "METAPASS_AGENT_TAKE_LEGACY_KEYCHAIN";

function realDir(dir: string): string {
  return existsSync(dir) ? realpathSync(dir) : resolve(dir);
}

/**
 * The pre-0.12 item has no owner on record. It goes to one directory: the one named in TAKE_LEGACY_ENV, or else the
 * default one. No guessing from what else is in a directory (spec §19).
 */
function legacyGoesTo(dir: string): boolean {
  return realDir(process.env[TAKE_LEGACY_ENV] || join(homedir(), ".metapass-agent")) === realDir(dir);
}

/** The same agent key: then the pre-0.12 item and this store are one identity. */
function sameKey(a: KeyStore | null, b: KeyStore | null): boolean {
  const da = a?.privateJwk.d;
  return typeof da === "string" && da === b?.privateJwk.d && a?.privateJwk.crv === b?.privateJwk.crv;
}

function parseOrNull(raw: string): KeyStore | null {
  try {
    return parseStore(raw.trim(), "security");
  } catch {
    return null;
  }
}

function loadDarwin(exec: ExecFn, file: string, keyFile?: string): KeyStore | null {
  const account = storeKeyAccount(file);
  const k = readStoreKey(exec, account);
  const hasFile = existsSync(file);
  if (k !== null && hasFile) {
    assertOwnerOnly(file);
    return unseal(Buffer.from(k, "base64url"), readFileSync(file, "utf8"), file);
  }
  if (k === null && hasFile) {
    // Saving now would seal a new store over this file with a new key.
    throw unreadable(file, `봉인 파일은 있지만 키체인에 그 키(${account})가 없습니다. 디렉터리를 옮겼다면 원래 위치로 되돌리세요`);
  }
  // A save that stopped between storing the key and writing the file leaves the legacy item in place: read that.
  const dir = dirname(resolve(file));
  const raw = securityFind(exec, LEGACY_ACCOUNT);
  const own = keyFile ? loadStore(keyFile) : null;
  if (raw !== null && raw !== LEGACY_TOMBSTONE) {
    // A key file is moved in. Same key as the item: the item is the newer copy of it (credentials), so take that.
    // Another key: the item is another agent's and stays (metapass-saas).
    if (own) return sameKey(own, parseOrNull(raw)) ? parseStore(raw.trim(), "security") : null;
    if (!legacyGoesTo(dir)) {
      throw unreadable(file, "예전 버전의 키체인 저장소가 남아 있습니다. 기본 디렉터리가 아닌 곳에서는 옮겨 오지 않습니다. " +
        `이 디렉터리가 그것을 쓰던 곳이면 ${TAKE_LEGACY_ENV}=${dir} 로 한 번 실행하세요`);
    }
    return parseStore(raw.trim(), "security");
  }
  if (k !== null) {
    throw unreadable(file, `키체인에 이 디렉터리의 키(${account})는 있지만 봉인 파일이 없습니다. 백업에서 파일을 복구하세요`);
  }
  // Nothing here, but an agent ran here (agent.json, RPs bound to its key): a new key would orphan those RPs
  // (metapass-saas). A key file about to be moved in is fine.
  if (!own && existsSync(join(dir, "agent.json"))) {
    throw unreadable(file, "agent.json 은 있지만 이 디렉터리의 에이전트 저장소가 없습니다" +
      (raw === LEGACY_TOMBSTONE ? ". 예전 버전의 공용 키체인 저장소는 다른 디렉터리로 이미 옮겨졌습니다" : ""));
  }
  return null;
}

function saveDarwin(exec: ExecFn, file: string, store: KeyStore): void {
  ensureDir(dirname(file)); // before naming the account, so the name comes from the directory's real path
  const account = storeKeyAccount(file);
  let k = readStoreKey(exec, account);
  if (k === null) {
    if (existsSync(file)) throw unreadable(file, `봉인 파일은 있지만 키체인에 그 키(${account})가 없습니다`);
    const mine = randomBytes(32).toString("base64url");
    if (Buffer.byteLength(mine) > SECURITY_PROMPT_MAX_BYTES) throw new Error("store key longer than security reads");
    // No -U: a key another save just made is never replaced (it may already seal a file). `-w` last, no value:
    // security reads it (twice) from stdin, so nothing secret is on the command line.
    const w = exec("security", ["add-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"], `${mine}\n${mine}\n`);
    if (w.status === null) throw toolMissing("security");
    if (w.status === SECURITY_DUPLICATE_ITEM) {
      k = readStoreKey(exec, account);
      if (k === null) throw new Error("키체인 저장 실패: 다른 저장이 만든 키를 읽을 수 없습니다. 다시 실행하세요");
      // That save may already have sealed its store here: overwriting it would drop its agent key.
      if (existsSync(file)) throw new Error("키체인 저장 실패: 다른 실행이 방금 이 디렉터리를 설정했습니다. 다시 실행하세요");
    } else if (w.status !== 0) {
      throw new Error(`키체인 저장 실패(security exit ${w.status}): ${w.stderr.trim()}`);
    } else if (securityFind(exec, account) !== mine) {
      // security exits 0 even when it kept only part of what it read. Take back what was written, or the next
      // load stops at the bad key before it reaches the older item.
      exec("security", ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account]);
      throw new Error("키체인 저장 실패: 저장한 키를 다시 읽으니 다릅니다. 기존 저장소는 그대로 두었습니다");
    } else {
      k = mine;
    }
  }
  writeOwnerOnly(file, seal(Buffer.from(k, "base64url"), store));
  // Only now, with the sealed file in place, replace the plaintext copy an older version kept, or set one where there
  // was none. A tombstone, not a delete: an older binary then refuses («not JSON») instead of reading «no key» and
  // making a new agent key.
  // A pre-0.12 item with another key is another agent's: left as it is, whatever is in this directory now (A2A security).
  const legacyNow = securityFind(exec, LEGACY_ACCOUNT);
  if (legacyNow === null || (legacyNow !== LEGACY_TOMBSTONE && sameKey(parseOrNull(legacyNow), store))) {
    const t = exec("security", ["add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", LEGACY_ACCOUNT, "-w", LEGACY_TOMBSTONE]);
    if (t.status !== 0) {
      throw new Error(`저장은 했지만 예전 키체인 항목(${KEYCHAIN_SERVICE}/${LEGACY_ACCOUNT})을 바꾸지 못했습니다(exit ${t.status}): ${t.stderr.trim()}`);
    }
  }
}

export function loadKeychainStore(opts: KeychainOptions = {}): KeyStore | null {
  const exec = opts.exec ?? defaultExec;
  const platform = opts.platform ?? process.platform;
  assertSupported(platform);
  if (platform === "darwin") return loadDarwin(exec, opts.storeFile ?? defaultSealedFile(), opts.keyFile);
  const r = exec("secret-tool", ["lookup", "service", KEYCHAIN_SERVICE, "account", LEGACY_ACCOUNT]);
  if (r.status === null) throw toolMissing("secret-tool");
  // secret-tool: 1 with nothing on stderr is «no such item»; with an error (no D-Bus yet at boot) it is a failure.
  if (r.status === 1 && !r.stderr.trim()) return null;
  if (r.status !== 0) throw unreadable(`secret-tool exit ${r.status}`, r.stderr.trim() || "키체인 오류", true);
  return parseStore(r.stdout.trim(), "secret-tool");
}

export function saveKeychainStore(store: KeyStore, opts: KeychainOptions = {}): void {
  const exec = opts.exec ?? defaultExec;
  const platform = opts.platform ?? process.platform;
  assertSupported(platform);
  if (platform === "darwin") return saveDarwin(exec, opts.storeFile ?? defaultSealedFile(), store);
  // secret-tool reads the secret from stdin.
  const r = exec("secret-tool", ["store", `--label=${KEYCHAIN_SERVICE}`, "service", KEYCHAIN_SERVICE, "account", LEGACY_ACCOUNT], JSON.stringify(store));
  if (r.status === null) throw toolMissing("secret-tool");
  if (r.status !== 0) throw new Error(`키체인 저장 실패(secret-tool exit ${r.status}): ${r.stderr.trim()}`);
}

// ── 통합 저장소 (CLI가 사용) ─────────────────────────────────────────────────

export type StoreBackendName = "file" | "keychain";

/** 백엔드 중립 저장소 — CLI/라이브러리는 load/save만 호출한다. */
export interface AgentStore {
  backend: StoreBackendName;
  /** 사람이 읽는 위치 표시(안내 메시지용). */
  location: string;
  load(): KeyStore | null;
  save(store: KeyStore): void;
}

export interface OpenStoreOptions {
  /** 미지정 시 env `METAPASS_AGENT_KEY_BACKEND`, 그다음 "file". */
  backend?: string;
  /** file 백엔드 경로(기본 defaultKeyFile()). */
  keyFile?: string;
  exec?: ExecFn;
  platform?: NodeJS.Platform;
}

export function openStore(opts: OpenStoreOptions = {}): AgentStore {
  const name = (opts.backend || process.env.METAPASS_AGENT_KEY_BACKEND || "file") as StoreBackendName;
  if (name === "keychain") {
    const platform = opts.platform ?? process.platform;
    assertSupported(platform); // 미지원 플랫폼 조기 거부
    const storeFile = join(dirname(opts.keyFile || defaultKeyFile()), "keychain-store.enc");
    const kc: KeychainOptions = { exec: opts.exec, platform, storeFile, keyFile: opts.keyFile || defaultKeyFile() };
    return {
      backend: "keychain",
      location:
        platform === "darwin"
          ? `macOS Keychain(${KEYCHAIN_SERVICE}) + ${storeFile}`
          : `libsecret(${KEYCHAIN_SERVICE})`,
      load: () => loadKeychainStore(kc),
      save: (s) => saveKeychainStore(s, kc),
    };
  }
  if (name !== "file") {
    throw new Error(`알 수 없는 키 백엔드: ${name} (file | keychain)`);
  }
  const file = opts.keyFile || defaultKeyFile();
  return {
    backend: "file",
    location: file,
    load: () => loadStore(file),
    save: (s) => saveStore(file, s),
  };
}
