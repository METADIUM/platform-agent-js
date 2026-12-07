/**
 * 데몬 설정(agent.json)과 로컬 인증 토큰(proxy-token) — doc26 §2-2·§2-5.
 *
 * - `agent.json` — 비밀 아님: `{port?, rps:[{alias,url,mcpPath?}]}`. port는 최초 `up`이
 *   자동 배정(8787부터 빈 포트) 후 고정 — 다중 계정 서버에서 사용자별 포트가 자연히 갈린다.
 * - `proxy-token` — 비밀(0600): 데몬의 모든 요청이 요구하는 로컬 Bearer. 같은 호스트의
 *   다른 계정/프로세스가 에이전트 권한(위임)을 도용하는 경로를 차단한다.
 *   **비밀은 argv·유닛 env에 싣지 않는다** — 항상 이 파일에서 런타임에 읽는다.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export interface DaemonRp {
  alias: string;
  url: string;
  /** RP MCP 경로 (기본 /api/mcp). */
  mcpPath?: string;
  /** Set for an RP that serves `/1` (spec §10): the verifier that exchanges the VC for a session token (§9). */
  verifierUrl?: string;
  /** This RP's alias in the verifier's registry (the `/agent/token` body's `rp`). */
  verifierRp?: string;
  /** §8 pickup path under `url`, from the verifier's signed registry entry (§17). Absent on older configs: the default. */
  pickupPath?: string;
}

const trimSlash = (u: string | undefined): string | undefined => u?.replace(/\/+$/, "");

/**
 * The entry already using this RP URL for another gate (a different verifier, or another registry alias there).
 * Stored delegations are keyed by RP URL, so two such entries would present each other's VCs, and a refusal at one gate
 * would delete the other's (2026-12-01: a testnet alias deleted the mainnet delegation of the same agent).
 */
export function gateSharingStore(
  rps: readonly DaemonRp[],
  candidate: { alias: string; url: string; verifierUrl?: string; verifierRp?: string },
): DaemonRp | undefined {
  return rps.find(
    (r) =>
      r.alias !== candidate.alias &&
      r.url === candidate.url &&
      (trimSlash(r.verifierUrl) !== trimSlash(candidate.verifierUrl) ||
        (r.verifierRp ?? r.alias) !== (candidate.verifierRp ?? candidate.alias)),
  );
}

/** The entries `up` starts, in config order, and the later ones it leaves out because an earlier one shares their store. */
export function splitSharingStore(rps: readonly DaemonRp[]): {
  start: DaemonRp[];
  skipped: Array<{ rp: DaemonRp; clash: DaemonRp }>;
} {
  const start: DaemonRp[] = [];
  const skipped: Array<{ rp: DaemonRp; clash: DaemonRp }> = [];
  for (const rp of rps) {
    const clash = gateSharingStore(start, rp);
    if (clash) skipped.push({ rp, clash });
    else start.push(rp);
  }
  return { start, skipped };
}

/** Paths an RP serves when its config names none. Mutable so a test can show the assembly reads it. */
export const DEFAULT_RP_PATHS: { mcpPath: string } = { mcpPath: "/api/mcp" };

export interface DaemonConfig {
  /** 최초 up이 배정한 리슨 포트(이후 고정). */
  port?: number;
  rps: DaemonRp[];
}

/** 설정 디렉터리 = 키 파일과 같은 곳 (기본 ~/.metapass-agent). */
export function configDir(keyFile: string): string {
  return dirname(keyFile);
}

function configFile(dir: string): string {
  return join(dir, "agent.json");
}

export function tokenFile(dir: string): string {
  return join(dir, "proxy-token");
}

/** The daemon's log may carry what a service prints: owner-only, created or tightened before the unit starts. */
export function prepareLogFile(path: string): void {
  closeSync(openSync(path, "a", 0o600));
  chmodSync(path, 0o600);
}

/** The token as a shell reference to its 0600 file, for output that lands in a log (a service's stdout). */
export function tokenRef(dir: string): string {
  return `$(cat '${tokenFile(dir).replace(/'/g, "'\\''")}')`;
}

export function loadConfig(dir: string): DaemonConfig {
  const path = configFile(dir);
  if (!existsSync(path)) return { rps: [] };
  const parsed = JSON.parse(readFileSync(path, "utf8")) as DaemonConfig;
  return { port: parsed.port, rps: Array.isArray(parsed.rps) ? parsed.rps : [] };
}

export function saveConfig(dir: string, cfg: DaemonConfig): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(configFile(dir), JSON.stringify(cfg, null, 2) + "\n");
}

/** URL 호스트 첫 라벨 → alias (`briefick.cplabs.io` → `briefick`). */
export function aliasFromUrl(url: string): string {
  const host = new URL(url).hostname;
  return host.split(".")[0].toLowerCase().replace(/[^a-z0-9-]/g, "");
}

/**
 * 로컬 토큰 확보 — 없으면 32B 생성(0600). POSIX에서 그룹/기타 읽기 권한이 열려 있으면
 * **기동 거부(fail-closed)** — 토큰이 방어 수단이므로 권한이 전제다(doc26 §2-5).
 */
export function ensureToken(dir: string): string {
  const path = tokenFile(dir);
  if (existsSync(path)) {
    assertOwnerOnly(path);
    return readFileSync(path, "utf8").trim();
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const token = randomBytes(32).toString("base64url");
  writeFileSync(path, token + "\n", { mode: 0o600 });
  return token;
}

/** The token as the file holds it now, read-only: throws if it's missing or not owner-only (the daemon refuses then). */
export function readToken(dir: string): string {
  const path = tokenFile(dir);
  assertOwnerOnly(path);
  return readFileSync(path, "utf8").trim();
}

/** 토큰 회전 — 새 토큰 저장 후 반환. ⚠ 데몬당 1개라 회전 즉시 전 RP의 MCP 등록이 401. */
export function rotateToken(dir: string): string {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const token = randomBytes(32).toString("base64url");
  // Written beside it and renamed over it: the daemon reads the file per request, so it must never see it half-written.
  const tmp = `${tokenFile(dir)}.${process.pid}.tmp`;
  writeFileSync(tmp, token + "\n", { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, tokenFile(dir));
  return token;
}

/** POSIX 소유자 전용 권한 강제 — 비POSIX(Windows)는 통과. */
export function assertOwnerOnly(path: string): void {
  if (process.platform === "win32") return;
  const mode = statSync(path).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `권한 거부(fail-closed): ${path} 가 소유자 전용이 아닙니다(현재 ${mode.toString(8)}) — ` +
        `chmod 600 "${path}" 후 다시 실행하세요`,
    );
  }
}

/** 설치된 MCP 등록 명령 안내(토큰 포함) — 사용자는 복사-실행만. */
/** §15: one MCP registration per delegation route of an RP. */
export function mcpAddRouteCommand(alias: string, route: string, port: number, token: string): string {
  return `claude mcp add --transport http ${alias}-${route} http://127.0.0.1:${port}/${alias}/${route}/mcp --header "Authorization: Bearer ${token}"`;
}

export function mcpAddCommand(alias: string, port: number, token: string, single: boolean): string {
  const path = single ? "/mcp" : `/${alias}/mcp`;
  return `claude mcp add --transport http ${alias} http://127.0.0.1:${port}${path} --header "Authorization: Bearer ${token}"`;
}
