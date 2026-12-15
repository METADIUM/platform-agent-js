import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// install.sh refuses to run without minisign. On RHEL-family hosts `dnf install minisign` alone
// fails because the package lives in EPEL (seen on a CentOS host with v0.11.4), so the refusal
// has to say so.

const INSTALL_SH = new URL("../scripts/install.sh", import.meta.url);

function extractFunction(name: string): string {
  const src = readFileSync(INSTALL_SH, "utf8");
  const start = src.indexOf(`${name}() {`);
  expect(start, `${name}() not found in install.sh`).toBeGreaterThan(-1);
  const end = src.indexOf("\n}\n", start);
  expect(end, `${name}() has no closing brace at column 0`).toBeGreaterThan(start);
  return src.slice(start, end + 3);
}

type Run = { status: number; stdout: string };

/** Runs the shipped require_minisign() with a PATH that holds only `bin`. */
function runRequireMinisign(bin: string): Run {
  const script = `state_now() { echo "STATE_NOW"; }\n${extractFunction("require_minisign")}\nrequire_minisign\necho PASSED\n`;
  const file = join(mkdtempSync(join(tmpdir(), "agent-sh-")), "probe.sh");
  writeFileSync(file, script);
  try {
    // Absolute /bin/sh: resolving "sh" would go through the PATH being emptied.
    const stdout = execFileSync("/bin/sh", [file], { encoding: "utf8", env: { PATH: bin }, stdio: ["ignore", "pipe", "pipe"] });
    return { status: 0, stdout };
  } catch (e) {
    const err = e as { status?: number; stdout?: string };
    return { status: err.status ?? -1, stdout: err.stdout ?? "" };
  }
}

describe("install.sh without minisign", () => {
  it("refuses, says what state is left, and tells RHEL-family hosts to enable EPEL", () => {
    const run = runRequireMinisign(mkdtempSync(join(tmpdir(), "agent-bin-")));
    expect(run.status, "a missing minisign must stop the install").toBe(1);
    expect(run.stdout).toContain("minisign is not installed");
    expect(run.stdout, "dnf alone cannot find minisign on RHEL/CentOS/Rocky/Alma").toContain(
      "dnf install epel-release && dnf install minisign",
    );
    expect(run.stdout, "every refusal reports the install state").toContain("STATE_NOW");
    expect(run.stdout).not.toContain("PASSED");
  });

  it("is called as a bare statement before anything is downloaded", () => {
    // The function alone proves nothing: dropping the call, moving it after the download, or
    // writing `require_minisign || true` would leave the case above green (A2A security review).
    const src = readFileSync(INSTALL_SH, "utf8");
    const call = src.search(/^require_minisign$/m);
    expect(call, "require_minisign must be called on a line of its own").toBeGreaterThan(-1);
    const download = src.indexOf('BASE="https://github.com/');
    expect(download, "download base URL not found in install.sh").toBeGreaterThan(-1);
    expect(call, "the minisign check must run before any download").toBeLessThan(download);
  });

  it("control: passes through silently when minisign is on PATH", () => {
    const bin = mkdtempSync(join(tmpdir(), "agent-bin-"));
    writeFileSync(join(bin, "minisign"), "#!/bin/sh\nexit 0\n");
    chmodSync(join(bin, "minisign"), 0o755);
    const run = runRequireMinisign(bin);
    expect(run.status).toBe(0);
    expect(run.stdout.trim()).toBe("PASSED");
  });
});
