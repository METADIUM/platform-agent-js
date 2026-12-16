import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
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

/**
 * Runs the whole install.sh with a fake `curl` that answers the release API and logs every URL.
 * PATH holds the fake curl, optionally a fake minisign, and links to the real tools the script
 * needs, never gh: that keeps the script on its curl path.
 */
function runWholeScript(withMinisign: boolean, assets = "[]"): Run & { urls: string[] } {
  const root = mkdtempSync(join(tmpdir(), "agent-install-"));
  const bin = join(root, "bin");
  const log = join(root, "curl.log");
  mkdirSync(bin);
  const curl = `#!/bin/sh
for a in "$@"; do case "$a" in http*) url="$a" ;; esac; done
echo "$url" >> "${log}"
case "$url" in
  */releases/latest) echo '{"id":1,"tag_name":"v9.9.9"}' ;;
  */releases/1) echo '{"tag_name":"v9.9.9"}' ;;
  */releases/1/assets) echo '${assets}' ;;
  *) exit 22 ;;
esac
`;
  writeFileSync(join(bin, "curl"), curl);
  chmodSync(join(bin, "curl"), 0o755);
  if (withMinisign) {
    writeFileSync(join(bin, "minisign"), "#!/bin/sh\nexit 0\n");
    chmodSync(join(bin, "minisign"), 0o755);
  }
  for (const tool of ["python3", "uname", "mktemp", "rm", "mkdir", "cat", "head", "grep", "cut", "sed", "tr", "chmod", "mv", "cp", "dirname"]) {
    try {
      const real = execFileSync("/bin/sh", ["-c", `command -v ${tool}`], { encoding: "utf8" }).trim();
      if (real.startsWith("/")) symlinkSync(real, join(bin, tool));
    } catch {
      /* absent here; the control case below fails if the script needed it */
    }
  }
  let status = 0;
  let stdout = "";
  try {
    stdout = execFileSync("/bin/sh", [fileURLToPath(INSTALL_SH)], {
      encoding: "utf8",
      env: { PATH: bin, HOME: root, METAPASS_AGENT_BIN_DIR: join(root, "dest") },
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (e) {
    const err = e as { status?: number; stdout?: string };
    status = err.status ?? -1;
    stdout = err.stdout ?? "";
  }
  const urls = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [];
  return { status, stdout, urls };
}

describe("the whole install.sh without minisign", () => {
  it("stops before asking for any release asset, and says to enable EPEL", () => {
    const run = runWholeScript(false);
    expect(run.urls, "the fake curl must have answered the release lookup").toContain(
      "https://api.github.com/repos/METADIUM/platform-agent-js/releases/latest",
    );
    expect(run.status, "a missing minisign must stop the install").toBe(1);
    expect(run.urls.filter((u) => u.includes("/assets")), "no asset may be requested without minisign").toEqual([]);
    expect(run.stdout).toContain("dnf install epel-release && dnf install minisign");
  });

  it("control: with minisign on PATH the same run goes on to request the assets", () => {
    // Without this, the case above would also pass if the fake environment broke the script early.
    const run = runWholeScript(true);
    expect(run.urls.some((u) => u.endsWith("/releases/1/assets")), `curl saw: ${run.urls.join(", ")}`).toBe(true);
  });
});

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

describe("install.sh right after a release is published", () => {
  it("says the files may still be uploading when the asset list is empty", () => {
    // The release-binaries workflow runs on `published`, so for a few minutes the release has no assets.
    const run = runWholeScript(true);
    expect(run.status).toBe(1);
    expect(run.stdout).toMatch(/metapass-agent-\S+ was not found in the asset list of v9\.9\.9/);
    expect(run.stdout).toContain("Try again in a few minutes.");
  });

  it("control: does not blame the upload when the asset is listed but its download fails", () => {
    const listed = JSON.stringify(
      ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64"].map((t, i) => ({
        name: `metapass-agent-${t}`,
        url: `https://api.github.com/repos/METADIUM/platform-agent-js/releases/assets/${i + 10}`,
      })),
    );
    const run = runWholeScript(true, listed);
    expect(run.urls.some((u) => u.includes("/releases/assets/")), `curl saw: ${run.urls.join(", ")}`).toBe(true);
    expect(run.status).toBe(1);
    expect(run.stdout).toContain("could not fetch");
    expect(run.stdout).not.toContain("Try again in a few minutes.");
  });
});
