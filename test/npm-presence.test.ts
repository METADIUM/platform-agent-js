import { describe, it, expect } from "vitest";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const SCRIPT = resolve("scripts/check-npm-published.mjs");

/**
 * A git repo with one release, v1.0.0, tagged on a merge commit, plus a fake `npm` that answers
 * with `gitHead` for 1.0.0. Returns the commits the npm side can point at.
 */
function repo(): { root: string; branchHead: string; otherTree: string; tagTree: string; run: (gitHead: string) => ReturnType<typeof spawnSync> } {
  const root = mkdtempSync(join(tmpdir(), "npm-presence-"));
  const git = (...args: string[]) =>
    execFileSync("git", args, {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" },
    }).trim();
  git("init", "-q", "-b", "main");
  writeFileSync(join(root, "a.txt"), "base\n");
  git("add", "a.txt");
  git("commit", "-q", "-m", "base");
  git("switch", "-q", "-c", "release");
  writeFileSync(join(root, "a.txt"), "release\n");
  git("commit", "-q", "-am", "release");
  const branchHead = git("rev-parse", "HEAD");
  git("switch", "-q", "main");
  git("merge", "-q", "--no-ff", "-m", "merge release", "release");
  git("tag", "v1.0.0");
  const tagTree = git("rev-parse", "v1.0.0^{tree}");
  writeFileSync(join(root, "a.txt"), "after\n");
  git("commit", "-q", "-am", "after the tag");
  const otherTree = git("rev-parse", "HEAD");

  mkdirSync(join(root, "bin"));
  cpSync(SCRIPT, join(root, "check.mjs"));
  const run = (gitHead: string) => {
    writeFileSync(
      join(root, "bin", "npm"),
      `#!/bin/sh\ncase "$*" in\n  *versions*) echo '["1.0.0"]' ;;\n  *gitHead*) echo '${gitHead}' ;;\nesac\n`
    );
    chmodSync(join(root, "bin", "npm"), 0o755);
    return spawnSync("node", ["check.mjs"], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, PATH: `${join(root, "bin")}:${process.env.PATH}` },
    });
  };
  return { root, branchHead, otherTree, tagTree, run };
}

describe("npm presence compares the tree npm shipped with the tree the tag points at", () => {
  it("passes when npm was published from the PR branch head and the tag is on the merge commit", () => {
    const { branchHead, run } = repo();
    const r = run(branchHead);
    expect(r.status, `a different commit with the same tree must pass:\n${r.stderr}`).toBe(0);
  });

  it("fails when the published commit has a different tree", () => {
    const { otherTree, run } = repo();
    const r = run(otherTree);
    expect(r.status, "a commit past the tag with other files must fail").toBe(1);
    expect(r.stderr).toContain(`1.0.0: npm ${otherTree.slice(0, 9)}`);
    expect(r.stderr).toContain("different tree than the tag");
  });

  it("fails when the published commit is not in the repository", () => {
    const { run } = repo();
    const r = run("0123456789abcdef0123456789abcdef01234567");
    expect(r.status, "a gitHead nobody pushed must fail, not pass for lack of a tree to compare").toBe(1);
    expect(r.stderr).toContain("1.0.0: npm 012345678");
    expect(r.stderr).toContain("not a commit in this repository");
  });

  it("accepts only an object id as gitHead, not a name git would resolve", () => {
    const { run } = repo();
    const r = run("v1.0.0");
    expect(r.status, "a gitHead of 'v1.0.0' resolves to the tag's own tree; it must fail, not match itself").toBe(1);
    expect(r.stderr).toContain("1.0.0: npm v1.0.0");
    expect(r.stderr).toContain("not a commit in this repository");
  });

  it("accepts only a commit as gitHead, not the id of the tag's tree", () => {
    const { tagTree, run } = repo();
    const r = run(tagTree);
    expect(r.status, "a tree id has the tag's tree by definition; it must fail, not match itself").toBe(1);
    expect(r.stderr).toContain(`1.0.0: npm ${tagTree.slice(0, 9)}`);
    expect(r.stderr).toContain("not a commit in this repository");
  });
});
