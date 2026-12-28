// Regression test for the Layout block of the top-level README.md. The fenced
// block under "## Layout" says what each top-level folder and file is for, and
// check-doc-links.mjs only checks that the links a file has resolve, so a
// folder added at the top level and left out of the block would pass it, and so
// would a line left behind for one that was removed. This test lists the
// top-level entries git tracks and fails with the name of each one the block
// does not list, and of each one the block lists that is not tracked. The
// other cases run the same comparison on the block with one entry taken out or
// one made-up line added, and on made-up blocks, so a missing or a stale entry
// is seen to be reported. That check edits only the lines of the block, and is
// itself run on made-up blocks the comparison accepts, such as one that lists
// an exempt entry or lists an entry twice, so it fails on no block the first
// case passes. The last case holds docs/tooling-tests.md, which says what each
// test file covers, to an entry for this file.
//
// The entries come from `git ls-files`, not from the directory, so a folder
// that is not tracked, such as .venv, is not judged. The paths are resolved
// from this file, so the working directory does not matter, and nothing is
// written.
//
// Usage:  node --test scripts/test/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");
const README = join(REPO, "README.md");

// The tracked top-level entries the block does not have to list: dot-entries
// (.github/, .gitignore, .hmaignore), the licence, and the README the block is
// in. The block may still list one of them.
const EXEMPT = [/^\./, "LICENSE", "README.md"];
const isExempt = (name) =>
  EXEMPT.some((rule) => (typeof rule === "string" ? name === rule || name === `${rule}/` : rule.test(name)));

// The top-level entries git tracks under `repo`, sorted. A folder has a "/"
// after its name, as the block writes it.
function trackedTopLevel(repo) {
  const paths = execFileSync("git", ["ls-files", "-z"], { cwd: repo, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\0")
    .filter(Boolean);
  assert.ok(paths.length > 0, "git ls-files lists no file");
  const entries = new Set(
    paths.map((path) => (path.includes("/") ? `${path.slice(0, path.indexOf("/"))}/` : path)),
  );
  return [...entries].sort();
}

// Where the first fenced block under the heading "## Layout" of `readmeText`
// is: the lines of the text, and the indexes of the first line of the block
// and of the fence that closes it. Throws when the text has no such heading
// outside a fenced block, or when the section ends, at the next heading of
// that level or above, without a fenced block that closes.
function layoutSpan(readmeText) {
  const lines = readmeText.split(/\r?\n/);
  let fence = null;
  let inSection = false;
  let first = null;
  for (const [at, line] of lines.entries()) {
    const mark = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1];
    if (fence !== null) {
      if (mark !== undefined && mark[0] === fence[0] && mark.length >= fence.length && line.trim() === mark) {
        if (first !== null) return { lines, first, end: at };
        fence = null;
      }
    } else if (mark !== undefined) {
      fence = mark;
      if (inSection) first = at + 1;
    } else if (/^## +Layout\s*$/.test(line)) {
      inSection = true;
    } else if (inSection && /^#{1,2} /.test(line)) {
      break;
    }
  }
  assert.ok(inSection, 'README.md has no "## Layout" heading');
  assert.fail('README.md has no fenced block under "## Layout"');
}

// The top-level name a line of the block lists: its first word, when the line
// does not start with white space. An indented line, such as "  levels/" under
// "fixtures/", describes something inside the entry above it, and an empty
// line lists nothing: null for both.
const nameOf = (line) => (/^\S/.test(line) ? line.split(/\s/, 1)[0] : null);

// The top-level names the block lists, in the order it lists them. Only these
// are judged.
function layoutNames(readmeText) {
  const { lines, first, end } = layoutSpan(readmeText);
  return lines
    .slice(first, end)
    .map(nameOf)
    .filter((name) => name !== null);
}

// `readmeText` without the lines of its Layout block that list `name`, every
// one of them when it is listed more than once. The indented lines under one
// stay, and then describe the entry above. No line outside the block changes.
function withoutEntry(readmeText, name) {
  const { lines, first, end } = layoutSpan(readmeText);
  return lines.filter((line, at) => at < first || at >= end || nameOf(line) !== name).join("\n");
}

// `readmeText` with `line` as the first line of its Layout block.
function withLine(readmeText, line) {
  const { lines, first } = layoutSpan(readmeText);
  return [...lines.slice(0, first), line, ...lines.slice(first)].join("\n");
}

// Throws unless the Layout block of `readmeText` lists every entry of
// `tracked` that is not exempt, and lists no top-level name that is not in
// `tracked`. The message names each missing entry and each stale one. A folder
// is listed by its name with a "/" after it, and a file by its name.
function assertLayout(tracked, readmeText) {
  const listed = layoutNames(readmeText);
  const missing = tracked.filter((name) => !isExempt(name) && !listed.includes(name));
  const stale = listed.filter((name) => !tracked.includes(name));
  const faults = [];
  if (missing.length > 0) {
    faults.push(`does not list: ${missing.join(", ")}. Add a line for each.`);
  }
  if (stale.length > 0) {
    faults.push(`lists what the repository does not track: ${stale.join(", ")}. Remove the line of each.`);
  }
  assert.ok(faults.length === 0, `The Layout block of README.md ${faults.join(" It also ")}`);
}

// Asserts that assertLayout fails on these two with exactly this message.
function assertReports(tracked, readmeText, message) {
  assert.throws(() => assertLayout(tracked, readmeText), { name: "AssertionError", message });
}

// A README text whose Layout block holds these lines.
const readmeWith = (lines) => ["# Title", "", "## Layout", "", "```", ...lines, "```", "", "## Next", ""].join("\n");

test("the Layout block of README.md lists every tracked top-level entry, and no other", () => {
  assertLayout(trackedTopLevel(REPO), readFileSync(README, "utf8"));
});

// Runs the comparison on `readmeText` with one entry of its Layout block taken
// out, for each entry in turn, and with a made-up line added, and throws unless
// each is reported by its name. What the block lists stands for what is
// tracked, so a block that has drifted does not fail here as well, and the
// check holds on every block the comparison accepts: taking out an exempt
// entry, which needs no line, has to pass, and the made-up names are ones the
// block does not list.
function assertSeesEachLine(readmeText) {
  const tracked = [...new Set(layoutNames(readmeText))];

  for (const left of tracked) {
    const without = withoutEntry(readmeText, left);
    assert.deepEqual(
      layoutNames(without),
      layoutNames(readmeText).filter((name) => name !== left),
      `taking ${left} out of the block changes another line`,
    );
    if (isExempt(left)) {
      assert.doesNotThrow(
        () => assertLayout(tracked, without),
        `the comparison wants a line for ${left}, which is exempt`,
      );
    } else {
      assertReports(tracked, without, `The Layout block of README.md does not list: ${left}. Add a line for each.`);
    }
  }

  // With a line for a folder and a line for a file that do not exist.
  for (const name of ["no-such-folder/", "no-such-file.json"]) {
    let made = name;
    while (tracked.includes(made)) made = `no-${made}`;
    const withMade = withLine(readmeText, `${made}   Made up`);
    assert.deepEqual(layoutNames(withMade), [made, ...layoutNames(readmeText)], `${made} is not added to the block`);
    assertReports(
      tracked,
      withMade,
      `The Layout block of README.md lists what the repository does not track: ${made}. Remove the line of each.`,
    );
  }
}

test("the comparison reports a line taken out of the block, and a made-up line added to it", () => {
  assertSeesEachLine(readFileSync(README, "utf8"));
});

// The blocks below are ones the comparison accepts when what they list is
// tracked, so the check above has to hold on each of them as well.
const ACCEPTED = {
  "a line for the licence, which is exempt": ["alpha/", "gamma.json", "LICENSE   Apache License 2.0"],
  "a line for the README, which is exempt": ["alpha/", "gamma.json", "README.md   This page"],
  "a line for a dot-folder, which is exempt": ["alpha/", "gamma.json", ".github/   Workflows"],
  "a line for a dot-file, which is exempt": ["alpha/", "gamma.json", ".gitignore   What git leaves out"],
  "only lines for exempt entries": [".github/", "LICENSE", "README.md"],
  "an entry listed twice": ["alpha/   A folder", "gamma.json", "alpha/   The same folder"],
  "a name that begins another, listed after it": ["gamma.json.sig", "gamma.json", "alpha/", "alpha-two/"],
  "a name that an indented line above also has": ["alpha/", "  gamma.json   Inside alpha/", "gamma.json"],
  "only folders": ["alpha/", "beta/"],
  "only files": ["gamma.json", "delta.toml"],
  "the made-up names of the check itself": ["no-such-folder/", "no-such-file.json", "alpha/"],
  "no line": [],
};

for (const [what, block] of Object.entries(ACCEPTED)) {
  test(`the check of the comparison holds on a block with ${what}`, () => {
    const text = readmeWith(block);
    assert.doesNotThrow(() => assertLayout(layoutNames(text), text));
    assertSeesEachLine(text);
    assertSeesEachLine(text.replaceAll("\n", "\r\n"));
  });
}

test("the check of the comparison changes only the lines of the block", () => {
  const block = ["```", "alpha/", "gamma.json", "```"];
  const around = (lines) => ["## Layout", "", "alpha/ is a folder.", "", "```", ...lines, "```", "", "alpha/ again.", ""];
  const text = around(["alpha/", "  alpha/   Inside it", "gamma.json", "alpha/   Again"]).join("\n");
  assert.deepEqual(withoutEntry(text, "alpha/").split("\n"), around(["  alpha/   Inside it", "gamma.json"]));
  assert.deepEqual(withoutEntry(text, "alpha").split("\n"), text.split("\n"));
  assert.deepEqual(
    withLine(text, "made/   Made up").split("\n"),
    around(["made/   Made up", "alpha/", "  alpha/   Inside it", "gamma.json", "alpha/   Again"]),
  );

  // The names at the start of a line of prose, before the block and after it.
  assertSeesEachLine(
    ["## Layout", "", "alpha/ is a folder, and", "gamma.json is a file.", "", ...block, "", "alpha/ again.", ""].join("\n"),
  );
  // The heading and a name in a fenced block of an earlier section.
  assertSeesEachLine(["# Title", "", "```", "## Layout", "alpha/", "```", "", "## Layout", "", ...block, ""].join("\n"));
  // A ~~~ block.
  assertSeesEachLine(["## Layout", "", "~~~text", "alpha/", "gamma.json", "~~~", ""].join("\n"));
});

test("the comparison judges only top-level names, and needs no line for an exempt entry", () => {
  const tracked = [".github/", ".gitignore", ".hmaignore", "LICENSE", "README.md", "alpha/", "beta/", "gamma.json"];
  const block = [
    "alpha/",
    "  inner/         An indented line names something inside alpha/, tracked or not",
    "  beta/          The name of a top-level folder on an indented line does not list it",
    "\tgone.json     Nor does a line indented with a tab",
    "",
    "gamma.json       A file",
  ];
  assert.deepEqual(layoutNames(readmeWith(block)), ["alpha/", "gamma.json"]);
  assertReports(
    tracked,
    readmeWith(block),
    "The Layout block of README.md does not list: beta/. Add a line for each.",
  );
  assert.doesNotThrow(() => assertLayout(tracked, readmeWith([...block, "beta/   A folder"])));

  // An exempt entry may be listed, but only while it is tracked.
  const withExempt = readmeWith([...block, "beta/", ".github/   Workflows", "LICENSE   Apache License 2.0"]);
  assert.doesNotThrow(() => assertLayout(tracked, withExempt));
  assertReports(
    tracked.filter((name) => name !== ".github/"),
    withExempt,
    "The Layout block of README.md lists what the repository does not track: .github/. Remove the line of each.",
  );

  // A folder is listed with its "/", and a file without one.
  assertReports(
    tracked,
    readmeWith(["alpha", "beta/", "gamma.json/"]),
    "The Layout block of README.md does not list: alpha/, gamma.json. Add a line for each. " +
      "It also lists what the repository does not track: alpha, gamma.json/. Remove the line of each.",
  );

  // An untracked folder is not in the list git gives, so it needs no line.
  assert.doesNotThrow(() => assertLayout(["alpha/"], readmeWith(["alpha/"])));
  assert.ok(!trackedTopLevel(REPO).includes(".venv/"), ".venv/ is tracked");
});

test("the comparison fails on a README without the heading or without a block under it", () => {
  const block = ["```", "alpha/", "```"];
  assert.throws(() => assertLayout(["alpha/"], ["# Title", "", ...block, ""].join("\n")), {
    name: "AssertionError",
    message: 'README.md has no "## Layout" heading',
  });
  // A heading inside a fenced block is not one.
  assert.throws(() => assertLayout(["alpha/"], ["# Title", "", "```", "## Layout", "```", ""].join("\n")), {
    name: "AssertionError",
    message: 'README.md has no "## Layout" heading',
  });
  // The block of a later section is not the Layout block.
  for (const next of ["## Next", "# Next"]) {
    assert.throws(() => assertLayout(["alpha/"], ["## Layout", "", "Text.", "", next, "", ...block, ""].join("\n")), {
      name: "AssertionError",
      message: 'README.md has no fenced block under "## Layout"',
    });
  }
  // One under a deeper heading of the section is, and so is a ~~~ block.
  assert.doesNotThrow(() => assertLayout(["alpha/"], ["## Layout", "", "### Tree", "", ...block, ""].join("\n")));
  assert.doesNotThrow(() => assertLayout(["alpha/"], ["## Layout", "", "~~~text", "alpha/", "~~~", ""].join("\n")));
});

test("docs/tooling-tests.md has an entry for this test file", () => {
  const link = `](../scripts/test/${basename(THIS_FILE)})`;
  assert.ok(
    readFileSync(join(REPO, "docs", "tooling-tests.md"), "utf8").includes(link),
    `docs/tooling-tests.md has no link to scripts/test/${basename(THIS_FILE)}. Add an entry for it.`,
  );
});
