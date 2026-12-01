/**
 * @intent Pin the test-intent-header lint (lint/test-headers.mjs) with positive and negative fixtures, then run it over every tests/**\/*.ts file.
 * @guards Test intent headers: a missing, empty, detached or ticket-titled header, or a case-library entry without one, fails `npm run lint`.
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import {
  inspectTestHeaders,
  ticketIdPattern,
} from "../../lint/test-headers.mjs";

const header = (intent, guards) =>
  `/**\n * @intent ${intent}\n * @guards ${guards}\n */\n`;
const ok = header("pins behaviour", "a regression");

const cases = [
  [`${ok}void test("does the thing", () => {});`, []],
  [`${ok}test("does the thing", () => {});`, []],
  [`${ok}it("does the thing", () => {});`, []],
  [`${ok}test.skip("does the thing", () => {});`, []],
  [
    `/**\n * @intent first line\n *   continued\n * @guards a\n *   regression\n */\nvoid test("x", () => {});`,
    [],
  ],
  [`/* note */\n${ok}void test("x", () => {});`, []],
  [`/* separator */\nconst x = 1;\n\n${ok}void test("x", () => {});`, []],
  [`const re = /a/; re.test("x");`, []],
  [`void test("no header", () => {});`, ["no JSDoc block directly above"]],
  [
    `// plain comment\nvoid test("line comment", () => {});`,
    ["no JSDoc block directly above"],
  ],
  [
    `/* @intent a @guards b */\nvoid test("plain block", () => {});`,
    ["no JSDoc block directly above"],
  ],
  [
    `/**\n * @intent pins behaviour\n */\nvoid test("x", () => {});`,
    ["lacks a non-empty @guards"],
  ],
  [
    `/**\n * @guards a regression\n */\nvoid test("x", () => {});`,
    ["lacks a non-empty @intent"],
  ],
  [
    `${header("", "a regression")}void test("x", () => {});`,
    ["lacks a non-empty @intent"],
  ],
  [
    `/**\n * @intent\n * @guards a regression\n */\nvoid test("x", () => {});`,
    ["lacks a non-empty @intent"],
  ],
  [
    `${header("pins behaviour", "  ")}void test("x", () => {});`,
    ["lacks a non-empty @guards"],
  ],
  [
    `${ok}const helper = 1;\nvoid test("detached", () => {});`,
    ["no JSDoc block directly above"],
  ],
  [
    `${ok}\nvoid test("blank line between", () => {});`,
    ["no JSDoc block directly above"],
  ],
  [
    `${ok}void test("U5 denies revoked sessions", () => {});`,
    ["title carries a ticket/audit id"],
  ],
  [
    `${ok}void test("Phase 3 review pass", () => {});`,
    ["title carries a ticket/audit id"],
  ],
  [
    `${ok}void test(\`H12 \${name}\`, () => {});`,
    ["title carries a ticket/audit id"],
  ],
  [
    `void test("Scenario 2", () => {});`,
    ["no JSDoc block directly above", "title carries a ticket/audit id"],
  ],
  [
    `${ok}test("denies H1 M8 or P3", () => {});`,
    ["title carries a ticket/audit id"],
  ],
  [`${ok}test("handles P3", () => {});`, ["title carries a ticket/audit id"]],
  [`${ok}test.only("focus", () => {});`, ["uses a focused .only test"]],
  [`${ok}it["only"]("focus", () => {});`, ["uses a focused .only test"]],
  [
    `import { test as check } from "node:test";\n${ok}check.only("focus", () => {});`,
    ["uses a focused .only test"],
  ],
  [
    `import * as runner from "node:test";\n${ok}runner.test.only("focus", () => {});`,
    ["uses a focused .only test"],
  ],
  [
    `import * as runner from "node:test";\n${ok}runner.test("normal", () => {});`,
    [],
  ],
  [
    `${header("explains @guards prose", "").replace(" * @guards \n", "")}test("x", () => {});`,
    ["lacks a non-empty @guards"],
  ],
  [
    `/**\n * @intent first\n * @intent second\n * @guards a regression\n */\ntest("x", () => {});`,
    ["header repeats @intent"],
  ],
  [`${ok}wrapper(test("x", () => {}));`, ["no JSDoc block directly above"]],
  [
    `${ok}// unrelated\ntest("x", () => {});`,
    ["no JSDoc block directly above"],
  ],
  [`${ok}(test)("x", () => {});`, []],
  [`${ok}characterize({ id: "a-case", rule: "r", async run() {} });`, []],
  [`const cases = [\n  ${ok}  { id: "a-case", run: async () => {} },\n];`, []],
  [
    `characterize({ id: "headerless-case", rule: "r", async run() {} });`,
    ['case "headerless-case" has no JSDoc block directly above'],
  ],
  [
    `const cases = [\n  { id: "headerless-in-array", run: async () => {} },\n];`,
    ['case "headerless-in-array" has no JSDoc block directly above'],
  ],
  [
    `${header("pins behaviour", "x")}characterize({ id: "S3-case", async run() {} });`,
    ["title carries a ticket/audit id"],
  ],
  [`const config = { id: "not-a-case", rule: "r" };`, []],
];

for (const [source, expected] of cases) {
  const found = inspectTestHeaders("fixture.ts", source);

  assert.equal(
    found.length,
    expected.length,
    `${source}\n=> ${found.join("\n")}`,
  );
  expected.forEach((substring, index) =>
    assert.ok(
      found[index]?.includes(substring),
      `${source}\n=> ${found[index]}`,
    ),
  );
}

for (const title of [
  "an AND-only guard denies when either side denies",
  "reads 4 KB components and 2 retries",
  "lower case lookalikes s3, a1 and h2 are not ids",
  "version H123 is not an audit id",
  "a staged commit carries a Phase-free name",
  "scenarios are plural",
]) {
  assert.equal(ticketIdPattern.test(title), false, title);
}

const root = new URL("../../tests/", import.meta.url);
const files = (directory) =>
  readdirSync(directory, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? files(join(directory, entry.name))
      : entry.name.endsWith(".ts")
        ? [join(directory, entry.name)]
        : [],
  );
const violations = files(root.pathname).flatMap((file) =>
  inspectTestHeaders(relative(process.cwd(), file), readFileSync(file, "utf8")),
);

assert.deepEqual(
  violations,
  [],
  `test header violations:\n${violations.join("\n")}`,
);

console.log(
  `${cases.length} test header controls and ${files(root.pathname).length} repository test files passed`,
);
