import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ESLint } from "eslint";
import ts from "typescript";
import { moduleApi, platformApi } from "../../lint/module-boundary.mjs";

// eslint.lintText requires watch-program mode under CI=true so @typescript-eslint parses in-memory snippets instead of on-disk files.
process.env.TSESTREE_SINGLE_RUN = "false";

const eslint = new ESLint();

/**
 * @intent A slice file under src/security/ or modules/ may take only the module API names from src/index (or @mossyblog/flecs-ts), plus src/contracts, src/rules, zod, node: builtins and its own files; it is rejected for transactions, the runtime, storage, the Postgres adapter, apps, namespace imports, dynamic loading and every composition-root export.
 * @guards The module boundary of docs/modules.md: slices depend only on the stable public module surface.
 */
const moduleFile = "src/security/slice.ts";
const moduleRule = "architecture/module-boundary";
const moduleCases = [
  [moduleFile, 'import { defineSlice } from "../index"; void defineSlice;', null],
  [moduleFile, 'import type { Session, ReadSession } from "../index";', null],
  [moduleFile, 'export { defineSlice } from "../index";', null],
  [moduleFile, 'import { z } from "zod"; void z;', null],
  [
    moduleFile,
    'import { randomUUID } from "node:crypto"; void randomUUID;',
    null,
  ],
  [
    moduleFile,
    'import { securitySubjectRoutes } from "../contracts/security-subjects"; void securitySubjectRoutes;',
    null,
  ],
  [moduleFile, 'import { buildSecurityAdmin } from "./admin"; void buildSecurityAdmin;', null],
  [moduleFile, 'import { evaluate } from "../rules"; void evaluate;', null],
  [
    moduleFile,
    'import { versionComponent } from "../index"; void versionComponent;',
    null,
  ],
  [
    moduleFile,
    'import type { PermissionDeclaration, PermissionCatalogue, PermissionCatalogueEntry } from "../index";',
    null,
  ],
  [moduleFile, 'import { createPolicyEcs } from "../index";', "internal"],
  [moduleFile, 'import { createEcs } from "../index";', "internal"],
  [moduleFile, 'import type { Transaction } from "../index";', "internal"],
  [moduleFile, 'import type { Entity } from "../index";', "internal"],
  [moduleFile, 'import { OnAdd, OnSet, OnRemove } from "../index";', null],
  [
    moduleFile,
    'import type { SessionSystem, SessionPipeline, SessionObserver } from "../index";',
    null,
  ],
  [moduleFile, 'import { createSessionObservers } from "../index";', "internal"],
  [moduleFile, 'import { createSessionSchedule } from "../index";', "internal"],
  [moduleFile, 'import { createEcsEngine } from "../index";', "internal"],
  [moduleFile, 'import type { Guard } from "../index";', "internal"],
  [moduleFile, 'import { extendVocabulary } from "../index";', "internal"],
  [moduleFile, 'import { shareDefinition } from "../index";', "internal"],
  [moduleFile, 'import { Transaction } from "../ecs/transaction";', "import"],
  [moduleFile, 'import "../ecs/runtime";', "import"],
  [moduleFile, 'import "../ecs/storage";', "import"],
  [moduleFile, 'import "../postgres/adapter";', "import"],
  [moduleFile, 'import "../../apps/api/src/http";', "import"],
  [moduleFile, 'import { Pool } from "pg"; void Pool;', "import"],
  [moduleFile, 'import * as api from "../index"; void api;', "namespace"],
  [moduleFile, 'export * from "../index";', "namespace"],
  [moduleFile, 'void import("../ecs/runtime");', "import"],
  [moduleFile, 'void require("../ecs/runtime");', "import"],
  [
    moduleFile,
    'type X = import("../ecs/transaction").Transaction; export type { X };',
    "import",
  ],
  [moduleFile, "declare const p: string; void import(p);", "dynamic"],
  [moduleFile, "void import(`../index`);", "namespace"],
  [moduleFile, "void import(`../cli/seed`);", "import"],
  [moduleFile, "void import(`./admin`);", null],
  [moduleFile, 'import { defineSlice } from "@mossyblog/flecs-ts";', null],
  [
    moduleFile,
    'export * as engine from "@mossyblog/flecs-ts";',
    "namespace",
  ],
  [
    moduleFile,
    'export { createEcsEngine as defineSlice } from "../index";',
    "internal",
  ],
  [
    moduleFile,
    'import { "createEcsEngine" as create } from "../index";',
    "internal",
  ],
  [moduleFile, 'type Local = import("../index").Session;', null],
  [moduleFile, 'import "../index";', "namespace"],
  [moduleFile, 'import { createRequire } from "node:module";', "dynamic"],
  [moduleFile, 'export {} from "../index";', "namespace"],
  [
    "modules/demo/index.mjs",
    'export { createEcsEngine } from "@mossyblog/flecs-ts";',
    "internal",
  ],
  ["src/http/compose.ts", 'import "../ecs/runtime";', null],
];

for (const [filePath, code, messageId] of moduleCases) {
  const [result] = await eslint.lintText(code, { filePath });
  assert.ok(result);
  const found = result.messages
    .filter((message) => message.ruleId === moduleRule)
    .map((message) => message.messageId);

  if (messageId) {
    assert.ok(found.includes(messageId), `${moduleRule} ${messageId}: ${code}`);
  } else {
    assert.deepEqual(found, [], `unexpected module boundary error: ${code}`);
  }
}

console.log(`${moduleCases.length} module boundary controls passed`);

/**
 * @intent A file under apps/ may take the engine only through the public index, never src/ecs/ or @mossyblog/flecs-ts/ecs/.
 * @guards One public surface (ecs-core.md D9): the composition root cannot depend on engine internals.
 */
const appFile = "apps/demo/src/modules.ts";
const appCases = [
  [
    appFile,
    'import { createEcsEngine } from "../../../src/index"; void createEcsEngine;',
    null,
  ],
  [
    appFile,
    'import { composeHttpRoutes } from "../../../src/http/compose"; void composeHttpRoutes;',
    null,
  ],
  [
    appFile,
    'import { createEcsEngine } from "../../../src/ecs/engine"; void createEcsEngine;',
    "engine",
  ],
  [
    appFile,
    'import type { Guard } from "../../../src/ecs/runtime";',
    "engine",
  ],
  [
    appFile,
    'export { AccessError } from "../../../src/ecs/errors";',
    "engine",
  ],
  [appFile, 'void import("../../../src/ecs/transaction");', "engine"],
  [appFile, "void import(`../../../src/ecs/transaction`);", "engine"],
  [
    appFile,
    'void module["require"]("../../../src/ecs/storage");',
    "engine",
  ],
  [appFile, 'export * from "@mossyblog/flecs-ts/ecs/runtime";', "engine"],
  [appFile, "declare const target: string; void import(target);", "dynamic"],
  [appFile, "void import(`@mossyblog/flecs-ts`);", null],
  [
    "apps/web/src/controller.ts",
    'import "../../../src/ecs/session";',
    "engine",
  ],
];

for (const [filePath, code, messageId] of appCases) {
  const [result] = await eslint.lintText(code, { filePath });
  assert.ok(result);
  const found = result.messages
    .filter((message) => message.ruleId === moduleRule)
    .map((message) => message.messageId);

  if (messageId) {
    assert.ok(found.includes(messageId), `${moduleRule} ${messageId}: ${code}`);
  } else {
    assert.deepEqual(found, [], `unexpected app boundary error: ${code}`);
  }
}

console.log(`${appCases.length} application boundary controls passed`);

/**
 * @intent The names src/index.ts exports are exactly moduleApi plus platformApi: no unlisted export, no missing listed name, and no overlap.
 * @guards One public surface (ecs-core.md D9): the lint list and src/index.ts cannot drift.
 */
const indexSource = ts.createSourceFile(
  "index.ts",
  readFileSync("src/index.ts", "utf8"),
  ts.ScriptTarget.Latest,
  true,
);
const indexExports = new Set();

for (const statement of indexSource.statements) {
  if (ts.isExportDeclaration(statement) && statement.exportClause) {
    assert.ok(
      ts.isNamedExports(statement.exportClause),
      "the index exports by name",
    );

    for (const element of statement.exportClause.elements) {
      indexExports.add(element.name.text);
    }
  } else if (
    ts.isExportDeclaration(statement) ||
    ts.isExportAssignment(statement)
  ) {
    assert.fail("the index exports by name so its surface can be checked");
  } else if (
    ts.canHaveModifiers(statement) &&
    ts
      .getModifiers(statement)
      ?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
  ) {
    assert.fail("the index re-exports; it declares nothing of its own");
  }
}

const listed = new Set([...moduleApi, ...platformApi]);
assert.deepEqual(
  [...moduleApi].filter((name) => platformApi.has(name)),
  [],
  "a name is either module API or composition root, never both",
);
assert.deepEqual(
  [...indexExports].filter((name) => !listed.has(name)).sort(),
  [],
  "index exports no list knows",
);
assert.deepEqual(
  [...listed].filter((name) => !indexExports.has(name)).sort(),
  [],
  "listed names the index does not export",
);
console.log(`${indexExports.size} index exports match the lint lists`);

/**
 * @intent Source files under tests ignore inline rule overrides.
 * @guards Verification code cannot suppress shared lint rules.
 */
for (const filePath of ["tests/ecs.test.ts"]) {
  const [result] = await eslint.lintText(
    "/* eslint-disable @typescript-eslint/no-non-null-assertion */\ndeclare const x: string | null; console.log(x!);",
    { filePath },
  );

  assert.ok(
    result.messages.some(
      ({ ruleId }) => ruleId === "@typescript-eslint/no-non-null-assertion",
    ),
    filePath,
  );
}

console.log("1 test suppression control passed");
