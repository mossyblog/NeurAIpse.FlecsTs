/**
 * @intent Under the real flat config, neutral ECS/storage paths reject domain imports, dynamic imports, require calls and localeCompare, contracts reject CRUD route names, tests reject non-null assertions, and ordinary imports or comparisons stay clean.
 * @guards Package boundaries: the neutral ECS core and Postgres adapter must not depend on domain code, and deterministic UTF-16 ordering plus the no-non-null rule must stay enforced.
 */

import { ESLint } from "eslint";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import ts from "typescript";
import tseslint from "typescript-eslint";
import { createEcsBoundaryRule } from "../../lint/ecs-boundary.mjs";

// eslint.lintText requires watch-program mode under CI=true so @typescript-eslint parses in-memory snippets instead of on-disk files.
process.env.TSESTREE_SINGLE_RUN = "false";

const eslint = new ESLint();
const cases = [
  ["src/ecs/registry.ts", 'import "../documents/draft";', "architecture/ecs-boundary"],
  [
    "src/ecs/registry.ts",
    'import type { EntityId } from "../contracts/documents";',
    "architecture/ecs-boundary",
  ],
  [
    "src/ecs/registry.ts",
    'export { entityIdSchema } from "../contracts/documents";',
    "architecture/ecs-boundary",
  ],
  [
    "src/ecs/registry.ts",
    'import docs = require("../contracts/documents");',
    "architecture/ecs-boundary",
  ],
  [
    "src/ecs/registry.ts",
    'type X = import("../contracts/documents").EntityId;',
    "architecture/ecs-boundary",
  ],
  [
    "src/postgres/canonical.ts",
    'type X = import("../contracts/documents").EntityId;',
    "architecture/ecs-boundary",
  ],
  [
    "src/ecs/registry.ts",
    'void import("../documents/draft");',
    "architecture/ecs-boundary",
  ],
  [
    "src/postgres/storage.ts",
    'const docs = require("../documents/commands");',
    "architecture/ecs-boundary",
  ],
  [
    "src/postgres/canonical.ts",
    'const docs = require("../documents/commands");',
    "architecture/ecs-boundary",
  ],
  [
    "src/postgres/adapter.ts",
    'import type { EntityId } from "../contracts/documents";',
    "architecture/ecs-boundary",
  ],
  ["src/ecs/registry.ts", 'import "./definition";', null],
  ["src/postgres/canonical.ts", '"a".localeCompare("b");', "no-restricted-syntax"],
  ["src/postgres/canonical.ts", '"a" < "b";', null],
  [
    "src/contracts/routes.ts",
    'declare function defineRoute(spec: { name: string }): void; defineRoute({ name: "docs.create" });',
    "no-restricted-syntax",
  ],
  [
    "src/contracts/routes.ts",
    'declare function defineRoute(spec: { name: string }): void; defineRoute({ name: "docs.save" });',
    null,
  ],
  [
    "tests/ecs.test.ts",
    "declare const x: string | null; console.log(x!);",
    "@typescript-eslint/no-non-null-assertion",
  ],
  [
    "tests/ecs.test.ts",
    "declare const x: string | null; if (x) { console.log(x); }",
    null,
  ],
];

for (const [filePath, code, rule] of cases) {
  const [result] = await eslint.lintText(code, { filePath });
  assert.ok(result);

  if (rule) {
    assert.ok(
      result.messages.some((message) => message.ruleId === rule),
      `${rule} must reject ${code} (got: ${JSON.stringify(result.messages)})`,
    );
  } else {
    assert.ok(
      !result.messages.some((message) =>
        [
          "architecture/ecs-boundary",
          "no-restricted-imports",
          "no-restricted-syntax",
          "@typescript-eslint/no-non-null-assertion",
        ].includes(message.ruleId),
      ),
      `unexpected boundary error for ${code}: ${JSON.stringify(result.messages)}`,
    );
  }
}

console.log(`${cases.length} architecture fixture cases passed`);

/**
 * @intent The ecs-boundary rule rejects drivers, SQL strings, dynamic imports and cross-layer imports from consumers, adapters and contracts, and accepts neutral prepared statements, type-only storage imports and unrelated strings.
 * @guards Storage boundary: non-adapter code must not reach SQL or a database driver, the adapter must not know feature code, and neutral contracts and HTTP helpers must not import internal feature modules.
 */
const boundary = "architecture/ecs-boundary";
const consumer = "src/http/trace.ts";
const adapter = "src/postgres/receipts.ts";
const boundaryCases = [
  [consumer, 'import type { PoolClient } from "pg";', true],
  [
    consumer,
    'import { postgresAdapter } from "@mossyblog/flecs-ts/postgres";',
    true,
  ],
  [consumer, 'export * from "../postgres/adapter";', true],
  [consumer, 'void import("better-sqlite3");', true],
  [consumer, "declare const p: string; void import(p);", true],
  [
    consumer,
    "const statement = `SELECT id FROM flecs.entities WHERE id = ${id}`;",
    true,
  ],
  [
    adapter,
    "export type Exists = (sql: string, args: unknown[]) => Promise<boolean>;",
    true,
  ],
  [adapter, 'export * from "../security/admin";', true],
  [adapter, 'const statement = "SELECT result_id FROM flecs.receipts";', false],
  [consumer, 'const query = { relationship: "OwnedBy", target: owner };', false],
  [adapter, 'import "../security/data";', true],
  [adapter, 'export * from "./adapter";', false],
  ["src/ecs/registry.ts", 'import "../security/data";', true],
  [
    "src/ecs/registry.ts",
    'import type { EntityId } from "../contracts/context";',
    false,
  ],
  ["src/contracts/context.ts", 'export * from "../security/data";', true],
  ["src/contracts/context.ts", 'export * from "./telemetry";', false],
  [
    adapter,
    "export type Leak = (text: string, values: unknown[]) => Promise<boolean>;",
    true,
  ],
  [
    adapter,
    'import type { StorageTransaction } from "../ecs/storage";',
    false,
  ],
  [
    adapter,
    "export type Check = (tx: StorageTransaction, id: string) => Promise<boolean>;",
    false,
  ],
  [adapter, "export type Notify = (message: string) => void;", false],
  [
    adapter,
    `const q = "SELECT * FROM flecs.tags WHERE name = 'Subject'";`,
    true,
  ],
  [adapter, 'const q = "SELECT * FROM flecs.tags WHERE name = $1";', false],
  [
    "src/ecs/http-route.ts",
    'import type { RouteContract } from "../contracts/routes";',
    false,
  ],
  [
    "src/ecs/http-route.ts",
    'import type { SecurityRules } from "../contracts/security";',
    true,
  ],
];

for (const [filePath, code, rejected] of boundaryCases) {
  const [result] = await eslint.lintText(code, { filePath });
  assert.equal(
    result.messages.some((m) => m.ruleId === boundary),
    rejected,
    code,
  );
}

console.log(`${boundaryCases.length} ECS storage boundary controls passed`);

for (const [filePath, code, rejected] of [
  [adapter, 'export const accepts = (name: string) => name === "Subject";', true],
  [
    adapter,
    "export function check(name: string) { switch (name) { case `Grant`: return true; default: return false; } }",
    true,
  ],
  [adapter, "export const commandMap = { Subject: () => {} };", true],
  [
    adapter,
    'export const commandMap = { ["security.Subject"]: () => {} };',
    true,
  ],
  [
    adapter,
    'const feature = "Subject"; export const accepts = (name: string) => name === feature;',
    true,
  ],
  [
    "src/postgres/receipt-dispatch.js",
    'export const accepts = name => name === "Subject";',
    true,
  ],
  [
    adapter,
    'export const attributes = { name: "name", value: "value" }; export const accepts = (name: string) => name === attributes.name;',
    false,
  ],
]) {
  const [result] = await eslint.lintText(code, { filePath });
  assert.equal(
    result.messages.some(
      (m) => m.ruleId === boundary && m.messageId === "vocabulary",
    ),
    rejected,
    code,
  );
}

console.log("7 adapter vocabulary-independence controls passed");

const cataloguePath = new URL("../../src/security/vocabulary.ts", import.meta.url);
const catalogue = ts.createSourceFile(
  "vocabulary.ts",
  readFileSync(cataloguePath, "utf8"),
  ts.ScriptTarget.Latest,
  true,
);
const components = catalogue.statements
  .filter(ts.isVariableStatement)
  .flatMap((statement) => [...statement.declarationList.declarations])
  .find(
    (declaration) => declaration.name.getText(catalogue) === "securityComponents",
  );
assert.ok(
  components?.initializer && ts.isCallExpression(components.initializer),
);
const literal = components.initializer.arguments[0];
assert.ok(
  ts.isSatisfiesExpression(literal) &&
    ts.isObjectLiteralExpression(literal.expression),
);
const keys = [
  ...literal.expression.properties.map((property) => {
    assert.ok(
      ts.isPropertyAssignment(property) && ts.isIdentifier(property.name),
    );
    return property.name.text;
  }),
  "Version",
];
assert.ok(keys.length > 0);
assert.equal(new Set(keys).size, keys.length);

for (const name of keys) {
  const [result] = await eslint.lintText(
    `export const accepts = (n: string) => n === ${JSON.stringify(name)};`,
    { filePath: adapter },
  );
  assert.ok(
    result.messages.some(
      (message) =>
        message.ruleId === boundary && message.messageId === "vocabulary",
    ),
    name,
  );
}

console.log(
  `${keys.length} security vocabulary component catalogue names rejected by neutral storage lint`,
);

const relationCases = [
  ['const q = "SELECT * FROM flecs.documents";', true],
  ['const q = "SELECT * FROM flecs.records";', true],
  ['const q = "/* receipts lookup */ SELECT * FROM flecs.documents";', true],
  ['const q = "-- read\\nSELECT * FROM flecs.documents";', true],
  ['const q = "DELETE FROM public.ledger";', true],
  ['const q = "INSERT INTO flecs.links (id) VALUES ($1)";', true],
  ['const q = "UPDATE flecs.documents SET column=$1";', true],
  ['const q = "SELECT DISTINCT FROM flecs.documents";', true],
  ['const q = "SELECT * FROM flecs.entities e, flecs.links l";', true],
  [
    'const q = "SELECT * FROM flecs.entities e JOIN flecs.ledger p ON true";',
    true,
  ],
  ['const q = "DELETE FROM flecs.tags USING flecs.links";', true],
  ['const q = "TABLE flecs.ledger";', true],
  ['const q = `SELECT * FROM "flecs"."DocumentRows"`;', true],
  [
    'const table = "Documents"; const q = `SELECT * FROM "flecs"."${table}"`;',
    true,
  ],
  ["declare const table: string; const q = `SELECT * FROM ${table}`;", true],
  [
    'declare const raw: string; const table = raw as "flecs.entities"; const q = `SELECT * FROM ${table}`;',
    true,
  ],
  ['const q = "SELECT * FROM " + "flecs.links";', true],
  [
    'const q = "WITH activity AS (SELECT * FROM activity) SELECT * FROM activity";',
    true,
  ],
  [
    'const q = "WITH records AS (SELECT * FROM flecs.entities) SELECT * FROM records; SELECT * FROM records";',
    true,
  ],
  [
    'const q = "WITH activity AS (SELECT * FROM flecs.entities) SELECT * FROM activity a";',
    false,
  ],
  [
    'const q = "WITH RECURSIVE activity AS (SELECT * FROM flecs.entities UNION ALL SELECT * FROM activity) SELECT * FROM activity";',
    false,
  ],
  [
    'const q = "SELECT * FROM pg_class c JOIN pg_catalog.pg_namespace n ON true JOIN pg_roles r ON true";',
    false,
  ],
  [
    'const q = "SELECT DISTINCT ON (id) id FROM flecs.entities WHERE id IS DISTINCT FROM $1 FOR UPDATE";',
    false,
  ],
  ['const q = `SELECT * FROM "flecs"."components" WHERE name=$1`;', false],
  [
    'declare const kind: boolean; const [table] = kind ? ["flecs.tags"] : ["flecs.components"]; const q = `SELECT * FROM ${table} WHERE name=$1`;',
    false,
  ],
  ['const q = "The adapter reads from application storage";', false],
  ['const q = "JOIN";', false],
];

for (const [code, rejected] of relationCases) {
  const [result] = await eslint.lintText(code, { filePath: adapter });
  assert.equal(
    result.messages.some(
      (message) =>
        message.ruleId === boundary && message.messageId === "relation",
    ),
    rejected,
    code,
  );
}

console.log(
  `${relationCases.length} adapter SQL relation boundary controls passed`,
);

const neutralRuntime = "src/ecs/stream.ts";
const driverStateCases = [
  [neutralRuntime, 'if (error.code === "40001") retry();', true],
  [
    neutralRuntime,
    'if ((error as { code?: string })?.code !== "40P01") throw error;',
    true,
  ],
  [consumer, 'switch (error.code) { case "23505": retry(); }', true],
  [consumer, 'if (["23502", "42501"].includes(error.code)) deny();', true],
  [consumer, 'if (error["sqlState"] === "08P01") deny();', true],
  [adapter, 'if (error.code === "40001") retry();', false],
  [neutralRuntime, 'if (error.code === "stale_version") deny();', false],
  [consumer, 'if (payload.code === "12345") accept();', false],
  [
    consumer,
    'const orderNumber = "40001"; if (entry.number === orderNumber) accept();',
    false,
  ],
  [consumer, 'const reported = { value: "40001", status: "23505" };', false],
];

for (const [filePath, code, rejected] of driverStateCases) {
  const [result] = await eslint.lintText(code, { filePath });
  assert.equal(
    result.messages.some(
      (message) =>
        message.ruleId === boundary && message.messageId === "driverState",
    ),
    rejected,
    code,
  );
}

console.log(`${driverStateCases.length} driver error boundary controls passed`);

const discoveryCases = [
  ["shared/data.js", "export { Pool } from 'pg';", true],
  ["shared/entry.js", "export { Pool } from '../tests/fixture.js';", true],
  ["src/boundary-fixture.jsx", "export { Pool } from 'pg'; export default <main />;", true],
  ["src/boundary-fixture.tsx", "export { Pool } from 'pg'; export default <main />;", true],
  [
    "src/boundary-fixture.js",
    "/* eslint-disable architecture/ecs-boundary */ export { Pool } from 'pg';",
    true,
  ],
  [
    "modules/demo/index.mjs",
    "export { postgresAdapter } from '@mossyblog/flecs-ts/postgres';",
    true,
  ],
  ["src/boundary-fixture.cjs", "module.exports = require('pg');", true],
  [
    "src/boundary-fixture.mjs",
    "export { postgresAdapter } from '@mossyblog/flecs-ts/postgres';",
    true,
  ],
  ["src/boundary-fixture.jsx", "export default <main />;", false],
  [
    "modules/demo/index.mjs",
    "export { Registry } from '@mossyblog/flecs-ts';",
    false,
  ],
];
const lintCommand = JSON.parse(
  readFileSync(new URL("../../package.json", import.meta.url), "utf8"),
).scripts.lint.split(" && ")[0];
const lintPatterns = [...lintCommand.matchAll(/"([^"]+)"/g)].map(
  (match) => match[1],
);

for (const [filePath, code, rejected] of discoveryCases) {
  assert.ok(
    lintPatterns.some((glob) => path.matchesGlob(filePath, glob)),
    filePath,
  );
  assert.equal(await eslint.isPathIgnored(filePath), false, filePath);
  const [result] = await eslint.lintText(code, { filePath });
  assert.equal(
    result.messages.some((message) => message.fatal),
    false,
    filePath,
  );
  assert.equal(
    result.messages.some(
      (message) =>
        message.ruleId === boundary && message.messageId === "dependency",
    ),
    rejected,
    filePath,
  );
}

console.log(
  `${discoveryCases.length} source discovery and suppression controls passed`,
);

const sqlCommentCases = [
  [
    adapter,
    'handle.query("/* report */ SELECT value " + "FROM flecs.components WHERE name=\'State\'");',
    "vocabulary",
  ],
  [
    consumer,
    "const sql = '/* report */ SELECT value ' + 'FROM flecs.components'; void sql;",
    "sql",
  ],
  [
    adapter,
    "handle.query(\"SELECT value FROM flecs.components WHERE name='State'\");",
    "vocabulary",
  ],
  [
    adapter,
    "handle.query(\"/* report */ SELECT value FROM flecs.components WHERE name='State'\");",
    "vocabulary",
  ],
  [
    adapter,
    "handle.query(\"-- report\\nSELECT value FROM flecs.components WHERE name='State'\");",
    "vocabulary",
  ],
  [
    adapter,
    "handle.query(`/* outer /* inner */ report */ SELECT value FROM flecs.components WHERE name=$tag$State$tag$`);",
    "vocabulary",
  ],
  [
    adapter,
    "handle.query(\"SELECT value FROM flecs.components WHERE name=$1 /* 'State' */\", [name]);",
    null,
  ],
  [
    adapter,
    "handle.query(\"/* SELECT value FROM flecs.components WHERE name='State' */\");",
    null,
  ],
  [
    consumer,
    "const sql = '/* report */ SELECT value FROM flecs.components'; void sql;",
    "sql",
  ],
  [
    consumer,
    "const sql = `-- report\\nSELECT value FROM flecs.components`; void sql;",
    "sql",
  ],
  [
    consumer,
    'const example = "/* SELECT value FROM flecs.components */"; void example;',
    null,
  ],
  [
    consumer,
    "const example = \"'/* comment */ SELECT value FROM flecs.components'\"; void example;",
    null,
  ],
];

for (const [filePath, code, rejected] of sqlCommentCases) {
  const [result] = await eslint.lintText(code, { filePath });
  const failures = result.messages
    .filter(
      (message) =>
        message.ruleId === boundary &&
        ["vocabulary", "sql"].includes(message.messageId),
    )
    .map((message) => message.messageId);
  assert.deepEqual(failures, rejected ? [rejected] : [], code);
}

console.log(`${sqlCommentCases.length} SQL comment and quote controls passed`);

const statementCases = [
  ["const s = 'Select a tenant from the list'; void s;", false],
  ["const s = 'Delete from favourites'; void s;", false],
  ["const s = 'Insert into the list'; void s;", false],
  ["const s = 'Truncate the list'; void s;", false],
  ["const s = 'Lock the door'; void s;", false],
  ["const s = 'Please select an item from the menu below'; void s;", false],
  ["const s = 'select set_config'; void s;", false],
  ["const s = '/* c */ select id from t'; void s;", true],
  ["const s = '-- x\\nselect id from t'; void s;", true],
  ["const s = 'select id from flecs.components'; void s;", true],
  ["const s = 'SELECT   *\\n FROM \"Table\"'; void s;", true],
  ["const s = 'select set_config($1,$2,true)'; void s;", true],
  [
    "const s = 'select set_config(\\'flecs.tenant_id\\', $1, true)'; void s;",
    true,
  ],
  ["const s = 'truncate flecs.components'; void s;", true],
  ["const s = 'truncate table components restart identity'; void s;", true],
  [
    "const s = 'lock table flecs.components in access exclusive mode'; void s;",
    true,
  ],
  ["const s = 'delete from flecs.components where id = $1'; void s;", true],
  ["const s = 'delete from components where id = $1'; void s;", true],
  ["const s = 'insert into flecs.components (a) values ($1)'; void s;", true],
  ["const s = 'select ' + 'id ' + 'from t where x'; void s;", true],
  ["const a = 'truncate '; const s = a + 'flecs.components'; void s;", true],
  ["const s = `select id from ${'flecs.t'}`; void s;", true],
];

for (const [code, rejected] of statementCases) {
  const [result] = await eslint.lintText(code, {
    filePath: "src/http/trace.ts",
  });
  assert.equal(
    result.messages.some(
      (message) => message.ruleId === boundary && message.messageId === "sql",
    ),
    rejected,
    code,
  );
}

console.log(`${statementCases.length} SQL statement detection controls passed`);

const drivers = [
  "pg",
  "pg-pool",
  "pg-native",
  "pg-promise",
  "postgres",
  "@neondatabase/serverless",
  "drizzle-orm",
  "drizzle-orm/pg-core",
  "kysely",
  "knex",
  "typeorm",
  "sequelize",
  "prisma",
  "@prisma/client",
  "@electric-sql/pglite",
  "better-sqlite3",
  "mysql2",
  "mongodb",
];

for (const name of drivers) {
  for (const [filePath, rejected] of [
    ["src/http/trace.ts", true],
    ["src/postgres/adapter.ts", false],
  ]) {
    const [result] = await eslint.lintText(`import x from "${name}"; void x;`, {
      filePath,
    });
    assert.equal(
      result.messages.some(
        (message) =>
          message.ruleId === boundary && message.messageId === "dependency",
      ),
      rejected,
      `${name} in ${filePath}`,
    );
  }
}

for (const name of ["pgsql-tools", "kysely-extras", "knexish", "zod"]) {
  const [result] = await eslint.lintText(`import x from "${name}"; void x;`, {
    filePath: "src/http/trace.ts",
  });
  assert.equal(
    result.messages.some((message) => message.messageId === "dependency"),
    false,
    name,
  );
}

console.log(`${drivers.length} database driver denylist controls passed`);

for (const [code, expected] of [
  ["export const a = 'Subject'; export const b = 'Role';", 2],
  ["export const c = 'Unrelated';", 0],
]) {
  const [result] = await eslint.lintText(code, {
    filePath: "src/postgres/storage.ts",
  });
  assert.equal(
    result.messages.filter((message) => message.messageId === "vocabulary")
      .length,
    expected,
    code,
  );
}

console.log("2 Registry-typed feature name harvest controls passed");

const stateBoundaryCases = [
  [neutralRuntime, "void import(`../documents/slice`);", "feature"],
  [adapter, 'export * from "@domain/billing";', null],
  [neutralRuntime, 'void module["require"]("../documents/draft");', "feature"],
  [
    "src/security/slice.ts",
    "void import(`../postgres/adapter`);",
    "dependency",
  ],
  [
    neutralRuntime,
    "const state = new WeakMap<object, unknown>(); void state;",
    "transactionMap",
  ],
  [
    neutralRuntime,
    'const state = new globalThis["WeakMap"](); void state;',
    "transactionMap",
  ],
  [neutralRuntime, "export function attempt() { return new WeakMap(); }", null],
  [
    "src/ecs/transaction-capability.ts",
    "const rawByHandle = new WeakMap(); void rawByHandle;",
    null,
  ],
  [
    "src/ecs/projection-cache.ts",
    "export const cacheKeys = new Map();",
    "cacheInternal",
  ],
  [
    "src/ecs/projection-cache.ts",
    "const cacheKeys = new Map(); export { cacheKeys as projectionCache };",
    "cacheInternal",
  ],
  [
    "src/ecs/projection-cache.ts",
    "const cacheKeys = new Map(); export function projectionCache() { return cacheKeys.size; }",
    null,
  ],
  ["src/index.ts", 'export * from "./ecs/state-store";', "cacheInternal"],
  [
    "src/index.ts",
    'export { internalStateOf as projectionCache } from "./ecs/transaction-internals";',
    "cacheInternal",
  ],
];

for (const [filePath, code, expected] of stateBoundaryCases) {
  const [{ messages }] = await eslint.lintText(code, { filePath });

  assert.deepEqual(
    messages
      .filter(({ ruleId }) => ruleId === boundary)
      .map(({ messageId }) => messageId),
    expected ? [expected] : [],
    code,
  );
}

console.log(`${stateBoundaryCases.length} ECS state controls passed`);

const configuredBoundaryEslint = new ESLint({
  overrideConfigFile: true,
  overrideConfig: [
    {
      files: ["**/*.{ts,mts,cts}"],
      languageOptions: {
        parser: tseslint.parser,
      },
      plugins: {
        architecture: {
          rules: {
            "ecs-boundary": createEcsBoundaryRule({
              domainBanPatterns: [/(?:^|\/)(?:billing|ledger)(?:[./]|$)/],
              browserDirs: ["apps/web/"],
            }),
          },
        },
      },
      rules: {
        "architecture/ecs-boundary": "error",
      },
    },
  ],
});

const configuredCases = [
  [adapter, 'export * from "@domain/billing";', "feature"],
  ["apps/web/src/view.ts", "declare const db: { insert(x: unknown): void }; db.insert({});", "browser"],
  ["apps/web/src/view.ts", "declare const postgrest: { rpc(x: string): void }; postgrest.rpc('x');", "browser"],
  ["apps/web/src/view.ts", "declare const client: { insert(x: unknown): void }; client.insert({});", null],
];

for (const [filePath, code, expected] of configuredCases) {
  const [{ messages }] = await configuredBoundaryEslint.lintText(code, {
    filePath,
  });
  assert.equal(
    messages.some((message) => message.fatal),
    false,
    code,
  );
  assert.deepEqual(
    messages
      .filter(({ ruleId }) => ruleId === boundary)
      .map(({ messageId }) => messageId),
    expected ? [expected] : [],
    code,
  );
}

console.log(`${configuredCases.length} configured ECS boundary controls passed`);

await import("./module-architecture.mjs");
