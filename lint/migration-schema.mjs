import { createHash } from "node:crypto";
import * as defaultInventory from "./migration-inventory.mjs";

export function tokenizeSql(sql, line = 1) {
  const tokens = [];
  let index = 0;

  function take(length, kind, value) {
    if (kind) {
      tokens.push({ kind, value, line });
    }

    line += (sql.slice(index, index + length).match(/\n/g) ?? []).length;
    index += length;
  }

  while (index < sql.length) {
    const remaining = sql.slice(index);
    const space = /^(?:\s+|--[^\n]*)/.exec(remaining);

    if (space) {
      take(space[0].length);
      continue;
    }

    if (remaining.startsWith("/*")) {
      let level = 1;
      let next = index + 2;

      while (next < sql.length && level) {
        if (sql.startsWith("/*", next)) {
          level++;
          next += 2;
        } else if (sql.startsWith("*/", next)) {
          level--;
          next += 2;
        } else {
          next++;
        }
      }

      if (level) {
        throw Error(`line ${line} has an unterminated comment`);
      }

      take(next - index);
      continue;
    }

    const marker = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(remaining)?.[0];

    if (marker) {
      const end = sql.indexOf(marker, index + marker.length);

      if (end < 0) {
        throw Error(`line ${line} has an unterminated dollar quote`);
      }

      take(
        end + marker.length - index,
        "body",
        sql.slice(index + marker.length, end),
      );
      continue;
    }

    const escaped = /^[Ee]'/.test(remaining);
    const quote = escaped ? "'" : remaining[0];

    if (quote === "'" || quote === '"') {
      let end = index + (escaped ? 2 : 1);
      let value = "";

      for (;;) {
        if (end === sql.length) {
          throw Error(`line ${line} has an unterminated quote`);
        }

        const next = sql[end++];

        if (escaped && next === "\\" && end < sql.length) {
          value += next + sql[end++];
        } else if (next === quote && sql[end] === quote) {
          value += quote;
          end++;
        } else if (next === quote) {
          break;
        } else {
          value += next;
        }
      }

      take(
        end - index,
        quote === '"' ? "identifier" : escaped ? "encoded" : "string",
        value,
      );
      continue;
    }

    const word = /^[A-Za-z_][A-Za-z0-9_$]*/.exec(remaining)?.[0];

    if (word) {
      take(word.length, "word", word.toLowerCase());
    } else {
      take(1, "symbol", quote);
    }
  }

  return tokens;
}

const word = (token, value) => token?.kind === "word" && token.value === value;
const symbol = (token, value) =>
  token?.kind === "symbol" && token.value === value;
const identifier = (token) =>
  token?.kind === "word" || token?.kind === "identifier"
    ? token.value
    : undefined;

function skip(tokens, index, words) {
  return words.every((value, offset) => word(tokens[index + offset], value))
    ? index + words.length
    : index;
}

function name(tokens, start) {
  const first = identifier(tokens[start]);
  const second =
    symbol(tokens[start + 1], ".") && identifier(tokens[start + 2]);
  return second
    ? { value: `${first}.${second}`, next: start + 3 }
    : {
        value: first?.includes(".") ? JSON.stringify(first) : first,
        next: start + 1,
      };
}

function members(tokens, start, endSymbol) {
  const groups = [];
  let current = [];
  let depth = 0;

  for (let index = start; index < tokens.length; index++) {
    const token = tokens[index];

    if (!depth && symbol(token, endSymbol)) {
      return [...groups, current];
    }

    if (!depth && symbol(token, ",")) {
      groups.push(current);
      current = [];
      continue;
    }

    if (symbol(token, "(") || symbol(token, "[")) {
      depth++;
    }

    if (symbol(token, ")") || symbol(token, "]")) {
      depth--;
    }

    current.push(token);
  }

  return [...groups, current];
}

function matches(tokens, index, keywords) {
  return keywords
    .split(" ")
    .every((keyword, offset) => word(tokens[index + offset], keyword));
}

function normalize(tokens) {
  return tokens
    .map((token) => {
      if (token.kind === "string") {
        return `'${token.value}'`;
      }

      if (token.kind === "encoded") {
        return `E'${token.value}'`;
      }

      if (token.kind === "body") {
        return "$$";
      }

      if (token.kind === "identifier") {
        return /^[a-z_][a-z0-9_$]*$/.test(token.value)
          ? token.value
          : JSON.stringify(token.value);
      }

      return token.value;
    })
    .join(" ")
    .replace(/ \. /g, ".");
}

const statementOf = (sql) => normalize(tokenizeSql(sql));

function statements(tokens) {
  const result = [[]];

  for (const token of tokens) {
    if (symbol(token, ";")) {
      result.push([]);
    } else {
      result.at(-1).push(token);
    }
  }

  return result.filter((entry) => entry.length);
}

const proceduralCommands = new Set([
  "alter",
  "comment",
  "create",
  "do",
  "drop",
  "execute",
  "grant",
  "reindex",
  "revoke",
  "set",
  "truncate",
]);

function* migrationCommands(tokens, procedural = false) {
  for (const chunk of statements(tokens)) {
    const start = procedural
      ? chunk.findIndex(
          (token, index) =>
            token.kind === "word" &&
            proceduralCommands.has(token.value) &&
            (index === 0 ||
              ["begin", "then", "else", "loop"].some((keyword) =>
                word(chunk[index - 1], keyword),
              )),
        )
      : 0;

    const command = chunk.slice(Math.max(start, 0));
    const text = normalize(command);
    yield { tokens: command, text, procedural };

    const body = word(command[0], "do")
      ? command[word(command[1], "language") ? 3 : 1]
      : /^create (?:or replace )?function /.test(text)
        ? command.find(
            (token, index) =>
              word(command[index - 1], "as") &&
              ["body", "string", "encoded"].includes(token.kind),
          )
        : undefined;

    if (body?.kind === "encoded") {
      throw Error(`line ${body.line} uses an unsupported encoded SQL body`);
    }

    if (body?.kind === "body" || body?.kind === "string") {
      yield* migrationCommands(tokenizeSql(body.value, body.line), true);
    }
  }
}

const forwardOnly =
  "applied migrations are immutable: add a new forward migration with a later timestamp instead of editing, renaming or inserting before pinned files";

/**
 * Create a migration inspector for a core + optional domain-specific inventory.
 */
export function createMigrationInspector(options = {}) {
  const schema = options.schema ?? "flecs";
  const runtimeRole = options.runtimeRole ?? "flecs_runtime";
  const provisionerRole = options.provisionerRole ?? "flecs_provisioner";
  const gucPrefix = options.gucPrefix ?? schema;
  const revokeRoles = Array.isArray(options.revokeRoles)
    ? options.revokeRoles.join(", ")
    : (options.revokeRoles ?? "PUBLIC");
  const isDefaultInventory =
    schema === "flecs" &&
    runtimeRole === "flecs_runtime" &&
    provisionerRole === "flecs_provisioner" &&
    gucPrefix === "flecs" &&
    options.historical === undefined;
  const inventory = isDefaultInventory
    ? defaultInventory
    : defaultInventory.createCoreMigrationInventory({
        schema,
        runtimeRole,
        provisionerRole,
        gucPrefix,
        historical: options.historical,
      });
  const tenantPredicate = `tenant_id = nullif(current_setting('${gucPrefix}.tenant_id', true), '')::uuid`;
  const canonicalPolicy = (table) =>
    statementOf(
      `CREATE POLICY tenant ON ${schema}.${table} USING (${tenantPredicate}) WITH CHECK (${tenantPredicate})`,
    );

  const cfg = {
    schema,
    runtimeRole,
    provisionerRole,
    gucPrefix,
    revokeRoles,
    tables: options.tables ?? inventory.tables,
    historical: inventory.historical,
    sequences: options.sequences ?? inventory.sequences,
    functions: options.functions ?? inventory.functions,
    retiredTables: options.retiredTables ?? inventory.retiredTables,
    retiredColumns: options.retiredColumns ?? inventory.retiredColumns,
    retiredSequences: options.retiredSequences ?? inventory.retiredSequences,
    retiredFunctions: options.retiredFunctions ?? inventory.retiredFunctions,
    tableConstraints: options.tableConstraints ?? inventory.tableConstraints,
    reviewedSchemas: options.reviewedSchemas ?? inventory.reviewedSchemas,
    reviewedRoles: options.reviewedRoles ?? inventory.reviewedRoles,
    reviewedPolicyChanges:
      options.reviewedPolicyChanges ?? inventory.reviewedPolicyChanges,
    reviewedCustomPolicies:
      options.reviewedCustomPolicies ?? inventory.reviewedCustomPolicies,
    reviewedProvisionerGrants:
      options.reviewedProvisionerGrants ?? inventory.reviewedProvisionerGrants,
    reviewedCustomGrants: options.reviewedCustomGrants ?? [],
    customRlsSchemas: new Set(options.customRlsSchemas ?? []),
    customGrantLabel: options.customGrantLabel ?? "custom schema",
    extraQualifiedSchemas: new Set(options.extraQualifiedSchemas ?? []),
    reviewedFunctionDefinitions:
      options.reviewedFunctionDefinitions ??
      inventory.reviewedFunctionDefinitions,
    definerFunctions: options.definerFunctions ?? inventory.definerFunctions,
    reviewedFunctionAlterations:
      options.reviewedFunctionAlterations ??
      inventory.reviewedFunctionAlterations,
  };

  const newestPinned = cfg.historical.size
    ? [...cfg.historical.keys()].sort().at(-1)
    : "";
  const reviewedStatements = {
    roles: new Set(cfg.reviewedRoles.map(statementOf)),
    policyChanges: new Set(cfg.reviewedPolicyChanges.map(statementOf)),
    customPolicies: new Set(cfg.reviewedCustomPolicies.map(statementOf)),
    alterFunctions: new Set(cfg.reviewedFunctionAlterations.map(statementOf)),
    provisionerGrants: new Set(cfg.reviewedProvisionerGrants.map(statementOf)),
    customGrants: new Set(cfg.reviewedCustomGrants.map(statementOf)),
  };

  function inspectDdl(tokens, reject) {
    const [token] = tokens;

    function knownTable(table, tokenNode) {
      const columns = cfg.tables.get(table);

      if (!columns) {
        reject(tokenNode, `uses unreviewed table ${table ?? "(missing name)"}`);
      }

      return columns;
    }

    function knownColumn(columns, tokenNode) {
      const column = identifier(tokenNode);

      if (!columns?.has(column)) {
        reject(
          tokenNode,
          `uses unreviewed physical column ${column ?? "(missing name)"}`,
        );
      }
    }

    function inspectAlter(parts, table, columns, start) {
      const [action] = parts;

      if (word(action, "add") || word(action, "drop")) {
        let next = skip(parts, 1, ["column"]);
        next = skip(parts, next, ["if", "not", "exists"]);
        next = skip(parts, next, ["if", "exists"]);
        const target = parts[next];

        if (
          !cfg.tableConstraints.has(target?.kind === "word" ? target.value : "")
        ) {
          const column = identifier(target);

          if (
            !word(action, "drop") ||
            !cfg.retiredColumns.get(table)?.has(column)
          ) {
            knownColumn(columns, target);
          }
        }
      } else if (word(action, "alter")) {
        knownColumn(columns, parts[skip(parts, 1, ["column"])]);
      } else if (word(action, "rename")) {
        if (word(parts[1], "to")) {
          const target = identifier(parts[2]);
          knownTable(`${table?.split(".")[0]}.${target}`, parts[2]);
        } else {
          const index = skip(parts, 1, ["column"]);
          knownColumn(columns, parts[index]);
          knownColumn(columns, parts[index + 2]);
        }
      } else {
        const rls = parts
          .map((t) => (t.kind === "word" ? t.value : ""))
          .join(" ");

        if (
          !/^(?:enable|disable|force|no force) row level security$/.test(rls)
        ) {
          reject(action ?? start, "has an unsupported table alteration");
        }
      }
    }

    let kind = skip(tokens, 1, ["or", "replace"]);

    while (
      [
        "temp",
        "temporary",
        "unlogged",
        "foreign",
        "materialized",
        "unique",
      ].some((modifier) => word(tokens[kind], modifier))
    ) {
      kind++;
    }

    let start = skip(tokens, kind + 1, ["if", "not", "exists"]);
    start = skip(tokens, start, ["if", "exists"]);
    start = skip(tokens, start, ["only"]);
    start = skip(tokens, start, ["concurrently"]);
    const object = name(tokens, start);

    if (word(tokens[kind], "table")) {
      if (word(token, "drop")) {
        for (const group of members(tokens, start, ";")) {
          const target = name(group, 0).value;

          if (!cfg.tables.has(target) && !cfg.retiredTables.has(target)) {
            reject(
              token,
              `uses unreviewed table ${target ?? "(missing name)"}`,
            );
          }
        }

        return;
      }

      const columns = knownTable(object.value, token);

      if (!columns) {
        return;
      }

      if (word(token, "create")) {
        const layout = tokens.slice(object.next);
        let nesting = 0;
        const closesColumns = layout.findIndex((entry) => {
          if (symbol(entry, "(")) {
            nesting++;
          }

          if (symbol(entry, ")")) {
            nesting--;
          }

          return nesting === 0 && symbol(entry, ")");
        });

        if (
          layout.some(
            (entry) => word(entry, "inherits") || word(entry, "like"),
          )
        ) {
          reject(token, "cannot inherit an implicit table layout");
        } else if (
          !symbol(tokens[object.next], "(") ||
          closesColumns < 0 ||
          layout.slice(closesColumns + 1).some((entry) => word(entry, "as"))
        ) {
          reject(token, "must declare the reviewed table columns explicitly");
        } else {
          for (const fields of members(tokens, object.next + 1, ")")) {
            const first = identifier(fields[0]);

            if (
              fields.length &&
              (fields[0].kind === "identifier" ||
                !cfg.tableConstraints.has(first))
            ) {
              knownColumn(columns, fields[0]);
            }
          }
        }
      } else if (word(token, "alter")) {
        for (const parts of members(tokens, object.next, ";")) {
          inspectAlter(parts, object.value, columns, token);
        }
      }
    } else {
      inspectOtherDdl(tokens, token, kind, start, object, knownTable, reject);
    }
  }

  function inspectOtherDdl(
    tokens,
    token,
    kind,
    start,
    object,
    knownTable,
    reject,
  ) {
    if (word(tokens[kind], "sequence")) {
      if (word(token, "drop")) {
        for (const group of members(tokens, start, ";")) {
          const target = name(group, 0).value;

          if (
            !cfg.sequences.has(target) &&
            !cfg.retiredSequences.has(target)
          ) {
            reject(
              token,
              `uses unreviewed sequence ${target ?? "(missing name)"}`,
            );
          }
        }

        return;
      }

      if (!cfg.sequences.has(object.value)) {
        reject(token, `uses unreviewed sequence ${object.value}`);
      }
    } else if (word(tokens[kind], "function")) {
      if (word(token, "drop")) {
        for (const group of members(tokens, start, ";")) {
          const target = name(group, 0).value;

          if (
            !cfg.functions.has(target) &&
            !cfg.retiredFunctions.has(target)
          ) {
            reject(
              token,
              `uses unreviewed function ${target ?? "(missing name)"}`,
            );
          }
        }

        return;
      }

      if (word(token, "alter")) {
        if (!reviewedStatements.alterFunctions.has(normalize(tokens))) {
          reject(token, `alters unreviewed function ${object.value}`);
        }
      } else if (!cfg.functions.has(object.value)) {
        reject(token, `uses unreviewed function ${object.value}`);
      }
    } else if (word(tokens[kind], "role")) {
      if (
        !word(token, "create") ||
        !reviewedStatements.roles.has(normalize(tokens))
      ) {
        reject(
          token,
          `uses an unreviewed role operation (only ${cfg.reviewedRoles.join("; ")} are reviewed)`,
        );
      }
    } else if (word(tokens[kind], "schema")) {
      if (!word(token, "create") || !cfg.reviewedSchemas.has(object.value)) {
        reject(token, `uses unreviewed schema ${object.value}`);
      }
    } else if (
      ["index", "policy", "trigger"].some((entry) => word(tokens[kind], entry))
    ) {
      if (word(tokens[kind], "policy") && !word(token, "create")) {
        if (
          !word(token, "alter") ||
          !reviewedStatements.policyChanges.has(normalize(tokens))
        ) {
          reject(
            token,
            `changes a policy outside the reviewed statements (${cfg.reviewedPolicyChanges.join("; ")})`,
          );
        }
      } else if (!word(token, "drop") && !word(token, "alter")) {
        const on = tokens.findIndex(
          (entry, at) => at >= object.next && word(entry, "on"),
        );

        if (on > -1) {
          knownTable(
            name(tokens, skip(tokens, on + 1, ["only"])).value,
            token,
          );
        } else {
          reject(token, "is missing a reviewed table target");
        }
      }
    } else {
      reject(
        token,
        `uses an unreviewed schema operation ${tokens[kind]?.value ?? "(missing kind)"}`,
      );
    }
  }

  function scan(tokens, issues, procedural) {
    const [command] = tokens;
    const reject = (token, message) =>
      issues.push(`line ${token.line} ${message}`);

    if (["create", "alter", "drop"].some((keyword) => word(command, keyword))) {
      inspectDdl(tokens, reject);
    }

    if (word(command, "truncate")) {
      reject(command, "TRUNCATE is forbidden in migrations");
    }

    for (const [index, token] of tokens.entries()) {
      const next = tokens[index + 1];

      if (
        word(token, "select") &&
        !procedural &&
        members(tokens, index + 1, ";")
          .flat()
          .some((entry) => word(entry, "into"))
      ) {
        reject(token, "uses SELECT INTO to create a physical table");
      }

      if (
        word(command, "alter") &&
        word(tokens[1], "table") &&
        (matches(tokens, index, "disable row level security") ||
          matches(tokens, index, "no force row level security"))
      ) {
        reject(
          token,
          "cannot DISABLE ROW LEVEL SECURITY or use NO FORCE ROW LEVEL SECURITY",
        );
      }

      if (word(token, "set")) {
        const setting = skip(tokens, skip(tokens, index + 1, ["local"]), [
          "session",
        ]);

        if (
          identifier(tokens[setting]) === "row_security" &&
          (symbol(tokens[setting + 1], "=") ||
            word(tokens[setting + 1], "to")) &&
          (tokens[setting + 2]?.kind === "encoded" ||
            /^(?:of|off|f|fa|fal|fals|false|n|no|0)$/i.test(
              tokens[setting + 2]?.value ?? "",
            ))
        ) {
          reject(token, "cannot set row_security off");
        }
      }

      if (
        word(token, "set_config") &&
        symbol(next, "(") &&
        tokens[index + 2]?.value === "row_security" &&
        symbol(tokens[index + 3], ",")
      ) {
        reject(token, "cannot change row_security through set_config");
      }

      if (
        word(token, "references") &&
        !word(command, "grant") &&
        !word(command, "revoke")
      ) {
        const target = name(tokens, index + 1).value;

        if (!cfg.tables.has(target)) {
          reject(token, `uses unreviewed table ${target ?? "(missing name)"}`);
        }
      }

      if (
        word(token, "execute") &&
        !word(next, "function") &&
        !word(command, "grant") &&
        !word(command, "revoke")
      ) {
        reject(token, "executes unreviewed dynamic SQL");
      }
    }
  }

  function inspectConcurrentIndexes(list, issues) {
    const online = ({ tokens }) =>
      (word(tokens[0], "create") &&
        matches(tokens, skip(tokens, 1, ["unique"]), "index concurrently")) ||
      matches(tokens, 0, "drop index concurrently");
    const transactional = ({ tokens, procedural }) =>
      !procedural &&
      [
        "begin",
        "start",
        "commit",
        "end",
        "rollback",
        "abort",
        "savepoint",
        "release",
      ].some((keyword) => word(tokens[0], keyword));
    const ddl = ({ tokens }) =>
      [
        "alter",
        "comment",
        "create",
        "drop",
        "grant",
        "reindex",
        "revoke",
        "truncate",
      ].some((keyword) => word(tokens[0], keyword)) ||
      matches(tokens, 0, "security label") ||
      matches(tokens, 0, "import foreign schema");
    const mixed = list.some(
      (command) => transactional(command) || (ddl(command) && !online(command)),
    );

    for (const command of list.filter(online)) {
      if (command.procedural || mixed) {
        issues.push(
          `line ${command.tokens[0].line} CONCURRENTLY requires a standalone non-transactional index migration`,
        );
      }
    }
  }

  function inspectRls(list, issues) {
    const created = [];

    for (const { tokens, text } of list) {
      const line = tokens[0].line;

      if (
        word(tokens[0], "create") &&
        /^create (?:unlogged )?table /.test(text)
      ) {
        let start = skip(tokens, 1, ["unlogged"]);
        start = skip(tokens, start + 1, ["if", "not", "exists"]);
        const target = name(tokens, start).value;
        const targetSchema = target?.split(".")[0];

        if (
          targetSchema === cfg.schema ||
          (targetSchema && cfg.customRlsSchemas.has(targetSchema))
        ) {
          created.push(target);
        }
      } else if (word(tokens[0], "create") && word(tokens[1], "policy")) {
        const target = name(tokens, tokens.findIndex((t) => word(t, "on")) + 1);
        const schemaPrefix = `${cfg.schema}.`;
        const tableName = target.value?.startsWith(schemaPrefix)
          ? target.value.slice(schemaPrefix.length)
          : target.value;

        if (
          text !== canonicalPolicy(tableName) &&
          !reviewedStatements.customPolicies.has(text) &&
          !/^create policy \S+ on \S+ as restrictive /.test(text)
        ) {
          issues.push(
            `line ${line} policy must be the canonical tenant policy (${tenantPredicate}), AS RESTRICTIVE, or a reviewed custom policy`,
          );
        }
      } else if (word(tokens[0], "grant") || word(tokens[0], "revoke")) {
        if (word(tokens[0], "revoke")) {
          continue;
        }

        if (!tokens.some((entry) => word(entry, "on"))) {
          issues.push(
            `line ${line} grants a role membership, which is never reviewed`,
          );
          continue;
        }

        if (
          reviewedStatements.provisionerGrants.has(text) ||
          reviewedStatements.customGrants.has(text)
        ) {
          continue;
        }

        const to = tokens.findLastIndex((entry) => word(entry, "to"));
        const on = tokens.findIndex((entry) => word(entry, "on"));
        const touchesCustomSchema =
          on > -1 &&
          to > on &&
          tokens
            .slice(on + 1, to)
            .some(
              (entry) =>
                entry.kind === "word" && cfg.customRlsSchemas.has(entry.value),
            );

        if (touchesCustomSchema) {
          issues.push(
            `line ${line} ${cfg.customGrantLabel} grant is outside the reviewed statements`,
          );
          continue;
        }

        const grantees = tokens
          .slice(to + 1)
          .filter((entry) => !symbol(entry, ","))
          .map((entry) => identifier(entry));

        if (
          to < 0 ||
          grantees.some((grantee) => grantee !== cfg.runtimeRole)
        ) {
          issues.push(
            `line ${line} may only grant to ${cfg.runtimeRole}, never other roles or public`,
          );
        }
      }
    }

    for (const fq of created) {
      const has = (predicate) =>
        list.some(({ text, procedural }) => !procedural && predicate(text));
      const targetSchema = fq.split(".")[0];
      const isCustomSchema = cfg.customRlsSchemas.has(targetSchema);
      const missing = [
        [
          `alter table ${fq} enable row level security`,
          "ENABLE ROW LEVEL SECURITY",
        ],
        [
          `alter table ${fq} force row level security`,
          "FORCE ROW LEVEL SECURITY",
        ],
      ]
        .filter(([expected]) => !has((text) => text === expected))
        .map(([, label]) => label);

      if (isCustomSchema) {
        const hasPolicy = has(
          (text) =>
            text.startsWith("create policy ") &&
            text.split(/[ ,]/).includes(fq) &&
            reviewedStatements.customPolicies.has(text),
        );

        if (!hasPolicy) {
          missing.push("a reviewed RLS policy");
        }

        const hasGrant = has(
          (text) =>
            text.startsWith("grant ") &&
            text.split(/[ ,]/).includes(fq) &&
            reviewedStatements.customGrants.has(text),
        );

        if (!hasGrant) {
          missing.push(`a reviewed ${cfg.customGrantLabel} GRANT`);
        }
      } else {
        const schemaPrefix = `${cfg.schema}.`;
        const table = fq.startsWith(schemaPrefix)
          ? fq.slice(schemaPrefix.length)
          : fq;

        if (!has((text) => text === canonicalPolicy(table))) {
          missing.push("the canonical tenant policy");
        }

        const granted = has(
          (text) =>
            text.startsWith("grant ") &&
            text.split(/[ ,]/).includes(fq) &&
            text.endsWith(` to ${cfg.runtimeRole}`),
        );

        if (!granted) {
          missing.push(`a GRANT to ${cfg.runtimeRole}`);
        }
      }

      if (missing.length) {
        issues.push(
          `creates ${fq} without ${missing.join(", ")} in the same migration`,
        );
      }
    }
  }

  function inspectFunctions(list, issues) {
    const created = new Set();

    for (const { tokens } of list) {
      const line = tokens[0].line;
      const declaresDefiner = tokens.some(
        (entry, at) => word(entry, "security") && word(tokens[at + 1], "definer"),
      );
      const kindAt = skip(tokens, 1, ["or", "replace"]);
      const isCreate =
        word(tokens[0], "create") && word(tokens[kindAt], "function");
      const target = isCreate ? name(tokens, kindAt + 1).value : undefined;

      if (declaresDefiner && !cfg.definerFunctions.has(target)) {
        issues.push(
          `line ${line} SECURITY DEFINER is reviewed only for ${[...cfg.definerFunctions].join(" and ")}`,
        );
      }

      const reviewed = target
        ? cfg.reviewedFunctionDefinitions[target]
        : undefined;

      if (!reviewed) {
        continue;
      }

      created.add(target);
      const bodyAt = tokens.findIndex((entry) => entry.kind === "body");
      const header = bodyAt < 0 ? "" : normalize(tokens.slice(0, bodyAt));
      const allowedHeaders = reviewed.headers ?? [reviewed.header];

      if (!allowedHeaders.some((expected) => header === statementOf(expected))) {
        issues.push(
          `line ${line} ${target} must match its reviewed header exactly: ${allowedHeaders.join(" or ")}`,
        );
        continue;
      }

      const body = tokenizeSql(tokens[bodyAt].value, tokens[bodyAt].line);

      for (const [at, entry] of body.entries()) {
        const prev = body[at - 1];
        const next = body[at + 1];
        const qualified =
          symbol(next, "(") ||
          ((identifier(next) === cfg.schema ||
            word(next, "pg_catalog") ||
            (next?.kind === "word" &&
              cfg.extraQualifiedSchemas.has(next.value))) &&
            symbol(body[at + 2], "."));
        const statementBoundary =
          at === 0 ||
          symbol(prev, ";") ||
          (symbol(prev, ">") && symbol(body[at - 2], ">")) ||
          ["begin", "then", "else", "loop"].some((keyword) =>
            word(prev, keyword),
          );

        if ((word(entry, "set") || word(entry, "reset")) && statementBoundary) {
          issues.push(
            `line ${entry.line} ${target} may not change settings or the role (${entry.value})`,
          );
        }

        if (
          (word(entry, "join") ||
            (word(entry, "update") && !word(next, "set")) ||
            (word(entry, "from") && !word(body[at - 1], "distinct")) ||
            (word(entry, "into") && word(body[at - 1], "insert"))) &&
          !qualified
        ) {
          issues.push(
            `line ${entry.line} ${target} must schema-qualify every relation (the temp schema is searched first for unqualified names)`,
          );
        }
      }
    }

    for (const target of created) {
      const def = cfg.reviewedFunctionDefinitions[target];
      const { signature, triggerOnly } = def;
      const revokedRoleList = cfg.revokeRoles
        .split(",")
        .map((role) => role.trim())
        .filter(Boolean);
      const triggerRevokeRoles = revokedRoleList.some(
        (role) => role.toLowerCase() === cfg.runtimeRole.toLowerCase(),
      )
        ? cfg.revokeRoles
        : [...revokedRoleList, cfg.runtimeRole].join(", ");
      const requiredStatements =
        def.requiredStatements ??
        (triggerOnly
          ? [
              `REVOKE ALL ON FUNCTION ${signature} FROM ${def.revokeRoles ?? triggerRevokeRoles}`,
            ]
          : [
              `REVOKE ALL ON FUNCTION ${signature} FROM ${def.revokeRoles ?? cfg.revokeRoles}`,
              `GRANT EXECUTE ON FUNCTION ${signature} TO ${cfg.runtimeRole}`,
            ]);

      for (const required of requiredStatements) {
        if (
          !list.some(
            ({ text, procedural }) =>
              !procedural && text === statementOf(required),
          )
        ) {
          issues.push(`${target} needs the statement: ${required}`);
        }
      }

      if (triggerOnly) {
        const fnRef = statementOf(signature);

        if (
          list.some(
            ({ tokens, text, procedural }) =>
              !procedural && word(tokens[0], "grant") && text.includes(fnRef),
          )
        ) {
          issues.push(`${target} is trigger-only and must not grant EXECUTE`);
        }
      }
    }
  }

  function inspectMigration(filename, sql) {
    const expected = cfg.historical.get(filename);
    const diagnostics = [];
    let pinned = false;

    if (expected) {
      if (createHash("sha256").update(sql).digest("hex") === expected) {
        pinned = true;
      } else {
        diagnostics.push("historical migration bytes changed", forwardOnly);
      }
    } else if (newestPinned && filename <= newestPinned) {
      diagnostics.push(
        `unpinned migration sorts before the newest pinned migration ${newestPinned}`,
        forwardOnly,
      );
    }

    try {
      if (!pinned) {
        const list = [...migrationCommands(tokenizeSql(sql))];

        for (const { tokens, procedural } of list) {
          scan(tokens, diagnostics, procedural);
        }

        inspectConcurrentIndexes(list, diagnostics);
        inspectRls(list, diagnostics);
        inspectFunctions(list, diagnostics);
      }
    } catch (error) {
      diagnostics.push(error.message);
    }

    return diagnostics;
  }

  return {
    inspectMigration,
    historicalMigrationNames: [...cfg.historical.keys()],
    isApplicationRelation: (tableName) => cfg.tables.has(tableName),
    tokenizeSql,
  };
}

const defaultInspector = createMigrationInspector();

export const {
  inspectMigration,
  historicalMigrationNames,
  isApplicationRelation,
} = defaultInspector;
