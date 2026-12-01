import ts from "typescript";

/**
 * Mechanical form of the test-intent-header rule:
 * every `test(`/`it(` call (also `void test(`, `test.skip/only/todo`) and every case
 * definition of a case library (an object literal carrying a string `id` and a `run`
 * member) needs a JSDoc block directly above it with a non-empty `@intent` and a
 * non-empty `@guards`. Titles (the test title, or the case `id`) must describe
 * behaviour, so they may not carry audit or ticket ids.
 */

export const ticketIdPattern =
  /\b[HMLSABUCP]\d{1,2}\b|\b[HMLSABUCPD]-\d{1,3}\b|\bPhase \d|\bStage [A-Z]\b|\bScenario \d/;

const testCallees = new Set(["test", "it"]);
const testModifiers = new Set(["skip", "only", "todo"]);

function testNames(source) {
  const names = new Set(testCallees);
  const namespaces = new Set();

  for (const statement of source.statements) {
    if (
      !ts.isImportDeclaration(statement) ||
      !["node:test", "test"].includes(statement.moduleSpecifier.text)
    ) {
      continue;
    }

    const clause = statement.importClause;

    if (clause?.name) {
      names.add(clause.name.text);
    }

    const bindings = clause?.namedBindings;

    if (bindings && ts.isNamespaceImport(bindings)) {
      namespaces.add(bindings.name.text);
    } else if (bindings) {
      for (const entry of bindings.elements) {
        if (testCallees.has((entry.propertyName ?? entry.name).text)) {
          names.add(entry.name.text);
        }
      }
    }
  }

  return { names, namespaces };
}

function testCall(node, { names, namespaces }) {
  if (!ts.isCallExpression(node)) {
    return undefined;
  }

  function calleePath(callee) {
    if (ts.isIdentifier(callee)) {
      return [callee.text];
    }

    if (ts.isParenthesizedExpression(callee)) {
      return calleePath(callee.expression);
    }

    if (ts.isPropertyAccessExpression(callee)) {
      const receiver = calleePath(callee.expression);
      return receiver.length ? [...receiver, callee.name.text] : [];
    }

    if (ts.isElementAccessExpression(callee)) {
      const receiver = calleePath(callee.expression);
      return receiver.length
        ? [...receiver, stringValue(callee.argumentExpression)]
        : [];
    }

    return [];
  }

  const parts = calleePath(node.expression);
  const namespace = namespaces.has(parts[0]);
  const [base, ...modifiers] = namespace ? parts.slice(1) : parts;
  const callees = namespace ? testCallees : names;

  if (
    (callees.has(base) || (namespace && base === "only")) &&
    modifiers.every((modifier) => testModifiers.has(modifier))
  ) {
    return { focused: base === "only" || modifiers.includes("only") };
  }

  return undefined;
}

function stringValue(node) {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }

  if (ts.isTemplateExpression(node)) {
    return [node.head.text, ...node.templateSpans.map((s) => s.literal.text)]
      .join(" ")
      .trim();
  }

  return undefined;
}

// A case definition: `{ id: "...", ..., run(...) {} }` / `run: async () => {}`.
function caseId(node) {
  if (!ts.isObjectLiteralExpression(node)) {
    return undefined;
  }

  let id;
  let hasRun = false;

  for (const member of node.properties) {
    const name =
      member.name &&
      (ts.isIdentifier(member.name) || ts.isStringLiteral(member.name))
        ? member.name.text
        : undefined;

    if (name === "run") {
      hasRun = true;
    } else if (name === "id" && ts.isPropertyAssignment(member)) {
      id = stringValue(member.initializer);
    }
  }

  return hasRun ? id : undefined;
}

function anchorOf(node) {
  let current = node;

  while (
    current.parent &&
    (ts.isParenthesizedExpression(current.parent) ||
      ts.isVoidExpression(current.parent) ||
      ts.isAwaitExpression(current.parent) ||
      (ts.isCallExpression(current.parent) &&
        ts.isObjectLiteralExpression(current) &&
        ts.isIdentifier(current.parent.expression) &&
        ["characterize", "defineCase"].includes(
          current.parent.expression.text,
        )))
  ) {
    current = current.parent;
  }

  return current.parent && ts.isExpressionStatement(current.parent)
    ? current.parent
    : node;
}

function tagBodies(comment) {
  const lines = comment
    .slice(3, -2)
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*\*? ?/, ""));
  const tags = new Map();
  let current;

  for (const line of lines) {
    const tag = /^@(\w+)(?:\s|$)/.exec(line);

    if (tag) {
      current = [];
      const entries = tags.get(tag[1]) ?? [];
      entries.push(current);
      tags.set(tag[1], entries);
      current.push(line.slice(tag[0].length));
    } else if (current) {
      current.push(line);
    }
  }

  return tags;
}

function headerOf(text, anchor) {
  const ranges = ts.getLeadingCommentRanges(text, anchor.getFullStart()) ?? [];
  const last = ranges[ranges.length - 1];

  if (!last || !text.startsWith("/**", last.pos)) {
    return undefined;
  }

  const between = text.slice(last.end, anchor.getStart());
  const lineStart = text.lastIndexOf("\n", last.pos - 1) + 1;

  if (!/^[ \t]*$/.test(text.slice(lineStart, last.pos))) {
    return undefined;
  }

  if (!/^[ \t]*\r?\n[ \t]*$/.test(between)) {
    return undefined;
  }

  return text.slice(last.pos, last.end);
}

/** Violations (strings) of the test-header rule in one TypeScript source file. */
export function inspectTestHeaders(fileName, text) {
  const source = ts.createSourceFile(
    fileName,
    text,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  );
  const problems = [];
  const names = testNames(source);

  const check = (node, kind, title, focused = false) => {
    const where = `${fileName}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
    const label = `${kind} ${JSON.stringify(title ?? "(dynamic title)")}`;
    const header = headerOf(text, anchorOf(node));

    if (header === undefined) {
      problems.push(`${where}: ${label} has no JSDoc block directly above it`);
    } else {
      const tags = tagBodies(header);

      for (const tag of ["intent", "guards"]) {
        const entries = tags.get(tag) ?? [];

        if (entries.length > 1) {
          problems.push(`${where}: ${label} header repeats @${tag}`);
        }

        if (
          entries.length === 0 ||
          entries.some((lines) => !lines.join(" ").trim())
        ) {
          problems.push(`${where}: ${label} header lacks a non-empty @${tag}`);
        }
      }
    }

    if (focused) {
      problems.push(`${where}: ${label} uses a focused .only test`);
    }

    if (title !== undefined && ticketIdPattern.test(title)) {
      problems.push(
        `${where}: ${label} title carries a ticket/audit id; describe the behaviour (audit ids belong in @guards)`,
      );
    }
  };

  const visit = (node) => {
    const call = testCall(node, names);

    if (call) {
      const [first] = node.arguments;

      check(node, "test", first && stringValue(first), call.focused);
    } else {
      const id = caseId(node);

      if (id !== undefined) {
        check(node, "case", id);
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(source);

  return problems;
}
