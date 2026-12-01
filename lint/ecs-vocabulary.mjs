import ts from "typescript";

const componentName = /^[A-Z][A-Za-z0-9]*$/;
const definitionName = /^[A-Z][A-Za-z0-9]*$/;
const mutationMethods = new Set(["add", "remove", "has", "get", "set"]);
const registrationMethods = new Set(["tag", "relationship", "component"]);

// Matches both in-repo `.ts` sources and published `.d.ts` declaration files.
function apiClass(checker, type, name, file) {
  const filePattern = new RegExp(`/ecs/${file}(?:\\.d)?\\.ts$`);
  const parts = checker.getNonNullableType(type);
  const members = parts.isUnion() ? parts.types : [parts];
  return (
    members.length > 0 &&
    members.every((member) => {
      const symbol = member.getSymbol();
      return (
        symbol?.getName() === name &&
        symbol.declarations?.some((node) =>
          filePattern.test(node.getSourceFile().fileName),
        )
      );
    })
  );
}

const uuidPattern = /\{8\}.*\{4\}.*\{12\}|[0-9a-f]{8}-[0-9a-f]{4}/i;
const referenceLast = new Set([
  "id",
  "ids",
  "ref",
  "refs",
  "fk",
  "owner",
  "owners",
]);
const stateFlags = new Set([
  "active",
  "primary",
  "default",
  "enabled",
  "disabled",
  "required",
  "optional",
  "visible",
  "hidden",
  "public",
  "private",
  "archived",
  "deleted",
  "current",
  "final",
  "locked",
  "open",
  "closed",
  "valid",
  "verified",
  "approved",
  "paid",
  "billable",
  "taxable",
  "exempt",
  "recurring",
]);

function referenceKey(name, booleanValued) {
  const segments = name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split("_")
    .filter(Boolean);

  if (
    referenceLast.has(segments.at(-1)) ||
    segments.includes("fk") ||
    segments.includes("foreign")
  ) {
    return true;
  }

  return (
    booleanValued &&
    segments[0] === "is" &&
    segments.length > 1 &&
    !stateFlags.has(segments.slice(1).join(""))
  );
}

function propertyName(name) {
  return ts.isIdentifier(name) || ts.isStringLiteralLike(name)
    ? name.text
    : undefined;
}

function methodName(expression) {
  if (ts.isPropertyAccessExpression(expression)) {
    return expression.name.text;
  }

  if (
    ts.isElementAccessExpression(expression) &&
    ts.isStringLiteralLike(expression.argumentExpression)
  ) {
    return expression.argumentExpression.text;
  }

  return undefined;
}

const externalIdFilePattern = /\/ecs\/value(?:\.d)?\.ts$/;
const contextFilePattern = /\/contracts\/context(?:\.d)?\.ts$/;

export default {
  meta: {
    type: "problem",
    schema: [],
    messages: {
      componentName: "Use PascalCase for component names.",
      definitionName: "Use a valid name for this ECS definition.",
      meaning: "Describe the component value and give a second use.",
      payload: "Only components accept a value schema or payload.",
      empty: "Use a tag for a classification without a value.",
      reference:
        "Store values in components. Express references as entity relationships.",
      endpoint: "A relationship endpoint must be a domain entity handle.",
      kind: "Use the definition kind accepted by this ECS operation.",
      untyped:
        "Type information is required to check ECS vocabulary. Lint this TypeScript file with a project.",
    },
  },
  create(context) {
    const services = context.sourceCode.parserServices;

    if (!services?.program) {
      return /\.[cm]?tsx?$/.test(context.filename)
        ? {
            Program(node) {
              context.report({ node, messageId: "untyped" });
            },
          }
        : {};
    }

    const checker = services.program.getTypeChecker();
    const tsNode = (node) => services.esTreeNodeToTSNodeMap.get(node);
    const typeOf = (node) => checker.getTypeAtLocation(node);
    const report = (node, messageId) => context.report({ node, messageId });
    const isZod = (node) => checker.typeToString(typeOf(node)).includes("Zod");

    function staticString(node) {
      const type = typeOf(node);
      return type.isStringLiteral() ? type.value : undefined;
    }

    function definitionKinds(argument) {
      const type = checker.getNonNullableType(typeOf(argument));
      const members = type.isUnion() ? type.types : [type];
      const kinds = [];

      for (const member of members) {
        const property = checker.getPropertyOfType(member, "kind");

        if (!property) {
          return undefined;
        }

        const kind = checker.getTypeOfSymbolAtLocation(property, argument);
        const literals = kind.isUnion() ? kind.types : [kind];

        for (const literal of literals) {
          if (!literal.isStringLiteral()) {
            return undefined;
          }

          kinds.push(literal.value);
        }
      }

      return kinds.length ? kinds : undefined;
    }

    const unwrap = (node) =>
      ts.isParenthesizedExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isSatisfiesExpression(node) ||
      ts.isNonNullExpression(node)
        ? unwrap(node.expression)
        : node;

    function baseCall(node) {
      let current = unwrap(node);

      while (
        ts.isCallExpression(current) &&
        ts.isPropertyAccessExpression(current.expression) &&
        ts.isCallExpression(unwrap(current.expression.expression))
      ) {
        current = unwrap(current.expression.expression);
      }

      return ts.isCallExpression(current) ? current : undefined;
    }

    function booleanValued(initializer) {
      const node = unwrap(initializer);

      if (
        node.kind === ts.SyntaxKind.TrueKeyword ||
        node.kind === ts.SyntaxKind.FalseKeyword
      ) {
        return true;
      }

      const base = baseCall(node);

      if (base) {
        const method = methodName(base.expression);
        const [argument] = base.arguments;
        return (
          isZod(base) &&
          (method === "boolean" ||
            (method === "literal" &&
              argument &&
              (argument.kind === ts.SyntaxKind.TrueKeyword ||
                argument.kind === ts.SyntaxKind.FalseKeyword)))
        );
      }

      return Boolean(typeOf(node).flags & ts.TypeFlags.BooleanLike);
    }

    function tagLikeSchema(root) {
      const base = baseCall(root);

      if (!base || !isZod(base)) {
        return false;
      }

      const method = methodName(base.expression);
      const [argument] = base.arguments;
      return (
        (method === "object" &&
          argument &&
          ts.isObjectLiteralExpression(unwrap(argument)) &&
          !unwrap(argument).properties.length) ||
        ["void", "undefined", "boolean"].includes(method) ||
        (method === "literal" && argument?.kind === ts.SyntaxKind.TrueKeyword)
      );
    }

    function isExternalIdSchema(node) {
      let current = unwrap(node);

      while (ts.isCallExpression(current)) {
        const expr = unwrap(current.expression);

        if (ts.isIdentifier(expr)) {
          const symbol = checker.getSymbolAtLocation(expr);
          const origin =
            symbol?.flags & ts.SymbolFlags.Alias
              ? checker.getAliasedSymbol(symbol)
              : symbol;

          if (
            origin?.getName() === "externalId" &&
            origin.declarations?.some((item) =>
              externalIdFilePattern.test(item.getSourceFile().fileName),
            )
          ) {
            return true;
          }

          return false;
        }

        if (ts.isPropertyAccessExpression(expr)) {
          current = unwrap(expr.expression);
          continue;
        }

        return false;
      }

      return false;
    }

    function referenceEntries(properties) {
      return properties.some((entry) => {
        const key = entry.name && propertyName(entry.name);
        const initializer = ts.isPropertyAssignment(entry)
          ? entry.initializer
          : undefined;

        if (initializer && isExternalIdSchema(initializer)) {
          return false;
        }

        return (
          key &&
          referenceKey(key, initializer ? booleanValued(initializer) : false)
        );
      });
    }

    function inspectValue(root, reportNode, schema) {
      const top = unwrap(root);

      if (schema && tagLikeSchema(root)) {
        report(reportNode, "empty");
      }

      function visit(node) {
        if (schema && isExternalIdSchema(node)) {
          return;
        }

        if (ts.isIdentifier(node)) {
          const symbol = checker.getSymbolAtLocation(node);
          const origin =
            symbol?.flags & ts.SymbolFlags.Alias
              ? checker.getAliasedSymbol(symbol)
              : symbol;

          if (
            origin?.getName() === "entityIdSchema" &&
            origin.declarations?.some((item) =>
              contextFilePattern.test(item.getSourceFile().fileName),
            )
          ) {
            report(reportNode, "reference");
            return;
          }
        }

        if (ts.isCallExpression(node)) {
          const method = methodName(node.expression);

          if (["uuid", "guid"].includes(method) && isZod(node)) {
            report(reportNode, "reference");
            return;
          }

          const [shape] = node.arguments;

          if (
            method === "regex" &&
            shape &&
            ts.isRegularExpressionLiteral(shape) &&
            uuidPattern.test(shape.text) &&
            isZod(node)
          ) {
            report(reportNode, "reference");
            return;
          }

          if (
            method === "object" &&
            shape &&
            ts.isObjectLiteralExpression(shape) &&
            isZod(node) &&
            referenceEntries(shape.properties)
          ) {
            report(reportNode, "reference");
          }
        }

        if (!schema && ts.isObjectLiteralExpression(node)) {
          if (!node.properties.length) {
            if (node === top) {
              report(reportNode, "empty");
            }
          } else if (referenceEntries(node.properties)) {
            report(reportNode, "reference");
          }
        }

        ts.forEachChild(node, visit);
      }

      visit(root);
    }

    const everyKind = (kinds, violates) =>
      Boolean(kinds?.length) && kinds.every(violates);

    return {
      CallExpression(node) {
        const call = tsNode(node);

        if (
          !ts.isPropertyAccessExpression(call.expression) &&
          !ts.isElementAccessExpression(call.expression)
        ) {
          return;
        }

        const method = methodName(call.expression);
        const receiver = typeOf(call.expression.expression);
        const [first, second, third] = call.arguments;

        if (
          registrationMethods.has(method) &&
          apiClass(checker, receiver, "Registry", "registry")
        ) {
          const name = first && staticString(first);
          const pattern =
            method === "component" ? componentName : definitionName;

          if (name !== undefined && !pattern.test(name)) {
            report(
              node.arguments[0],
              method === "component" ? "componentName" : "definitionName",
            );
          }

          if (method !== "component") {
            if (second) {
              report(node.arguments[1], "payload");
            }

            return;
          }

          if (second) {
            inspectValue(second, node.arguments[1], true);
          }

          if (!third) {
            report(node, "meaning");
          } else if (ts.isObjectLiteralExpression(unwrap(third))) {
            const literal = unwrap(third);
            const spread = literal.properties.some(ts.isSpreadAssignment);

            for (const key of ["description", "secondUse"]) {
              const field = literal.properties.find(
                (entry) => entry.name && propertyName(entry.name) === key,
              );

              if (!field) {
                if (!spread) {
                  report(node.arguments[2], "meaning");
                }
              } else if (
                ts.isPropertyAssignment(field) &&
                staticString(field.initializer)?.trim() === ""
              ) {
                report(node.arguments[2], "meaning");
              }
            }
          }

          return;
        }

        if (
          !first ||
          !mutationMethods.has(method) ||
          !apiClass(checker, receiver, "Entity", "entity")
        ) {
          return;
        }

        const kinds = definitionKinds(first);

        if (everyKind(kinds, (kind) => kind === "tag") && second) {
          report(node.arguments[1], "payload");
        } else if (
          everyKind(
            kinds,
            (kind) =>
              (kind === "relationship" &&
                (!second || method === "get" || method === "set")) ||
              (kind === "component" && second && method === "add") ||
              (kind === "tag" && (method === "get" || method === "set")),
          )
        ) {
          report(node.arguments[0], "kind");
        } else if (
          second &&
          everyKind(
            kinds,
            (kind) =>
              kind === "relationship" ||
              (kind === "component" && (method !== "set" || third)),
          ) &&
          !(typeOf(second).flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) &&
          !checker.isTypeAssignableTo(
            typeOf(second),
            checker.getNonNullableType(receiver),
          )
        ) {
          report(node.arguments[1], "endpoint");
        }

        if (
          method === "set" &&
          second &&
          everyKind(kinds, (kind) => kind === "component")
        ) {
          inspectValue(third ?? second, node.arguments[third ? 2 : 1], false);
        }
      },
    };
  },
};
