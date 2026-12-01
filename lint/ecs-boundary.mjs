import path from "node:path";
import ts from "typescript";
import { createUsesUnapprovedRelation, relationHole } from "./adapter-relations.mjs";
import { createStateBoundary } from "./ecs-state-boundary.mjs";
import { isApplicationRelation } from "./migration-schema.mjs";
import { moduleSpecifier } from "./module-boundary.mjs";
import { statementTokens } from "./sql-statement.mjs";

const driver = new RegExp(
  "^(?:" +
    [
      "pg(?:-pool|-native|-promise|-cursor|-query-stream)?",
      "postgres",
      "@supabase\\/[^/]+",
      "@neondatabase\\/[^/]+",
      "@vercel\\/postgres",
      "@electric-sql\\/pglite",
      "@prisma\\/(?:client|adapter-[^/]+)",
      "@databases\\/pg",
      "drizzle-orm",
      "kysely",
      "knex",
      "slonik",
      "typeorm",
      "sequelize",
      "prisma",
    ].join("|") +
    ")(?:\\/|$)",
);

const driverStates = new Set([
  "22001",
  "22003",
  "22P02",
  "23502",
  "23503",
  "23505",
  "23514",
  "40001",
  "40P01",
  "42501",
  "42703",
  "42P01",
  "55000",
  "55P03",
  "57014",
]);

const registryFilePattern = /\/ecs\/registry(?:\.d)?\.ts$/;
const internalIds = new Set(["ChildOf", "IsA"]);

/** Vocabulary names owned by FlecsTs security slice that host adapters must not embed literally. */
export const securityFeatureNames = Object.freeze([
  "Subject",
  "Role",
  "Cohort",
  "Permission",
  "Receives",
  "Assigns",
  "Grants",
  "Delegates",
  "Root",
  "System",
  "Holds",
  "Container",
  "AccessRule",
  "AppliesTo",
]);

function collectFeatureNames(program, root, options) {
  const relative = (file) => path.relative(root, file).split(path.sep).join("/");
  const checker = program.getTypeChecker();
  const featureNames = new Set(options.seedFeatureNames ?? []);

  if (options.vocabularyFile && options.vocabularyExport) {
    const vocabulary = program.getSourceFile(
      path.join(root, options.vocabularyFile),
    );
    const vocabularyModule =
      vocabulary && checker.getSymbolAtLocation(vocabulary);
    const catalogue =
      vocabularyModule &&
      checker
        .getExportsOfModule(vocabularyModule)
        .find((symbol) => symbol.name === options.vocabularyExport);
    const components =
      catalogue &&
      checker.getPropertyOfType(
        checker.getTypeOfSymbolAtLocation(catalogue, vocabulary),
        "components",
      );

    if (!components) {
      throw new Error(
        `The component catalogue (${options.vocabularyFile}:${options.vocabularyExport}) cannot be resolved for boundary lint.`,
      );
    }

    for (const property of checker.getPropertiesOfType(
      checker.getTypeOfSymbolAtLocation(components, vocabulary),
    )) {
      featureNames.add(property.name);
    }
  }

  function registryReceiver(type) {
    const parts = checker.getNonNullableType(type);
    return (parts.isUnion() ? parts.types : [parts]).every((member) =>
      member
        .getSymbol()
        ?.declarations?.some(
          (node) =>
            member.getSymbol().getName() === "Registry" &&
            registryFilePattern.test(node.getSourceFile().fileName),
        ),
    );
  }

  const scanFilePattern = options.scanFilePattern ?? /^(?:src\/|modules\/)/;
  const runtimeDirs = options.runtimeDirs ?? ["src/ecs/"];

  for (const source of program.getSourceFiles()) {
    const file = relative(source.fileName);

    if (
      file.startsWith("node_modules/") ||
      !scanFilePattern.test(file) ||
      runtimeDirs.some((dir) => file.startsWith(dir))
    ) {
      continue;
    }

    function visit(node) {
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        ["component", "tag", "relationship"].includes(
          node.expression.name.text,
        ) &&
        node.arguments[0]
      ) {
        const argument = checker.getTypeAtLocation(node.arguments[0]);

        if (
          argument.isStringLiteral() &&
          registryReceiver(checker.getTypeAtLocation(node.expression.expression))
        ) {
          featureNames.add(argument.value);
        }
      }

      ts.forEachChild(node, visit);
    }

    visit(source);
  }

  return featureNames;
}

function staticStringsFor(context) {
  const services = context.sourceCode.parserServices;
  const typeChecker = services?.program?.getTypeChecker();

  function staticChoices(source, visited = new Set(), tupleIndex) {
    if (!source || visited.has(source)) {
      return undefined;
    }

    const branch = new Set(visited).add(source);

    if (
      ts.isParenthesizedExpression(source) ||
      ts.isAsExpression(source) ||
      ts.isSatisfiesExpression(source) ||
      ts.isNonNullExpression(source)
    ) {
      return staticChoices(source.expression, branch, tupleIndex);
    }

    if (ts.isConditionalExpression(source)) {
      const yes = staticChoices(source.whenTrue, branch, tupleIndex);
      const no = staticChoices(source.whenFalse, branch, tupleIndex);
      return yes && no ? [...new Set([...yes, ...no])] : undefined;
    }

    if (tupleIndex !== undefined) {
      return ts.isArrayLiteralExpression(source) &&
        !source.elements.some(ts.isSpreadElement)
        ? staticChoices(source.elements[tupleIndex], branch)
        : undefined;
    }

    if (ts.isStringLiteralLike(source)) {
      return [source.text];
    }

    if (!ts.isIdentifier(source)) {
      return undefined;
    }

    const declaration =
      typeChecker?.getSymbolAtLocation(source)?.valueDeclaration;

    if (
      declaration &&
      ts.isVariableDeclaration(declaration) &&
      declaration.parent.flags & ts.NodeFlags.Const
    ) {
      return staticChoices(declaration.initializer, branch);
    }

    if (
      declaration &&
      ts.isBindingElement(declaration) &&
      ts.isArrayBindingPattern(declaration.parent) &&
      !declaration.dotDotDotToken &&
      ts.isVariableDeclaration(declaration.parent.parent) &&
      declaration.parent.parent.parent.flags & ts.NodeFlags.Const
    ) {
      return staticChoices(
        declaration.parent.parent.initializer,
        branch,
        declaration.parent.elements.indexOf(declaration),
      );
    }

    return undefined;
  }

  function staticStrings(node) {
    if (node.type === "Literal" && typeof node.value === "string") {
      return [node.value];
    }

    if (node.type === "BinaryExpression" && node.operator === "+") {
      const left = staticStrings(node.left);
      const right = staticStrings(node.right);

      if (left?.length && right?.length && left.length * right.length <= 64) {
        return left.flatMap((prefix) => right.map((suffix) => prefix + suffix));
      }
    }

    return staticChoices(services?.esTreeNodeToTSNodeMap?.get(node));
  }

  return staticStrings;
}

function codeProperty(node) {
  if (
    node?.type === "ChainExpression" ||
    node?.type === "TSAsExpression" ||
    node?.type === "TSNonNullExpression"
  ) {
    return codeProperty(node.expression);
  }

  const property =
    node?.type === "MemberExpression"
      ? node.computed
        ? node.property.value
        : node.property.name
      : undefined;

  if (/^sqlstate$/i.test(property ?? "")) {
    return "sqlstate";
  }

  return property === "code" ? "code" : undefined;
}

function checksDriverState(codeExpression, valueExpression, staticStrings) {
  const property = codeProperty(codeExpression);

  if (!property || !valueExpression) {
    return false;
  }

  return (
    staticStrings(valueExpression)?.some((value) =>
      property === "sqlstate"
        ? /^[0-9A-Z]{5}$/.test(value)
        : driverStates.has(value),
    ) ?? false
  );
}

/** Build a configured ESLint `ecs-boundary` rule. */
export function createEcsBoundaryRule(ruleOptions = {}) {
  const root =
    ruleOptions.root ?? path.resolve(import.meta.dirname, "..");
  const tsconfigPath =
    ruleOptions.tsconfigPath ?? path.join(root, "tsconfig.json");
  const relative = (file) => path.relative(root, file).split(path.sep).join("/");

  const adapterDirs = ruleOptions.adapterDirs ?? ["src/postgres/"];
  const runtimeDirs = ruleOptions.runtimeDirs ?? ["src/ecs/"];
  const neutralContractPattern =
    ruleOptions.neutralContractPattern ??
    /^src\/contracts\/(?:context|routes|watch|telemetry|security-catalogue)(?:\.|$)/;
  const compositionFiles = new Set(ruleOptions.compositionFiles ?? []);
  const apiDirs = ruleOptions.apiDirs ?? [];
  const forbiddenInternalPatterns = ruleOptions.forbiddenInternalPatterns ?? [
    /^(?:src\/postgres\/|@mossyblog\/flecs-ts\/postgres(?:\/|$)|node_modules\/@mossyblog\/flecs-ts\/dist\/postgres(?:\/|$))/,
  ];
  const allowedNeutralAdapterImports = ruleOptions.allowedNeutralAdapterImports ?? [
    /^src\/(?:ecs|postgres)\//,
    /^node_modules\/@mossyblog\/flecs-ts\/dist\/(?:ecs|postgres)\//,
  ];
  const domainBanPatterns = ruleOptions.domainBanPatterns ?? [
    /(?:^|\/)(?:invoice|invoicing)(?:[./]|$)/,
  ];
  const forbiddenLocalRoots =
    ruleOptions.forbiddenLocalRoots ??
    /^(?:dist|dist-test|evaluation|examples|fixtures|lint|tests)\//;
  const browserDirs = ruleOptions.browserDirs ?? [];
  const compositionBindingPattern =
    ruleOptions.compositionBindingPattern ?? /(?:postgres|\bpg\b)/;
  const stateBoundary = createStateBoundary(ruleOptions.stateBoundary);
  const usesUnapprovedRelation = createUsesUnapprovedRelation(
    ruleOptions.isAllowedRelation ?? isApplicationRelation,
  );

  let runtimeState;

  function init() {
    if (runtimeState) {
      return runtimeState;
    }

    const config = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    const { options, fileNames } = ts.parseJsonConfigFileContent(
      config.config,
      ts.sys,
      root,
    );
    const program = ts.createProgram(fileNames, options);
    const featureNames = collectFeatureNames(program, root, {
      vocabularyFile: ruleOptions.vocabularyFile ?? "src/vocabulary/security.ts",
      vocabularyExport:
        ruleOptions.vocabularyExport === undefined
          ? "securityVocabulary"
          : ruleOptions.vocabularyExport,
      seedFeatureNames: ruleOptions.seedFeatureNames,
      scanFilePattern: ruleOptions.scanFilePattern,
      runtimeDirs,
    });

    const featureName = (value) =>
      !internalIds.has(value) &&
      (featureNames.has(value) ||
        (/^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)+$/.test(value) &&
          featureNames.has(value.split(".").at(-1))));

    const hasFeatureVocabulary = (tokens) =>
      tokens.some(
        ({ kind, value }) =>
          ["string", "identifier", "body", "encoded"].includes(kind) &&
          featureName(value),
      );

    runtimeState = {
      options,
      featureName,
      hasFeatureVocabulary,
    };
    return runtimeState;
  }

  const featureName = (value) => init().featureName(value);
  const hasFeatureVocabulary = (tokens) => init().hasFeatureVocabulary(tokens);

  function dependencyFor(context, file, adapter, composition, report) {
    const runtime = runtimeDirs.some((dir) => file.startsWith(dir));
    const contract = neutralContractPattern
      ? neutralContractPattern.test(file)
      : false;
    const apiFile = apiDirs.some((prefix) => file.startsWith(prefix));

    return function dependency(node, exporting = false) {
      if (!node) {
        return;
      }

      const name = moduleSpecifier(node);

      if (name === undefined) {
        report(node, "dynamic");
        return;
      }

      const resolved = ts.resolveModuleName(
        name,
        context.filename,
        init().options,
        ts.sys,
      ).resolvedModule;
      const relativeImport = name.startsWith(".") || path.isAbsolute(name);
      const target = resolved
        ? relative(resolved.resolvedFileName)
        : relativeImport
          ? relative(path.resolve(path.dirname(context.filename), name))
          : name;
      const internal = forbiddenInternalPatterns.some(
        (pattern) => pattern.test(name) || pattern.test(target),
      );
      const exceptionAllowed = ruleOptions.allowInternalImport?.({
        file,
        name,
        target,
        composition,
        exporting,
      });

      if (
        !adapter &&
        (driver.test(name) ||
          (internal && (!composition || exceptionAllowed === false)))
      ) {
        report(node, "dependency");
      }

      if (exporting && composition && (internal || driver.test(name))) {
        report(node, "composition");
      }

      if (!apiFile && apiDirs.some((dir) => target.startsWith(dir))) {
        report(node, "composition");
      }

      ruleOptions.extraDependencyCheck?.({
        node,
        file,
        name,
        target,
        adapter,
        composition,
        exporting,
        report,
      });

      const local =
        (relativeImport || (resolved && !resolved.isExternalLibraryImport)) &&
        !target.startsWith("../") &&
        !target.startsWith("node_modules/");

      if (local && forbiddenLocalRoots.test(target)) {
        report(node, "dependency");
      }

      const isNeutral =
        (neutralContractPattern ? neutralContractPattern.test(target) : false) ||
        ruleOptions.extraNeutralTarget?.(target, name, {
          adapter,
          runtime,
          contract,
        }) ||
        ((adapter || runtime) &&
          allowedNeutralAdapterImports.some((pattern) =>
            pattern.test(target),
          ));
      const bannedDomain = domainBanPatterns.some(
        (pattern) => pattern.test(name) || pattern.test(target),
      );

      if (
        ((adapter || runtime || contract) && local && !isNeutral) ||
        ((adapter || runtime) && bannedDomain)
      ) {
        report(node, "feature");
      }
    };
  }

  function moduleVisitors(file, dependency, composition, report) {
    const adapterBindings = new Set();
    const aliases = new Map();
    const exports = [];
    const state = stateBoundary(file, report);

    function rawExport(expression, seen = new Set()) {
      if (!expression || seen.has(expression)) {
        return false;
      }

      seen.add(expression);

      switch (expression.type) {
        case "Identifier":
          return (
            adapterBindings.has(expression.name) ||
            rawExport(aliases.get(expression.name), seen)
          );
        case "MemberExpression":
          return rawExport(expression.object, seen);
        case "TSAsExpression":
        case "TSSatisfiesExpression":
        case "TSNonNullExpression":
          return rawExport(expression.expression, seen);
        case "ObjectExpression":
          return expression.properties.some((property) =>
            rawExport(property.value ?? property.argument, seen),
          );
        case "ArrayExpression":
          return expression.elements.some((element) => rawExport(element, seen));
        case "ConditionalExpression":
        case "LogicalExpression":
          return (
            rawExport(expression.consequent ?? expression.left, seen) ||
            rawExport(expression.alternate ?? expression.right, seen)
          );
        case "NewExpression":
        case "CallExpression":
          return (
            rawExport(expression.callee, seen) ||
            (expression.callee.type === "MemberExpression" &&
              expression.callee.object.name === "Object" &&
              ["freeze", "seal"].includes(expression.callee.property.name) &&
              rawExport(expression.arguments[0], seen))
          );
        case "ArrowFunctionExpression":
        case "FunctionExpression":
        case "FunctionDeclaration":
          return rawExport(expression.body, seen);
        case "BlockStatement":
          return expression.body.some((statement) =>
            rawExport(statement, seen),
          );
        case "ReturnStatement":
          return rawExport(expression.argument, seen);
        case "IfStatement":
          return (
            rawExport(expression.consequent, seen) ||
            rawExport(expression.alternate, seen)
          );
        default:
          return false;
      }
    }

    return {
      ...state,
      ImportDeclaration(n) {
        dependency(n.source);

        if (
          composition &&
          (driver.test(n.source.value) ||
            compositionBindingPattern.test(n.source.value))
        ) {
          for (const specifier of n.specifiers) {
            adapterBindings.add(specifier.local.name);
          }
        }
      },
      ExportNamedDeclaration(n) {
        dependency(n.source, true);
        state.ExportNamedDeclaration(n);

        if (composition && !n.source) {
          if (n.declaration?.type === "VariableDeclaration") {
            for (const binding of n.declaration.declarations) {
              exports.push([binding, binding.init]);
            }
          } else if (n.declaration?.type === "FunctionDeclaration") {
            exports.push([n.declaration, n.declaration]);
          }

          for (const specifier of n.specifiers) {
            exports.push([specifier, specifier.local]);
          }
        }
      },
      ExportDefaultDeclaration(n) {
        state.ExportDefaultDeclaration(n);

        if (composition) {
          exports.push([n, n.declaration]);
        }
      },
      VariableDeclarator(n) {
        if (composition && n.id.type === "Identifier") {
          aliases.set(n.id.name, n.init);
        }
      },
      "Program:exit"() {
        for (const [node, value] of exports) {
          if (rawExport(value)) {
            report(node, "composition");
          }
        }
      },
      ExportAllDeclaration(n) {
        dependency(n.source, true);
        state.ExportAllDeclaration(n);
      },
      ImportExpression: (n) => dependency(n.source),
      TSImportType: (n) => dependency(n.source ?? n.argument?.literal),
      TSExternalModuleReference: (n) => dependency(n.expression),
    };
  }

  function syntaxVisitors(file, adapter, dependency, staticStrings, report) {
    const driverState = (source, value) =>
      checksDriverState(source, value, staticStrings);
    const isBrowser = browserDirs.some((dir) => file.startsWith(dir));

    return {
      CallExpression(n) {
        if (
          !adapter &&
          n.callee.type === "MemberExpression" &&
          n.callee.property.name === "includes" &&
          n.callee.object.type === "ArrayExpression" &&
          n.callee.object.elements.some((value) =>
            driverState(n.arguments[0], value),
          )
        ) {
          report(n, "driverState");
        }

        if (
          (n.callee.type === "Identifier" && n.callee.name === "require") ||
          (n.callee.type === "MemberExpression" &&
            n.callee.object.name === "module" &&
            (n.callee.computed
              ? n.callee.property.value
              : n.callee.property.name) === "require")
        ) {
          dependency(n.arguments[0] ?? n);
        }

        if (
          isBrowser &&
          n.callee.type === "MemberExpression" &&
          !n.callee.computed &&
          ["insert", "update", "delete", "upsert", "rpc"].includes(
            n.callee.property.name,
          )
        ) {
          const receiver = n.callee.object;
          const directDb =
            receiver.type === "Identifier" &&
            /^(db|supabase|postgrest)$/i.test(receiver.name);
          const fromChain =
            receiver.type === "CallExpression" &&
            receiver.callee.type === "MemberExpression" &&
            receiver.callee.property.name === "from";

          if (directDb || fromChain) {
            report(n, "browser");
          }
        }

        if (
          isBrowser &&
          n.callee.type === "Identifier" &&
          n.callee.name === "fetch" &&
          n.arguments[0]?.type === "Literal" &&
          typeof n.arguments[0].value === "string" &&
          /\/rest\/v1\//i.test(n.arguments[0].value)
        ) {
          report(n, "browser");
        }
      },
      BinaryExpression(n) {
        if (
          !adapter &&
          ["===", "!==", "==", "!="].includes(n.operator) &&
          (driverState(n.left, n.right) || driverState(n.right, n.left))
        ) {
          report(n, "driverState");
        }
      },
      SwitchStatement(n) {
        if (!adapter) {
          for (const item of n.cases) {
            if (driverState(n.discriminant, item.test)) {
              report(item, "driverState");
            }
          }
        }
      },
    };
  }

  function sqlVisitors(adapter, staticStrings, report) {
    const concatenated = (node) =>
      node.parent?.type === "BinaryExpression" && node.parent.operator === "+";

    return {
      Literal(n) {
        const tokens =
          typeof n.value === "string" ? statementTokens(n.value) : [];

        if (!adapter && tokens.length) {
          report(n, "sql");
        }

        if (
          adapter &&
          typeof n.value === "string" &&
          (featureName(n.value) || hasFeatureVocabulary(tokens))
        ) {
          report(n, "vocabulary");
        }

        if (
          adapter &&
          typeof n.value === "string" &&
          !concatenated(n) &&
          usesUnapprovedRelation(n.value)
        ) {
          report(n, "relation");
        }
      },
      TemplateLiteral(n) {
        const value = n.quasis
          .map((q) => q.value.cooked ?? q.value.raw)
          .join(" placeholder ");
        const tokens = statementTokens(value);

        if (!adapter && tokens.length) {
          report(n, "sql");
        }

        if (
          adapter &&
          ((!n.expressions.length && featureName(value)) ||
            hasFeatureVocabulary(tokens))
        ) {
          report(n, "vocabulary");
        }

        if (adapter && !concatenated(n)) {
          const sql = n.quasis
            .map(
              (part, index) =>
                (part.value.cooked ?? part.value.raw) +
                (index < n.expressions.length ? relationHole(index) : ""),
            )
            .join("");

          if (usesUnapprovedRelation(sql, n.expressions.map(staticStrings))) {
            report(n, "relation");
          }
        }
      },
      BinaryExpression(n) {
        if (n.operator === "+" && !concatenated(n)) {
          const values = staticStrings(n) ?? [];
          const sql = values.map(statementTokens);

          if (!adapter && sql.some((tokens) => tokens.length)) {
            report(n, "sql");
          }

          if (adapter && sql.some(hasFeatureVocabulary)) {
            report(n, "vocabulary");
          }

          if (adapter && values.some((value) => usesUnapprovedRelation(value))) {
            report(n, "relation");
          }
        }
      },
      Property(n) {
        if (
          adapter &&
          !n.computed &&
          n.key.type === "Identifier" &&
          featureName(n.key.name)
        ) {
          report(n, "vocabulary");
        }
      },
      MemberExpression(n) {
        if (
          adapter &&
          !n.computed &&
          n.property.type === "Identifier" &&
          featureName(n.property.name)
        ) {
          report(n, "vocabulary");
        }
      },
      TSFunctionType(n) {
        const first = n.params[0];
        const rawText =
          first?.typeAnnotation?.typeAnnotation.type === "TSStringKeyword";
        const second = n.params[1]?.typeAnnotation?.typeAnnotation;
        const bindings =
          second?.type === "TSArrayType" ||
          (second?.type === "TSTypeReference" &&
            ["Array", "ReadonlyArray"].includes(second.typeName?.name));

        if (adapter && rawText && bindings) {
          report(n, "capability");
        }
      },
    };
  }

  return {
    meta: {
      type: "problem",
      schema: [],
      messages: {
        dependency:
          "Database access belongs to the ECS Postgres adapter. Depend on the ECS interface.",
        feature:
          "Neutral ECS and storage code may depend only on neutral project modules.",
        dynamic:
          "Use a statically resolvable module path so the ECS boundary can be checked.",
        sql: "Express feature queries as ECS terms. SQL belongs to the Postgres adapter.",
        capability:
          "Keep raw SQL callbacks private to storage. Expose structured ECS operations.",
        browser: "Browser code must not call database mutation APIs directly.",
        vocabulary:
          "Persisted vocabulary names must enter neutral storage as data supplied by ECS definitions.",
        composition:
          "Composition code may not export raw database adapters or drivers.",
        relation:
          "Adapter SQL must name a reviewed physical relation or a locally declared query alias.",
        cacheInternal:
          "Keep transaction and projection cache internals behind their existing public API.",
        transactionMap:
          "Keep transaction state on the attempt. Avoid module-level WeakMaps in the ECS core.",
        driverState:
          "Translate driver-specific failure states in the adapter and branch on neutral persistence errors.",
      },
    },
    create(context) {
      init();
      const file = relative(context.filename);
      const adapter = adapterDirs.some((dir) => file.startsWith(dir));
      const composition = compositionFiles.has(file);
      const report = (node, messageId) => context.report({ node, messageId });
      const staticStrings = staticStringsFor(context);
      const dependency = dependencyFor(
        context,
        file,
        adapter,
        composition,
        report,
      );
      const syntax = syntaxVisitors(
        file,
        adapter,
        dependency,
        staticStrings,
        report,
      );
      const sql = sqlVisitors(adapter, staticStrings, report);

      return {
        ...moduleVisitors(file, dependency, composition, report),
        ...syntax,
        ...sql,
        BinaryExpression(node) {
          syntax.BinaryExpression(node);
          sql.BinaryExpression(node);
        },
      };
    },
  };
}

export default createEcsBoundaryRule();
