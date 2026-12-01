import path from "node:path";
import ts from "typescript";

/**
 * The module API: every name a slice/module may import from the FlecsTs index (`src/index.ts` or `@mossyblog/flecs-ts`).
 */
export const moduleApi = new Set([
  // Slices
  "defineSlice",
  "EcsSlice",
  "SliceContext",
  "SliceGuard",
  "GuardContext",
  "CommandEffects",
  "SliceDefinitions",
  "Mutation",
  // Permissions catalogue
  "PermissionDeclaration",
  "PermissionCatalogue",
  "PermissionCatalogueEntry",
  // Commands, reads and streams
  "CommandOptions",
  "CommandReturn",
  "ReadOptions",
  "StreamOptions",
  "StreamPage",
  "EntityHistoryEntry",
  "EntityHistoryOp",
  // Sessions
  "Session",
  "ReadSession",
  "SessionEntity",
  "ReadSessionEntity",
  "SessionCreateOptions",
  "SessionCreatePathOptions",
  "SessionLoadOptions",
  "SessionLookupRequest",
  "SessionEndpoint",
  "EntityTypeEntry",
  "EntityHistoryReadOptions",
  // Systems, pipelines and observers
  "SessionSystem",
  "SessionSystemSpec",
  "SessionRow",
  "SessionRunOptions",
  "SessionPipeline",
  "SessionObserver",
  "SessionObservation",
  "EcsEvent",
  "OnAdd",
  "OnSet",
  "OnRemove",
  // Vocabulary
  "Registry",
  "EcsModule",
  "Tag",
  "Relationship",
  "Component",
  "ApprovedComponent",
  "VocabularyCatalog",
  "externalId",
  "IdentifierName",
  "versionComponent",
  "protectChildren",
  // Read-side projection cache
  "projectionCache",
  // Queries
  "pair",
  "Wildcard",
  "Pair",
  "Query",
  "QueryAggregateResult",
  "QueryAggregateSpec",
  "QueryField",
  "QueryGroup",
  "QueryId",
  "QueryPage",
  "QueryRow",
  "ValuePredicate",
  // Errors
  "AccessError",
  "EntityPathConflictError",
  "InvariantError",
  "RetryCommand",
  "StorageConflict",
  "ValidationError",
  // HTTP routes
  "sliceRoute",
  "streamRoute",
  "StreamPageRequest",
  "HttpSliceRoute",
  "HttpSliceContext",
  "Authenticate",
]);

/**
 * The composition-root exports: what the host application that builds engines or composes vocabularies takes.
 * Modules/slices never import these.
 */
export const platformApi = new Set([
  "createEcsEngine",
  "EcsEngine",
  "Workspace",
  "WorkspaceCommandOptions",
  "PolicyStorage",
  "SnapshotConfig",
  "Guard",
  "guard",
  "GuardScope",
  "TraceSink",
  "TraceRecord",
  "extendVocabulary",
  "shareDefinition",
]);

export function moduleSpecifier(source) {
  if (source?.type === "Literal" && typeof source.value === "string") {
    return source.value;
  }

  if (source?.type === "TemplateLiteral" && !source.expressions.length) {
    return source.quasis[0].value.cooked ?? undefined;
  }

  return undefined;
}

const sourceName = (node) => node.name ?? node.value;
const withoutExtension = (value) => value.replace(/\.(?:[cm]?[jt]sx?)$/, "");

function references(check) {
  return {
    ImportDeclaration(node) {
      const names =
        node.specifiers.length &&
        node.specifiers.every(
          (specifier) => specifier.type === "ImportSpecifier",
        )
          ? node.specifiers.map((specifier) => sourceName(specifier.imported))
          : undefined;

      check(node, node.source, names);
    },
    ExportNamedDeclaration(node) {
      if (node.source) {
        check(
          node,
          node.source,
          node.specifiers.map((specifier) => sourceName(specifier.local)),
        );
      }
    },
    ExportAllDeclaration: (node) => check(node, node.source),
    ImportExpression: (node) => check(node, node.source),
    TSImportType: (node) =>
      check(
        node,
        node.source ?? node.argument?.literal,
        node.qualifier?.type === "Identifier"
          ? [node.qualifier.name]
          : undefined,
      ),
    TSExternalModuleReference: (node) => check(node, node.expression),
    CallExpression(node) {
      const { callee } = node;

      if (
        (callee.type === "Identifier" && callee.name === "require") ||
        (callee.type === "MemberExpression" &&
          callee.object.name === "module" &&
          sourceName(callee.property) === "require")
      ) {
        check(node, node.arguments[0]);
      }
    },
  };
}

/**
 * Build an ESLint `module-boundary` rule configured for FlecsTs itself or a downstream host repository.
 */
export function createModuleBoundaryRule(ruleOptions = {}) {
  const root =
    ruleOptions.root ?? path.resolve(import.meta.dirname, "..");
  const relative = (file) => path.relative(root, file).split(path.sep).join("/");
  const tsconfigPath =
    ruleOptions.tsconfigPath ?? path.join(root, "tsconfig.json");
  let compilerOptions;

  function getCompilerOptions() {
    if (!compilerOptions) {
      const config = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
      compilerOptions = ts.parseJsonConfigFileContent(
        config.config,
        ts.sys,
        root,
      ).options;
    }

    return compilerOptions;
  }

  const singleSliceDirs = ruleOptions.singleSliceDirs ?? ["src/security/"];
  const groupedSliceDirs = ruleOptions.groupedSliceDirs ?? ["modules/"];
  const appDirs = ruleOptions.appDirs ?? ["apps/", "api/"];
  const publicIndexes = new Set(
    ruleOptions.publicIndexes ?? ["src/index", "src"],
  );
  const packagePublicEntries = new Set(
    ruleOptions.packagePublicEntries ?? ["@mossyblog/flecs-ts"],
  );
  const enginePatterns = ruleOptions.enginePatterns ?? [
    /^src\/ecs(?:\/|$)/,
    /^@mossyblog\/flecs-ts\/ecs(?:\/|$)/,
    /^node_modules\/@mossyblog\/flecs-ts\/dist\/ecs(?:\/|$)/,
  ];
  const sharedTargetPattern =
    ruleOptions.sharedTargetPattern ??
    /^(?:src\/(?:contracts|rules)|node_modules\/@mossyblog\/flecs-ts\/dist\/(?:contracts|rules))(?:\/|$)/;
  const sharedSpecifierPattern =
    ruleOptions.sharedSpecifierPattern ??
    /^@mossyblog\/flecs-ts\/(?:contracts(?:\/(?:core|security))?|rules)$/;
  const extraModuleApi = new Set(ruleOptions.extraModuleApi ?? []);
  const allowedModuleNames = new Set([...moduleApi, ...extraModuleApi]);

  function resolveTarget(filename, value) {
    if (packagePublicEntries.has(value)) {
      return [...publicIndexes][0];
    }

    const resolved = ts.resolveModuleName(
      value,
      filename,
      getCompilerOptions(),
      ts.sys,
    ).resolvedModule;
    const target = resolved
      ? resolved.resolvedFileName
      : value.startsWith(".") || path.isAbsolute(value)
        ? path.resolve(path.dirname(filename), value)
        : undefined;

    return target && withoutExtension(relative(target));
  }

  function moduleRoot(file) {
    const single = singleSliceDirs.find((prefix) => file.startsWith(prefix));

    if (single) {
      return single.replace(/\/$/, "");
    }

    const grouped = groupedSliceDirs.find((prefix) => file.startsWith(prefix));
    return grouped && grouped + file.slice(grouped.length).split("/")[0];
  }

  const isEngineTarget = (value, target) =>
    enginePatterns.some(
      (pattern) => pattern.test(value) || (target && pattern.test(target)),
    );

  return {
    meta: {
      type: "problem",
      schema: [],
      messages: {
        import:
          "A module may import only the public module API, contracts, pure rules, zod, node: builtins and its own files.",
        internal:
          "`{{name}}` is not part of the module API; a module never touches transactions, the runtime or storage.",
        engine:
          "An application takes the engine through the public index; `ecs/` internals belong to the engine.",
        namespace:
          "Import the module API by name so the boundary can be checked.",
        dynamic:
          "Use a statically resolvable module path so the module boundary can be checked.",
      },
    },
    create(context) {
      const file = relative(context.filename);
      const app = appDirs.some((prefix) => file.startsWith(prefix));
      const slice = moduleRoot(file);

      if (!app && !slice) {
        return {};
      }

      const report = (node, messageId, data) =>
        context.report({ node, messageId, data });

      return references((node, source, names) => {
        const value = moduleSpecifier(source);

        if (value === undefined) {
          report(node, "dynamic");
          return;
        }

        if (value === "node:module" || value === "module") {
          report(node, "dynamic");
          return;
        }

        const target = resolveTarget(context.filename, value);

        if (app) {
          if (isEngineTarget(value, target)) {
            report(node, "engine");
          }

          return;
        }

        if (
          publicIndexes.has(target) ||
          packagePublicEntries.has(value) ||
          target === "node_modules/@mossyblog/flecs-ts/dist/index.d" ||
          target === "node_modules/@mossyblog/flecs-ts/dist/index"
        ) {
          if (!names?.length) {
            report(node, "namespace");
            return;
          }

          const checkSet =
            value === "@mossyblog/flecs-ts" ? moduleApi : allowedModuleNames;

          for (const name of names) {
            if (!checkSet.has(name)) {
              report(node, "internal", { name });
            }
          }

          return;
        }

        const isShared =
          sharedSpecifierPattern.test(value) ||
          (target && sharedTargetPattern.test(target));
        const isOwn = target && moduleRoot(target) === slice;

        if (
          !isShared &&
          !isOwn &&
          value !== "zod" &&
          !value.startsWith("node:")
        ) {
          report(node, "import");
        }
      });
    },
  };
}

export default createModuleBoundaryRule();
