import { moduleSpecifier } from "./module-boundary.mjs";

const cacheExports = new Set(["projectionCache", "ProjectionCacheOptions"]);

function weakMapConstructor(node) {
  const { callee } = node;

  return (
    (callee.type === "Identifier" && callee.name === "WeakMap") ||
    (callee.type === "MemberExpression" &&
      ["global", "globalThis"].includes(callee.object.name) &&
      (callee.computed ? callee.property.value : callee.property.name) ===
        "WeakMap")
  );
}

function atModuleScope(node) {
  for (let parent = node.parent; parent; parent = parent.parent) {
    if (
      /Function|MethodDefinition|PropertyDefinition|StaticBlock/.test(
        parent.type,
      )
    ) {
      return false;
    }
  }

  return true;
}

/** Build the state-boundary visitor for an engine/index layout. */
export function createStateBoundary({
  engineDir = "src/ecs/",
  indexFile = "src/index.ts",
} = {}) {
  const projectionCache = `${engineDir}projection-cache.ts`;
  const transactionCapability = `${engineDir}transaction-capability.ts`;

  return function stateBoundary(file, report) {
    function checkCacheExports(node, names) {
      if (
        file === projectionCache &&
        names.some((name) => !cacheExports.has(name))
      ) {
        report(node, "cacheInternal");
      }
    }

    function checkReExport(node, names) {
      const source = moduleSpecifier(node.source);
      const index = file === indexFile;

      if (
        index &&
        /(?:^|\/)(?:state-store|transaction-internals)(?:\.[cm]?[jt]s)?$/.test(
          source ?? "",
        )
      ) {
        report(node, "cacheInternal");
      }

      checkCacheExports(node, names);
    }

    return {
      NewExpression(node) {
        if (
          !file.startsWith(engineDir) ||
          !weakMapConstructor(node) ||
          !atModuleScope(node)
        ) {
          return;
        }

        const binding = node.parent;

        if (
          file !== transactionCapability ||
          binding.type !== "VariableDeclarator" ||
          binding.id.name !== "rawByHandle"
        ) {
          report(node, "transactionMap");
        }
      },
      ExportNamedDeclaration(node) {
        const declaration = node.declaration;
        const declared = declaration?.declarations
          ? declaration.declarations.map(({ id }) => id.name)
          : declaration
            ? [declaration.id?.name]
            : [];
        const exported = node.specifiers.flatMap(({ local, exported }) => [
          local.name ?? local.value,
          exported.name ?? exported.value,
        ]);

        checkReExport(node, [...declared, ...exported]);
      },
      ExportAllDeclaration: (node) => checkReExport(node, [undefined]),
      ExportDefaultDeclaration: (node) => checkCacheExports(node, ["default"]),
      TSExportAssignment: (node) => checkCacheExports(node, ["export ="]),
    };
  };
}

export const stateBoundary = createStateBoundary();
