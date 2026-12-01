import ecsBoundary from "./lint/ecs-boundary.mjs";
import ecsVocabulary from "./lint/ecs-vocabulary.mjs";
import moduleBoundary from "./lint/module-boundary.mjs";
import tseslint from "typescript-eslint";

const crudVerbPrefix = "(?:create|update|edit|get|set|save|read|list)[A-Z]";
const nonCrudName = {
  regex: `^(?!${crudVerbPrefix}).*`,
  match: true,
};
const nonCrudMethodName = {
  regex: `^(?!(?:create|update|edit)$|${crudVerbPrefix}).*`,
  match: true,
};

export default tseslint.config(
  { ignores: ["{dist,dist-test}/**"] },
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}"],
    ignores: ["tests/**", "eslint.config.mjs"],
    languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } } },
    linterOptions: { noInlineConfig: true },
    plugins: {
      architecture: {
        rules: {
          "ecs-boundary": ecsBoundary,
          "ecs-vocabulary": ecsVocabulary,
          "module-boundary": moduleBoundary,
        },
      },
    },
    rules: {
      "architecture/ecs-boundary": "error",
      "architecture/ecs-vocabulary": "error",
      "architecture/module-boundary": "error",
    },
  },
  {
    files: [
      "lint/**/*.mjs",
      "fixtures/lint/**/*.mjs",
      "src/testing/postgres.ts",
      "src/cli/**",
    ],
    rules: { "architecture/ecs-boundary": "off" },
  },
  {
    files: ["tests/**/*"],
    linterOptions: { noInlineConfig: true },
  },
  {
    files: ["eslint.config.mjs"],
    rules: {
      "no-debugger": "error",
      "no-unreachable": "error",
      "no-duplicate-case": "error",
      eqeqeq: ["error", "always"],
    },
  },
  {
    files: ["{src,tests}/**/*.{ts,mts,cts}"],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        project: "./tsconfig.json",
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: { "@typescript-eslint": tseslint.plugin },
    rules: {
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/no-misused-promises": "error",
      "@typescript-eslint/no-non-null-assertion": "error",
      "no-constant-condition": "error",
      "no-fallthrough": "error",
      "no-unsafe-finally": "error",
      curly: ["error", "all"],
      "brace-style": ["error", "1tbs", { allowSingleLine: false }],
      "no-multiple-empty-lines": ["error", { max: 1, maxEOF: 0, maxBOF: 0 }],
      "padding-line-between-statements": [
        "error",
        { blankLine: "always", prev: "*", next: "block-like" },
        { blankLine: "always", prev: "block-like", next: "*" },
      ],
      "no-debugger": "error",
      "no-duplicate-case": "error",
      "no-unreachable": "error",
      eqeqeq: ["error", "always"],
    },
  },
  {
    files: ["src/**/*.ts"],
    rules: {
      "max-lines": [
        "error",
        { max: 400, skipBlankLines: true, skipComments: true },
      ],
      "max-lines-per-function": ["error", { max: 80 }],
    },
  },
  {
    files: ["src/contracts/**/*.ts", "src/security/**/*.ts"],
    rules: {
      "@typescript-eslint/naming-convention": [
        "error",
        {
          selector: ["function", "method", "typeLike"],
          format: null,
          custom: nonCrudName,
        },
        {
          selector: ["objectLiteralMethod", "typeMethod"],
          format: null,
          custom: nonCrudMethodName,
        },
        {
          selector: ["objectLiteralProperty", "typeProperty"],
          types: ["function"],
          format: null,
          custom: nonCrudMethodName,
        },
        {
          selector: ["parameter", "variable"],
          types: ["function"],
          format: null,
          custom: nonCrudName,
        },
        {
          selector: "variable",
          modifiers: ["exported"],
          format: null,
          custom: nonCrudName,
        },
      ],
    },
  },
  {
    files: ["src/contracts/**/*.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "CallExpression[callee.name='defineRoute'] > ObjectExpression.arguments > Property:matches([computed=false][key.name='name'], [key.value='name']) > :matches(Literal.value[value=/[.](create|update|edit)$/], TemplateLiteral.value[expressions.length=0][quasis.0.value.cooked=/[.](create|update|edit)$/])",
          message: "Route names must not end in .create, .update, or .edit.",
        },
      ],
    },
  },
  {
    files: ["src/ecs/**/*.ts", "src/postgres/**/*.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "TSImportType[source.value=/\\/(invoice(\\/|$)|invoicing(\\/|\\.|$))/]",
          message: "Neutral infrastructure must not depend on invoice modules.",
        },
        {
          selector:
            "ImportExpression[source.value=/\\/(invoice(\\/|$)|invoicing(\\/|\\.|$))/]",
          message: "Neutral infrastructure must not depend on invoice modules.",
        },
        {
          selector:
            "CallExpression[callee.name='require'][arguments.0.value=/\\/(invoice(\\/|$)|invoicing(\\/|\\.|$))/]",
          message: "Neutral infrastructure must not depend on invoice modules.",
        },
      ],
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            "**/invoice",
            "**/invoice/**",
            "**/invoicing/**",
            "**/contracts/invoicing",
            "**/contracts/invoicing.*",
          ],
        },
      ],
    },
  },
  {
    files: ["src/postgres/canonical.ts"],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "TSImportType[source.value=/\\/(invoice(\\/|$)|invoicing(\\/|\\.|$))/]",
          message: "Neutral infrastructure must not depend on invoice modules.",
        },
        {
          selector:
            "ImportExpression[source.value=/\\/(invoice(\\/|$)|invoicing(\\/|\\.|$))/]",
          message: "Neutral infrastructure must not depend on invoice modules.",
        },
        {
          selector:
            "CallExpression[callee.name='require'][arguments.0.value=/\\/(invoice(\\/|$)|invoicing(\\/|\\.|$))/]",
          message: "Neutral infrastructure must not depend on invoice modules.",
        },
        {
          selector: "CallExpression[callee.property.name='localeCompare']",
          message: "Receipt hashing must not depend on locale.",
        },
      ],
    },
  },
);
