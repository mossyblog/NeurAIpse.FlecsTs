import { isApplicationRelation, tokenizeSql } from "./migration-schema.mjs";

const word = (token, value) => token?.kind === "word" && token.value === value;
const symbol = (token, value) =>
  token?.kind === "symbol" && token.value === value;
const identifier = (token) =>
  token?.kind === "word" || token?.kind === "identifier"
    ? token.value
    : undefined;
const systemCatalogue = new Set(["pg_class", "pg_namespace", "pg_roles"]);
const fromBoundary = new Set([
  "where",
  "group",
  "having",
  "order",
  "limit",
  "offset",
  "union",
  "intersect",
  "except",
  "returning",
  "set",
  "window",
  "fetch",
  "for",
]);

export function relationHole(index) {
  return `__jarvis_relation_hole_${index}__`;
}

function balanced(tokens, start) {
  let depth = 0;

  for (let i = start; i < tokens.length; i++) {
    if (symbol(tokens[i], "(")) {
      depth++;
    }

    if (symbol(tokens[i], ")") && --depth === 0) {
      return i + 1;
    }
  }

  return tokens.length;
}

function cteScopes(tokens) {
  const scopes = [];

  for (const [index, token] of tokens.entries()) {
    if (!word(token, "with")) {
      continue;
    }

    const recursive = word(tokens[index + 1], "recursive");
    let next = index + (recursive ? 2 : 1);
    let end = next;
    let depth = 0;

    for (; end < tokens.length; end++) {
      if (symbol(tokens[end], "(")) {
        depth++;
      }

      if (symbol(tokens[end], ")") && --depth < 0) {
        break;
      }

      if (symbol(tokens[end], ";") && !depth) {
        break;
      }
    }

    while (next < end) {
      const alias = identifier(tokens[next]);

      if (!alias) {
        break;
      }

      next++;

      if (symbol(tokens[next], "(")) {
        next = balanced(tokens, next);
      }

      if (!word(tokens[next++], "as")) {
        break;
      }

      if (word(tokens[next], "not")) {
        next++;
      }

      if (word(tokens[next], "materialized")) {
        next++;
      }

      if (!symbol(tokens[next], "(")) {
        break;
      }

      next = balanced(tokens, next);
      scopes.push({ alias, start: recursive ? index : next, end });

      if (!symbol(tokens[next], ",")) {
        break;
      }

      next++;
    }
  }

  return scopes;
}

/** Build a relation-checker bound to a given allowed-relation predicate. */
export function createUsesUnapprovedRelation(
  isAllowedRelation = isApplicationRelation,
) {
  return function usesUnapprovedRelation(sql, holes = []) {
    let tokens;

    try {
      tokens = tokenizeSql(sql);
    } catch {
      return /^\s*(?:select|with|insert|update|delete|table|from|join|merge)\b/i.test(
        sql,
      );
    }

    const command = tokens.some((token, index) => {
      const previous = tokens[index - 1];

      if (previous && !symbol(previous, "(") && !symbol(previous, ";")) {
        return false;
      }

      if (word(token, "from") || word(token, "join")) {
        const target = tokens[index + 1];
        return (
          symbol(tokens[index + 2], ".") ||
          symbol(target, "(") ||
          /__jarvis_relation_hole_\d+__/.test(target?.value ?? "")
        );
      }

      return [
        "select",
        "with",
        "insert",
        "update",
        "delete",
        "table",
        "merge",
      ].some((entry) => word(token, entry));
    });

    if (!command) {
      return false;
    }

    const ctes = cteScopes(tokens);

    function permits(list, start, read, anchor, expanding = false) {
      while (word(list[start], "only") || word(list[start], "lateral")) {
        start++;
      }

      if (symbol(list[start], "(")) {
        const first = list[start + 1];

        if (
          word(first, "select") ||
          word(first, "with") ||
          word(first, "values")
        ) {
          return read;
        }

        return permits(list, start + 1, read, anchor, expanding);
      }

      const first = identifier(list[start]);

      if (!first) {
        return false;
      }

      const qualified = symbol(list[start + 1], ".");
      const second = qualified ? identifier(list[start + 2]) : undefined;

      if (qualified && (!second || symbol(list[start + 3], "."))) {
        return false;
      }

      const name = qualified ? `${first}.${second}` : first;
      const hole = /__jarvis_relation_hole_(\d+)__/.exec(name);

      if (hole) {
        if (expanding) {
          return false;
        }

        const values = holes[Number(hole[1])];
        return (
          values?.length > 0 &&
          values.every((value) => {
            const replacement =
              name === hole[0] ? value : name.replace(hole[0], () => value);

            try {
              const candidate = tokenizeSql(replacement);
              const nestedSql = symbol(candidate[0], "(")
                ? candidate
                    .slice(1)
                    .some((token) =>
                      ["select", "with", "values"].some((commandName) =>
                        word(token, commandName),
                      ),
                    )
                : false;
              return (
                permits(candidate, 0, read, anchor, true) &&
                (!nestedSql || !usesUnapprovedRelation(replacement))
              );
            } catch {
              return false;
            }
          })
        );
      }

      if (qualified && isAllowedRelation(name)) {
        return true;
      }

      if (!read) {
        return false;
      }

      if (qualified) {
        return first === "pg_catalog" && systemCatalogue.has(second);
      }

      if (systemCatalogue.has(first)) {
        return true;
      }

      return ctes.some(
        ({ alias, start: cteStart, end }) =>
          alias === first && anchor >= cteStart && anchor < end,
      );
    }

    const fromLists = new Set();
    let depth = 0;
    let deleting = false;
    let merging = false;

    for (const [index, token] of tokens.entries()) {
      const after = tokens[index + 1];
      const prior = tokens[index - 1];

      if (symbol(token, "(")) {
        depth++;
      }

      if (symbol(token, ")")) {
        fromLists.delete(depth);
        depth--;
      }

      if (symbol(token, ";")) {
        fromLists.clear();
        deleting = false;
        merging = false;
      }

      if (token.kind === "word" && fromBoundary.has(token.value)) {
        fromLists.delete(depth);
      }

      if (word(token, "delete")) {
        deleting = true;
      }

      if (word(token, "merge")) {
        merging = true;
      }

      const comparison =
        word(prior, "distinct") &&
        (word(tokens[index - 2], "is") ||
          (word(tokens[index - 2], "not") && word(tokens[index - 3], "is")));
      const from = word(token, "from") && !comparison;
      const join = word(token, "join");
      const mutationTarget =
        (word(token, "into") &&
          (word(prior, "insert") || word(prior, "merge"))) ||
        (word(token, "update") &&
          !word(after, "set") &&
          !word(prior, "for") &&
          !word(prior, "key")) ||
        (from && word(prior, "delete"));
      const extraRelation = symbol(token, ",") && fromLists.has(depth);
      const using =
        word(token, "using") && (deleting || merging) && !symbol(after, "(");
      const table =
        word(token, "table") &&
        (!prior || symbol(prior, ";") || symbol(prior, "("));

      if (from || join || mutationTarget || extraRelation || using || table) {
        if (!permits(tokens, index + 1, !mutationTarget, index + 1)) {
          return true;
        }
      }

      if (from || using) {
        fromLists.add(depth);
      }
    }

    return false;
  };
}

export const usesUnapprovedRelation = createUsesUnapprovedRelation(
  isApplicationRelation,
);
