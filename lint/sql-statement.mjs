import { tokenizeSql } from "./migration-schema.mjs";

// Words that may follow a table name or that never name a table.
const continuations = new Set([
  "where",
  "join",
  "inner",
  "left",
  "right",
  "full",
  "cross",
  "natural",
  "lateral",
  "group",
  "order",
  "limit",
  "offset",
  "union",
  "intersect",
  "except",
  "returning",
  "using",
  "set",
  "values",
  "select",
  "default",
  "as",
  "on",
  "for",
  "having",
  "window",
  "fetch",
  "in",
  "restart",
  "continue",
  "cascade",
  "restrict",
  "with",
  "overriding",
]);

export function statementTokens(value) {
  let tokens;

  try {
    tokens = tokenizeSql(value);
  } catch {
    return [];
  }

  const word = (token, keyword) =>
    token?.kind === "word" && token.value === keyword;
  const symbol = (token, punctuation) =>
    token?.kind === "symbol" && token.value === punctuation;
  const identifier = (token) =>
    token?.kind === "word" || token?.kind === "identifier";
  const plain = (token) =>
    token?.kind === "word" && !continuations.has(token.value);

  // A table-like name: schema-qualified, quoted, a subquery, or a bare word
  // that is followed by SQL rather than by more prose. `bareEnd` also accepts
  // a bare word that ends the text.
  function table(at, bareEnd) {
    let first = at;

    if (word(tokens[first], "only")) {
      first++;
    }

    const token = tokens[first];

    if (symbol(token, "(")) {
      return true;
    }

    if (
      !identifier(token) ||
      (token.kind === "word" && continuations.has(token.value))
    ) {
      return false;
    }

    if (symbol(tokens[first + 1], ".") && identifier(tokens[first + 2])) {
      return true;
    }

    if (token.kind === "identifier") {
      return true;
    }

    const next = tokens[first + 1];

    if (!next) {
      return bareEnd;
    }

    return (
      symbol(next, ";") ||
      symbol(next, ",") ||
      symbol(next, ")") ||
      (next.kind === "word" && continuations.has(next.value))
    );
  }

  // Prose like "select a tenant" has adjacent plain words in the select list.
  const prose = (from, to) =>
    tokens
      .slice(from, to)
      .some((token, i, list) => plain(token) && plain(list[i + 1]));
  const found = tokens.some((token, index) => {
    if (
      index &&
      !symbol(tokens[index - 1], ";") &&
      !symbol(tokens[index - 1], "(")
    ) {
      return false;
    }

    const next = tokens[index + 1];
    const after = tokens[index + 2];

    if (word(token, "insert")) {
      return word(next, "into") && table(index + 2, false);
    }

    if (word(token, "delete")) {
      return word(next, "from") && table(index + 2, false);
    }

    if (word(token, "truncate")) {
      return word(next, "table")
        ? table(index + 2, true)
        : table(index + 1, false);
    }

    if (word(token, "lock")) {
      return word(next, "table") && table(index + 2, true);
    }

    if (word(token, "update")) {
      const end =
        symbol(after, ".") && identifier(tokens[index + 3])
          ? tokens[index + 4]
          : after;
      return identifier(next) && word(end, "set");
    }

    if (word(token, "with")) {
      const first = word(next, "recursive") ? index + 2 : index + 1;
      return (
        identifier(tokens[first]) &&
        (symbol(tokens[first + 1], "(") ||
          (word(tokens[first + 1], "as") && symbol(tokens[first + 2], "(")))
      );
    }

    if (word(token, "select")) {
      for (
        let at = index + 1;
        at < tokens.length && !symbol(tokens[at], ";");
        at++
      ) {
        if (
          word(tokens[at], "set_config") &&
          symbol(tokens[at + 1], "(") &&
          !prose(index + 1, at)
        ) {
          return true;
        }

        if (word(tokens[at], "from")) {
          return !prose(index + 1, at) && table(at + 1, true);
        }
      }
    }

    return false;
  });

  return found ? tokens : [];
}
