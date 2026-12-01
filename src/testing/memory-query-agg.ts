import { InvariantError } from "../ecs/errors";
import type {
  StorageQueryAggregateResult,
  StorageQueryAggregateSpec,
  StorageQueryField,
  StorageQueryOptions,
  StorageQueryRow,
  StorageQueryTerm,
} from "../ecs/query-storage";
import {
  addDecimal,
  aggregateNumber,
  decimal,
  multiplyDecimal,
} from "./memory-number";

/** Validate that every term index referenced by an aggregate spec targets a non-negated component. */
export function validateAggregateTerms(
  terms: readonly StorageQueryTerm[],
  spec: StorageQueryAggregateSpec,
): void {
  for (const index of [
    spec.sumTermIndex,
    spec.minTermIndex,
    spec.maxTermIndex,
    ...(spec.sumProductTermIndices ?? []),
  ]) {
    if (
      index !== undefined &&
      (terms[index]?.kind !== "component" || terms[index]?.mode === "not")
    ) {
      throw new InvariantError("aggregate requires a numeric component term");
    }
  }
}

/** Drop ordering, cursor, and limit modifiers before running an aggregate scan. */
export function aggregateScanOptions(
  options?: StorageQueryOptions,
): StorageQueryOptions | undefined {
  if (!options) {
    return undefined;
  }

  return {
    resourcePermission: options.resourcePermission,
    hiddenSources: options.hiddenSources,
    ...(options.includeArchived ? { includeArchived: true } : {}),
    ...(options.filters ? { filters: options.filters } : {}),
  };
}

function finiteNumberAt(
  fields: readonly StorageQueryField[],
  index: number,
): number | undefined {
  const field = fields[index];

  if (
    field?.isSet &&
    typeof field.value === "number" &&
    Number.isFinite(field.value)
  ) {
    return field.value;
  }

  return undefined;
}

/** Compute decimal-accurate aggregate metrics over already-matched query rows. */
export function computeAggregateMetrics(
  matched: readonly StorageQueryRow[],
  spec: StorageQueryAggregateSpec,
): StorageQueryAggregateResult {
  let sum = null as ReturnType<typeof decimal> | null;
  let min: number | null = null;
  let max: number | null = null;
  let sumProduct = null as ReturnType<typeof decimal> | null;

  for (const { fields } of matched) {
    if (spec.sumTermIndex !== undefined) {
      const v = finiteNumberAt(fields, spec.sumTermIndex);

      if (v !== undefined) {
        const dec = decimal(v);
        sum = sum === null ? dec : addDecimal(sum, dec);
      }
    }

    if (spec.minTermIndex !== undefined) {
      const v = finiteNumberAt(fields, spec.minTermIndex);

      if (v !== undefined) {
        min = min === null || v < min ? v : min;
      }
    }

    if (spec.maxTermIndex !== undefined) {
      const v = finiteNumberAt(fields, spec.maxTermIndex);

      if (v !== undefined) {
        max = max === null || v > max ? v : max;
      }
    }

    if (spec.sumProductTermIndices !== undefined) {
      const [firstIdx, secondIdx] = spec.sumProductTermIndices;
      const first = finiteNumberAt(fields, firstIdx);
      const second = finiteNumberAt(fields, secondIdx);

      if (first !== undefined && second !== undefined) {
        const product = multiplyDecimal(decimal(first), decimal(second));
        sumProduct =
          sumProduct === null ? product : addDecimal(sumProduct, product);
      }
    }
  }

  return {
    count: matched.length,
    ...(spec.sumTermIndex !== undefined
      ? { sum: aggregateNumber(sum, "sum") }
      : {}),
    ...(spec.minTermIndex !== undefined
      ? { min: aggregateNumber(min, "min") }
      : {}),
    ...(spec.maxTermIndex !== undefined
      ? { max: aggregateNumber(max, "max") }
      : {}),
    ...(spec.sumProductTermIndices !== undefined
      ? { sumProduct: aggregateNumber(sumProduct, "sumProduct") }
      : {}),
  };
}
