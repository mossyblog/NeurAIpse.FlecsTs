import { InvariantError } from "../ecs/errors";

type Decimal = { coefficient: bigint; exponent: number };

/** JSON numbers use their serialized decimal value when stored as JSONB. */
export function decimal(value: number | string): Decimal {
  const [mantissa = "", exponent = "0"] = String(value)
    .toLowerCase()
    .split("e");
  const fraction = mantissa.split(".")[1]?.length ?? 0;
  return {
    coefficient: BigInt(mantissa.replace(".", "")),
    exponent: Number(exponent) - fraction,
  };
}

function align(value: Decimal, exponent: number): bigint {
  return value.coefficient * 10n ** BigInt(value.exponent - exponent);
}

export function addDecimal(first: Decimal, second: Decimal): Decimal {
  const exponent = Math.min(first.exponent, second.exponent);
  return {
    coefficient: align(first, exponent) + align(second, exponent),
    exponent,
  };
}

export function multiplyDecimal(first: Decimal, second: Decimal): Decimal {
  return {
    coefficient: first.coefficient * second.coefficient,
    exponent: first.exponent + second.exponent,
  };
}

export function compareDecimal(
  first: number | string,
  second: number | string,
): number {
  const a = decimal(first);
  const b = decimal(second);
  const exponent = Math.min(a.exponent, b.exponent);
  const difference = align(a, exponent) - align(b, exponent);
  return difference < 0n ? -1 : difference > 0n ? 1 : 0;
}

export function aggregateNumber(
  value: Decimal | number | null,
  label: string,
): number | null {
  if (value === null) {
    return null;
  }

  const parsed =
    typeof value === "number"
      ? value
      : Number(`${value.coefficient}e${value.exponent}`);

  if (
    !Number.isFinite(parsed) ||
    (Number.isInteger(parsed) && !Number.isSafeInteger(parsed))
  ) {
    throw new InvariantError(`aggregate ${label} exceeds safe numeric range`);
  }

  return parsed === 0 ? 0 : parsed;
}
