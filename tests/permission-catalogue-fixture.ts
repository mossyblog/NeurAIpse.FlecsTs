import { randomUUID } from "node:crypto";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { defineSlice } from "../src";
import type { PermissionDeclaration, Session, SliceContext } from "../src";
import { ensurePermission } from "../src/security/commands/catalogue";
import type { SecurityDefinitions } from "../src/security/data";

/** What the billing slice declares: the two actions the fixture's roles and ceilings talk about. */
export const billingPermissions: readonly PermissionDeclaration[] = [
  { action: "invoice.read", label: "Read invoices" },
  { action: "invoice.save", label: "Save invoices" },
  { action: "invoice.void", label: "Void invoices" },
];

/** A slice that only declares: it has no guards, no API and no routes. */
export const billingSlice = defineSlice({
  name: "billing",
  permissions: billingPermissions,
  definitions: () => ({}),
});

/**
 * A slice that issues raw writes against security's definitions with a guard that grants everything it
 * owns (nothing). Under D12 only security's guard decides those writes, so whatever it attempts is the
 * security guard's decision; `ensure` runs `ensurePermission` inside one of its own commands.
 */
export const probeSlice = defineSlice({
  name: "probe",
  requires: ["security"],
  permissions: [{ action: "probe.run", label: "Run the probe" }],
  definitions: () => ({}),
  guards: () => [() => true],
  setup(ctx: SliceContext) {
    const defs = ctx.required.security as SecurityDefinitions;
    const run = <R extends string>(
      context: VerifiedTenantContext,
      work: (session: Session) => Promise<R>,
    ) =>
      ctx.command(
        context,
        {
          permission: "probe.run",
          feature: "probe.enabled",
          command: "probe.run",
          key: randomUUID(),
          input: null,
          allowDestructedResult: true,
          checkInput: async () => true,
          checkResult: async () => true,
        },
        work,
      );
    return Object.freeze({
      defs,
      run,
      ensure: (
        context: VerifiedTenantContext,
        action: string,
        ceiling: readonly string[],
      ) =>
        run(
          context,
          async (session) =>
            (
              await ensurePermission(
                session,
                defs,
                ctx.catalogue,
                new Set(ceiling),
                action,
              )
            ).id,
        ),
    });
  },
});

export type ProbeApi = Readonly<{
  defs: SecurityDefinitions;
  run: <R extends string>(
    context: VerifiedTenantContext,
    work: (session: Session) => Promise<R>,
  ) => Promise<R>;
  ensure: (
    context: VerifiedTenantContext,
    action: string,
    ceiling: readonly string[],
  ) => Promise<string>;
}>;
