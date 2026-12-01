import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type { SecurityMe } from "../src/contracts/security-me";
import type { SecurityRoleList } from "../src/contracts/security-read";
import type { SecuritySubjectList } from "../src/contracts/security-subjects";
import {
  AccessError,
  createEcsEngine,
  defineSlice,
  InvariantError,
} from "../src";
import { composeHttpRoutes } from "../src/http";
import {
  securitySlice,
  securityVocabulary,
  type SecurityFeature,
} from "../src/security-entry";
import { createTestEngine, createMemoryPolicyStorage } from "../src/testing";
import type { PolicyStorage, StorageTransaction } from "../src/testing";

const key = () => randomUUID();

class HttpTestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(`${status}:${code}`);
  }
}

const requestError = (status: number, code: string) => (error: unknown) =>
  error instanceof HttpTestError &&
  error.status === status &&
  error.code === code;

const ordersSlice = defineSlice({
  name: "orders",
  permissions: [
    {
      action: "orders.read",
      label: "Read orders",
      feature: "orders.enabled",
      area: "finance",
      module: "orders",
      resource: "order",
      verb: "view",
    },
    {
      action: "orders.save",
      label: "Save orders",
      feature: "orders.enabled",
      area: "finance",
      module: "orders",
      resource: "order",
      verb: "create",
    },
  ],
  definitions: () => ({}),
});

const directorySlice = defineSlice({
  name: "directory",
  permissions: [
    {
      action: "directory.read",
      label: "Read directory",
      feature: "directory.enabled",
      area: "people",
      module: "directory",
      resource: "profile",
      verb: "view",
    },
  ],
  definitions: () => ({}),
});

type ActorRole = "admin" | "managed" | "absent" | "direct";

type ActorSpec = Readonly<{
  role: ActorRole;
  grants?: readonly string[];
}>;

function withManagedPolicy(
  base: PolicyStorage,
  managedActors: ReadonlySet<string>,
): PolicyStorage {
  let resolveManaged:
    | ((
        context: VerifiedTenantContext,
        storage: StorageTransaction,
        permission: string,
      ) => Promise<boolean>)
    | undefined;

  return {
    transaction: (context, work, options) =>
      base.transaction(context, work, options),
    authenticate: (credential, tenant, options) =>
      base.authenticate(credential, tenant, options),
    bindManagedPolicy: (resolve) => {
      resolveManaged = resolve;
    },
    featureRead: (context, permission, feature, work, options) => {
      if (!managedActors.has(context.actorId) || !resolveManaged) {
        return base.featureRead(context, permission, feature, work, options);
      }

      const resolve = resolveManaged;
      return base.transaction(context, async (tx) => {
        if (!(await resolve(context, tx, permission))) {
          throw new AccessError("forbidden");
        }

        const enabled =
          (await tx.capabilities.featureFlags?.featureEnabled(feature)) ??
          false;

        if (!enabled) {
          throw new AccessError("feature_disabled");
        }

        return work(tx);
      });
    },
    command: (context, options, execute) =>
      base.command(context, options, execute),
  };
}

function buildSecurityHttpClient(
  handler: ReturnType<typeof composeHttpRoutes>,
  tenant: string,
  token: string,
) {
  const send = async <T>(
    method: string,
    path: string,
    body?: unknown,
    idempotencyKey?: string,
  ): Promise<T> => {
    const response = await handler(
      new Request(`https://me.test${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "x-tenant-id": tenant,
          ...(idempotencyKey ? { "idempotency-key": idempotencyKey } : {}),
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    const payload = (await response.json()) as { code?: string };

    if (!response.ok) {
      throw new HttpTestError(response.status, payload.code ?? "error");
    }

    return payload as T;
  };

  return {
    me: {
      tryInspect: () => send<SecurityMe>("GET", "/api/security/me"),
    },
    roles: {
      tryQuery: (query?: { limit?: string }) =>
        send<SecurityRoleList>(
          "GET",
          `/api/security/roles${query?.limit ? `?limit=${encodeURIComponent(query.limit)}` : ""}`,
        ),
      tryRegister: (body: { name: string }, opts: { idempotencyKey: string }) =>
        send<{ id: string }>(
          "POST",
          "/api/security/roles",
          body,
          opts.idempotencyKey,
        ),
      trySave: (
        body: { roleId: string; version: number; actions: string[] },
        opts: { idempotencyKey: string },
      ) =>
        send<{ id: string }>(
          "PUT",
          `/api/security/roles/${encodeURIComponent(body.roleId)}`,
          body,
          opts.idempotencyKey,
        ),
    },
    subjects: {
      trySave: (
        body: { actor: string; name: string; roleIds?: string[] },
        opts: { idempotencyKey: string },
      ) =>
        send<{ id: string }>(
          "POST",
          "/api/security/subjects",
          body,
          opts.idempotencyKey,
        ),
      trySuspend: (
        body: { actor: string; version: number; suspended: boolean },
        opts: { idempotencyKey: string },
      ) =>
        send<{ id: string }>(
          "PUT",
          `/api/security/subjects/${encodeURIComponent(body.actor)}/suspension`,
          body,
          opts.idempotencyKey,
        ),
      tryQuery: () =>
        send<SecuritySubjectList>("GET", "/api/security/subjects"),
    },
    holds: {
      trySave: (
        actor: string,
        action: string,
        body: {
          version: number;
          effect: "allow" | "deny";
          enabled: boolean;
          expiresAt?: string;
        },
        opts: { idempotencyKey: string },
      ) =>
        send<{ id: string }>(
          "PUT",
          `/api/security/subjects/${encodeURIComponent(actor)}/permissions/${encodeURIComponent(action)}`,
          body,
          opts.idempotencyKey,
        ),
    },
  };
}

async function createMeHarness(
  actorsSpec: Readonly<Record<string, ActorSpec>>,
  features: readonly string[] | "all" = "all",
) {
  const tenant = randomUUID();
  const credentials: Record<string, string> = {};
  const grants = new Map<string, readonly string[] | "all">();
  const managedActors = new Set<string>();

  for (const [name, spec] of Object.entries(actorsSpec)) {
    const id = randomUUID();
    credentials[name] = id;

    if (spec.role === "admin") {
      grants.set(id, "all");
    } else if (spec.role === "managed") {
      grants.set(id, ["security.managed"]);
      managedActors.add(id);
    } else if (spec.role === "direct") {
      grants.set(id, spec.grants ?? []);
    }
  }

  const { storage: baseStorage, controls } = createMemoryPolicyStorage(
    credentials,
    grants,
    features,
    tenant,
  );
  const storage = withManagedPolicy(baseStorage, managedActors);
  const engine = createEcsEngine({
    storage,
    vocabulary: securityVocabulary,
    modules: [securitySlice, ordersSlice, directorySlice],
  }).seal();
  const handler = composeHttpRoutes(engine.routes(), {
    authenticate: engine.authenticate,
  });
  const security = engine.slice<SecurityFeature>("security");

  if (!security) {
    throw new InvariantError("security slice missing");
  }

  const clientFor = (token: string) =>
    buildSecurityHttpClient(handler, tenant, token);

  if (credentials.admin) {
    const adminCtx = await engine.authenticate("admin", tenant);
    await security.bootstrap.tryGenerateSeed(
      adminCtx,
      { name: "Tenant Admin" },
      key(),
    );
  }

  return {
    tenant,
    credentials,
    controls,
    engine,
    handler,
    security,
    clientFor,
  };
}

async function findSuperuserRoleId(
  client: ReturnType<typeof buildSecurityHttpClient>,
): Promise<string> {
  const roles = await client.roles.tryQuery({ limit: "100" });
  const found = roles.roles.find(
    (role) => role.system && role.name === "Superuser",
  );
  assert.ok(found, "expected Superuser role");
  return found.id;
}

/**
 * @intent Unauthenticated requests to GET /api/security/me fail closed with 401 unauthenticated whether credentials are missing or rejected.
 * @guards Authentication gate: self-inspection has no route permission check, so unauthenticated callers must still be rejected before reaching the security slice.
 */
void test("unauthenticated caller receives 401 unauthenticated", async () => {
  const { tenant, handler, clientFor } = await createMeHarness({
    admin: { role: "admin" },
  });

  const anonymous = await handler(
    new Request("https://me.test/api/security/me", {
      headers: { "x-tenant-id": tenant },
    }),
  );
  assert.equal(anonymous.status, 401);
  assert.deepEqual(await anonymous.json(), {
    status: 401,
    code: "unauthenticated",
  });

  await assert.rejects(
    clientFor("unknown-token").me.tryInspect(),
    requestError(401, "unauthenticated"),
  );
});

/**
 * @intent A caller whose tenant membership is absent or revoked receives 403 membership_revoked on GET /api/security/me.
 * @guards Membership gate on memberRead: omitting a route permission never bypasses the adapter's membership check.
 */
void test("revoked or absent membership receives 403 membership_revoked", async () => {
  const { credentials, controls, clientFor } = await createMeHarness({
    admin: { role: "admin" },
    revoked: { role: "managed" },
    outsider: { role: "absent" },
  });

  await assert.rejects(
    clientFor("outsider").me.tryInspect(),
    requestError(403, "membership_revoked"),
  );

  const revokedId = credentials.revoked;
  assert.ok(revokedId);
  controls.revoke(revokedId);

  await assert.rejects(
    clientFor("revoked").me.tryInspect(),
    requestError(403, "membership_revoked"),
  );
});

/**
 * @intent Any slice other than security that invokes SliceContext.memberRead is rejected with InvariantError.
 * @guards Platform-only boundary: ordinary slices cannot bypass per-operation featureRead permission checks through memberRead.
 */
void test("non-security slice calling memberRead throws InvariantError", async () => {
  const intruder = defineSlice({
    name: "intruder",
    definitions: () => ({}),
    setup: (ctx) => ({
      tryLeak: (context: VerifiedTenantContext) =>
        ctx.memberRead(context, async () => "leaked"),
    }),
  });
  const world = createTestEngine({
    slices: [intruder],
    actors: { mallory: "all" },
  });
  const mallory = await world.as("mallory");

  await assert.rejects(
    world
      .api<{
        tryLeak(context: VerifiedTenantContext): Promise<string>;
      }>("intruder")
      .tryLeak(mallory),
    (error: unknown) =>
      error instanceof InvariantError &&
      /member self-read is platform-only/.test(error.message),
  );
});

/**
 * @intent A suspended Subject inspecting /api/security/me receives 200 with state suspended, superuser false, empty roles and permissions, and every catalogue item marked allowed false.
 * @guards Suspended lifecycle isolation: held roles and grants confer zero effective permissions while suspended.
 */
void test("suspended subject receives state suspended with empty roles and permissions", async () => {
  const { credentials, clientFor } = await createMeHarness({
    admin: { role: "admin" },
    worker: { role: "managed" },
  });
  const adminClient = clientFor("admin");
  const workerId = credentials.worker;
  assert.ok(workerId);

  const { id: ordersRoleId } = await adminClient.roles.tryRegister(
    { name: "Orders" },
    { idempotencyKey: key() },
  );
  await adminClient.roles.trySave(
    { roleId: ordersRoleId, version: 0, actions: ["orders.read"] },
    { idempotencyKey: key() },
  );
  await adminClient.subjects.trySave(
    { actor: workerId, name: "Suspended Worker", roleIds: [ordersRoleId] },
    { idempotencyKey: key() },
  );
  await adminClient.subjects.trySuspend(
    { actor: workerId, version: 0, suspended: true },
    { idempotencyKey: key() },
  );

  const me = await clientFor("worker").me.tryInspect();
  assert.equal(me.actor, workerId);
  assert.equal(me.name, "Suspended Worker");
  assert.equal(me.state, "suspended");
  assert.equal(me.managed, true);
  assert.equal(me.superuser, false);
  assert.deepEqual(me.roles, []);
  assert.deepEqual(me.permissions, []);
  assert.deepEqual(me.denied, []);
  assert.ok(me.catalogue.length > 0);
  assert.ok(me.catalogue.every((item) => !item.granted && !item.allowed));
});

/**
 * @intent An explicit personal deny hold removes the action from permissions, sets granted and allowed to false in the catalogue, and reports the refusal in denied.
 * @guards Deny precedence and diagnostic visibility: personal denies override role grants and appear in self-inspection denied traces.
 */
void test("explicit deny personal hold removes action and records it in denied", async () => {
  const { credentials, clientFor } = await createMeHarness({
    admin: { role: "admin" },
    clerk: { role: "managed" },
  });
  const adminClient = clientFor("admin");
  const clerkId = credentials.clerk;
  assert.ok(clerkId);
  const expiresAt = "2035-01-01T00:00:00.000Z";

  const { id: roleId } = await adminClient.roles.tryRegister(
    { name: "Orders Clerk" },
    { idempotencyKey: key() },
  );
  await adminClient.roles.trySave(
    {
      roleId,
      version: 0,
      actions: ["orders.read", "orders.save"],
    },
    { idempotencyKey: key() },
  );
  await adminClient.subjects.trySave(
    { actor: clerkId, name: "Denied Clerk", roleIds: [roleId] },
    { idempotencyKey: key() },
  );
  await adminClient.holds.trySave(
    clerkId,
    "orders.read",
    { version: 0, effect: "deny", enabled: true, expiresAt },
    { idempotencyKey: key() },
  );

  const me = await clientFor("clerk").me.tryInspect();
  assert.equal(me.state, "active");
  assert.equal(me.permissions.includes("orders.read"), false);
  assert.equal(me.permissions.includes("orders.save"), true);

  const readItem = me.catalogue.find((item) => item.action === "orders.read");
  assert.ok(readItem);
  assert.equal(readItem.granted, false);
  assert.equal(readItem.featureEnabled, true);
  assert.equal(readItem.allowed, false);

  assert.deepEqual(me.denied, [
    { action: "orders.read", source: "personal", expiresAt },
  ]);
});

/**
 * @intent A disabled tenant feature flag marks catalogue items with granted true, featureEnabled false, and allowed false, and excludes them from permissions.
 * @guards Feature flag intersection: role grants alone never advertise an action as allowed when its module flag is turned off.
 */
void test("disabled tenant feature flag reports granted true, featureEnabled false, allowed false", async () => {
  const { credentials, controls, clientFor } = await createMeHarness({
    admin: { role: "admin" },
    dirUser: { role: "managed" },
  });
  const adminClient = clientFor("admin");
  const dirUserId = credentials.dirUser;
  assert.ok(dirUserId);

  const { id: roleId } = await adminClient.roles.tryRegister(
    { name: "People & Orders" },
    { idempotencyKey: key() },
  );
  await adminClient.roles.trySave(
    {
      roleId,
      version: 0,
      actions: ["directory.read", "orders.read"],
    },
    { idempotencyKey: key() },
  );
  await adminClient.subjects.trySave(
    { actor: dirUserId, name: "Directory Reader", roleIds: [roleId] },
    { idempotencyKey: key() },
  );
  controls.setFeature("directory.enabled", false);

  const me = await clientFor("dirUser").me.tryInspect();
  assert.equal(me.features["directory.enabled"], false);
  assert.equal(me.features["orders.enabled"], true);
  assert.equal(me.permissions.includes("directory.read"), false);
  assert.equal(me.permissions.includes("orders.read"), true);

  const dirRead = me.catalogue.find((item) => item.action === "directory.read");
  assert.ok(dirRead);
  assert.equal(dirRead.granted, true);
  assert.equal(dirRead.featureEnabled, false);
  assert.equal(dirRead.allowed, false);
});

/**
 * @intent A non-admin member without security.preview inspects /api/security/me with their role and domain permissions while /api/security/subjects still denies them with 403 forbidden.
 * @guards Least-privilege self-introspection: members see their own resolved access without gaining admin security read routes.
 */
void test("non-admin member inspects own access while admin routes remain forbidden", async () => {
  const { tenant, credentials, clientFor } = await createMeHarness({
    admin: { role: "admin" },
    clerk: { role: "managed" },
  });
  const adminClient = clientFor("admin");
  const clerkId = credentials.clerk;
  assert.ok(clerkId);

  const { id: ordersRoleId } = await adminClient.roles.tryRegister(
    { name: "Orders Clerk" },
    { idempotencyKey: key() },
  );
  await adminClient.roles.trySave(
    {
      roleId: ordersRoleId,
      version: 0,
      actions: ["orders.read", "orders.save"],
    },
    { idempotencyKey: key() },
  );
  await adminClient.subjects.trySave(
    { actor: clerkId, name: "Alice Clerk", roleIds: [ordersRoleId] },
    { idempotencyKey: key() },
  );

  const clerkClient = clientFor("clerk");
  const me = await clerkClient.me.tryInspect();
  assert.equal(me.actor, clerkId);
  assert.equal(me.tenantId, tenant);
  assert.equal(me.name, "Alice Clerk");
  assert.equal(me.state, "active");
  assert.equal(me.managed, true);
  assert.equal(me.superuser, false);
  assert.deepEqual(me.roles, [
    {
      id: ordersRoleId,
      name: "Orders Clerk",
      system: false,
      provenance: ["manual"],
    },
  ]);
  assert.deepEqual([...me.permissions].sort(), ["orders.read", "orders.save"]);
  const previewItem = me.catalogue.find(
    (item) => item.action === "security.preview",
  );
  assert.ok(previewItem);
  assert.equal(previewItem.granted, false);
  assert.equal(previewItem.allowed, false);

  await assert.rejects(
    clerkClient.subjects.tryQuery(),
    requestError(403, "forbidden"),
  );
});

/**
 * @intent A Superuser receives superuser true, the Superuser system role, and all enabled non-bootstrap catalogue permissions, never security.bootstrap.
 * @guards Bootstrap exclusion and superuser reporting: security.bootstrap stays hidden from /api/security/me even for a Superuser.
 */
void test("superuser sees Superuser system role and all enabled non-bootstrap permissions", async () => {
  const { credentials, engine, clientFor } = await createMeHarness({
    admin: { role: "admin" },
    rootTwo: { role: "managed" },
  });
  const adminClient = clientFor("admin");
  const rootTwoId = credentials.rootTwo;
  assert.ok(rootTwoId);
  const superuserRoleId = await findSuperuserRoleId(adminClient);

  await adminClient.subjects.trySave(
    { actor: rootTwoId, name: "Second Superuser", roleIds: [superuserRoleId] },
    { idempotencyKey: key() },
  );

  const expectedActions = engine
    .permissionCatalogue()
    .entries.map((entry) => entry.action)
    .filter((action) => action !== "security.bootstrap");
  const me = await clientFor("rootTwo").me.tryInspect();

  assert.equal(me.state, "active");
  assert.equal(me.managed, true);
  assert.equal(me.superuser, true);
  assert.deepEqual(me.roles, [
    {
      id: superuserRoleId,
      name: "Superuser",
      system: true,
      provenance: ["manual"],
    },
  ]);
  assert.deepEqual(me.permissions, expectedActions);
  assert.equal(me.permissions.includes("security.bootstrap"), false);
  assert.equal(
    me.catalogue.some((item) => item.action === "security.bootstrap"),
    false,
  );
  assert.ok(
    me.catalogue.every(
      (item) => item.granted && item.featureEnabled && item.allowed,
    ),
  );
  assert.equal(
    (await clientFor("rootTwo").subjects.tryQuery()).subjects.length,
    2,
  );
});

/**
 * @intent A direct-membership user without a Subject entity receives 200 with managed false, empty roles, and only directly-granted enabled permissions.
 * @guards Legacy/direct membership support: tenants without Security v3 Subjects still resolve permissions and feature flags accurately.
 */
void test("direct-membership user without Subject receives managed false and enabled direct grants", async () => {
  const { tenant, credentials, controls, clientFor } = await createMeHarness({
    directUser: {
      role: "direct",
      grants: ["orders.read", "directory.read"],
    },
  });
  controls.setFeature("directory.enabled", false);

  const me = await clientFor("directUser").me.tryInspect();
  assert.equal(me.actor, credentials.directUser);
  assert.equal(me.tenantId, tenant);
  assert.equal(me.name, undefined);
  assert.equal(me.state, "active");
  assert.equal(me.managed, false);
  assert.equal(me.superuser, false);
  assert.deepEqual(me.roles, []);
  assert.deepEqual(me.denied, []);
  assert.deepEqual(me.permissions, ["orders.read"]);

  const ordersRead = me.catalogue.find((item) => item.action === "orders.read");
  assert.ok(ordersRead);
  assert.equal(ordersRead.granted, true);
  assert.equal(ordersRead.featureEnabled, true);
  assert.equal(ordersRead.allowed, true);

  const dirRead = me.catalogue.find((item) => item.action === "directory.read");
  assert.ok(dirRead);
  assert.equal(dirRead.granted, true);
  assert.equal(dirRead.featureEnabled, false);
  assert.equal(dirRead.allowed, false);

  const ordersSave = me.catalogue.find((item) => item.action === "orders.save");
  assert.ok(ordersSave);
  assert.equal(ordersSave.granted, false);
  assert.equal(ordersSave.featureEnabled, true);
  assert.equal(ordersSave.allowed, false);
});
