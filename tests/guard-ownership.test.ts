import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { z } from "zod";
import type { VerifiedTenantContext } from "../src/contracts/context";
import {
  AccessError,
  createEcsEngine,
  defineSlice,
  InvariantError,
  Registry,
} from "../src";
import { protectChildren, shareDefinition } from "../src/ecs/guard-ownership";
import { composeSliceGuards } from "../src/ecs/slice";
import type {
  EcsSlice,
  PolicyStorage,
  Session,
  SessionEntity,
  Tag,
} from "../src";
import type { Guard } from "../src/ecs/mutation";
import {
  actors,
  alphaSlice,
  bravoSlice,
  feature,
  gateSlice,
  muteSlice,
  permissiveSlice,
  permission,
  vaultSlice,
  type AlphaDefinitions,
  type BravoDefinitions,
  type MuteDefinitions,
  type PermissiveDefinitions,
  type Runner,
  type Spy,
  type VaultDefinitions,
} from "./guard-ownership-fixture";
import { Double } from "./ecs-tx-double";

const tenant = randomUUID();
const as = (actorId: string) =>
  ({ tenantId: tenant, actorId }) as VerifiedTenantContext;
const forbidden = (error: unknown) =>
  error instanceof AccessError && error.code === "forbidden";

/** Policy storage over the in-memory double: no receipts, permissions or feature flags (Postgres covers those). */
function memoryStorage(): PolicyStorage {
  const double = new Double();
  return {
    transaction: double.transaction.bind(double),
    async authenticate(_credential, tenantId) {
      return { tenantId, actorId: actors.trusted } as VerifiedTenantContext;
    },
    featureRead: (context, _permission, _feature, work) =>
      double.transaction(context, work),
    async command(context, options, execute) {
      return double.transaction(context, async (raw) => {
        if (!(await options.checkInput(raw))) {
          throw new AccessError("forbidden");
        }

        const out = await execute(raw);
        const id = typeof out === "string" ? out : out.id;
        const payload = typeof out === "string" ? undefined : out.payload;

        if (!(await options.checkResult(raw, id, payload))) {
          throw new AccessError("forbidden");
        }

        return out;
      });
    },
  };
}

/** An engine of bravo, alpha, mute and gate (in that order) over fresh in-memory storage, with a guard spy. */
function harness(
  options: Readonly<{
    shareForeign?: boolean;
    protectForeign?: boolean;
    guards?: readonly Guard[];
    registry?: Registry;
    extra?: readonly EcsSlice<unknown, unknown>[];
  }> = {},
) {
  const spy: Spy = [];
  const engine = createEcsEngine({
    storage: memoryStorage(),
    ...(options.registry ? { registry: options.registry } : {}),
    ...(options.guards ? { guards: options.guards } : {}),
    modules: [
      bravoSlice(spy),
      alphaSlice(spy, options),
      muteSlice(),
      gateSlice(spy),
      ...(options.extra ?? []),
    ] as readonly EcsSlice<unknown, unknown>[],
  });

  const api = <T>(name: string): T => {
    const found = engine.slice<T>(name);
    assert.ok(found, `${name} has an API`);
    return found;
  };

  return {
    engine,
    spy,
    alpha: api<Runner>("alpha"),
    bravo: api<Runner>("bravo"),
    mute: api<Runner>("mute"),
    gate: api<Runner>("gate"),
    a: engine.definitions<AlphaDefinitions>("alpha"),
    b: engine.definitions<BravoDefinitions>("bravo"),
    m: engine.definitions<MuteDefinitions>("mute"),
    exists: (id: string) =>
      engine
        .workspace(as(actors.trusted))
        .read({ permission, feature }, (session) => session.entityExists(id)),
    count: (tag: Tag) =>
      engine
        .workspace(as(actors.trusted))
        .read({ permission, feature }, (session) =>
          session.query([tag]).count(),
        ),
  };
}

/** A bravo entity seeded by an actor everyone grants, with the spy cleared afterwards. */
async function seedBravo(h: ReturnType<typeof harness>): Promise<string> {
  const id = await h.bravo.run(
    as(actors.trusted),
    async (session) => session.create().add(h.b.mark).id,
  );
  h.spy.length = 0;
  return id;
}

/**
 * @intent A command issued by a module whose guard grants everything cannot write another module's component: the owner's guard refuses it, the permissive guard is never asked, and nothing is stored.
 * @guards Cross-module widening (D12): one permissive module guard approving every other module's data, the report that started this fix.
 */
void test("an always-granting guard cannot approve a write to another module's component", async () => {
  const h = harness();
  await assert.rejects(
    h.alpha.run(as(actors.outsider), async (session) => {
      const entity = session.create();
      entity.add(h.a.mark);
      entity.set(h.b.secret, "taken");
      return entity.id;
    }),
    forbidden,
  );
  assert.ok(h.spy.includes("bravo:setComponent"), "the owner was asked");
  assert.equal(
    h.spy.includes("alpha:setComponent"),
    false,
    "alpha's guard is never consulted for bravo's component",
  );
  assert.equal(
    await h.count(h.a.mark),
    0,
    "the refused command stored nothing",
  );
});

/**
 * @intent A mutation touching one module's definitions is decided by that module's guard only: each guard is asked about its own tag and never about the other's.
 * @guards A slice's guard is never consulted for a definition it does not own (D12); the effects a guard raises on grant would otherwise leak across modules.
 */
void test("a guard is asked only about the definitions its module owns", async () => {
  const h = harness();
  await h.alpha.run(as(actors.trusted), async (session) => {
    const entity = session.create();
    entity.add(h.a.mark);
    entity.add(h.b.mark);
    return entity.id;
  });
  assert.deepEqual(
    h.spy.filter((entry) => entry.endsWith(":addTag")).sort(),
    ["alpha:addTag", "bravo:addTag"],
    "one addTag consultation per tag, each by its own owner",
  );
});

/**
 * @intent A write touching two modules' definitions needs both modules to grant it: refused when either one refuses, applied when both grant.
 * @guards Both owners must approve (D12): approval by one owner must never carry a write that touches the other's definitions.
 */
void test("a command touching two modules' definitions needs both to grant", async () => {
  const h = harness();
  const write = (actor: string) =>
    h.alpha.run(as(actor), async (session) => {
      const entity = session.create();
      entity.add(h.a.mark);
      entity.add(h.b.mark);
      return entity.id;
    });
  await assert.rejects(write(actors.outsider), forbidden);
  await assert.rejects(write(actors.bravoOnly), forbidden);
  const id = await write(actors.trusted);
  assert.equal(await h.exists(id), true);
});

/**
 * @intent Destroying an entity that carries another module's tag asks that module, not the permissive issuing module: refused for an actor the owner refuses, and the entity survives; allowed for one it grants.
 * @guards Destruct ownership (D12): deleting a module's data must need that module's consent, whoever issued the command.
 */
void test("destruct of an entity carrying another module's tag consults that module", async () => {
  const h = harness();
  const id = await seedBravo(h);
  const destruct = (actor: string) =>
    h.alpha.run(as(actor), async (session) => {
      (await session.load(id)).destruct();
      return id;
    });
  await assert.rejects(destruct(actors.outsider), forbidden);
  assert.deepEqual(h.spy, ["bravo:destruct"], "only the owner was asked");
  assert.equal(await h.exists(id), true, "the entity survived");
  h.spy.length = 0;
  await destruct(actors.trusted);
  assert.deepEqual(h.spy, ["bravo:destruct"]);
  assert.equal(await h.exists(id), false);
});

/**
 * @intent Destroying an entity that carries two modules' tags needs both: an actor one module refuses cannot delete it, and the guards of both were asked in registration order.
 * @guards Destruct needs every owning slice (D12), not the issuer and not just the first owner found.
 */
void test("destruct of an entity carrying two modules' tags needs both", async () => {
  const h = harness();
  const id = await h.alpha.run(as(actors.trusted), async (session) => {
    const entity = session.create();
    entity.add(h.a.mark);
    entity.add(h.b.mark);
    return entity.id;
  });
  h.spy.length = 0;
  await assert.rejects(
    h.alpha.run(as(actors.bravoOnly), async (session) => {
      (await session.load(id)).destruct();
      return id;
    }),
    forbidden,
  );
  assert.deepEqual(h.spy, ["bravo:destruct", "alpha:destruct"]);
  assert.equal(await h.exists(id), true);
});

/**
 * @intent A module with definitions and no guard cannot be written, by its own commands or by another module's, however permissive that other module is.
 * @guards Deny by default (D12): a missing guard grants nothing, and no other module's guard fills the gap.
 */
void test("a module with no guard cannot be written", async () => {
  const h = harness();
  await assert.rejects(
    h.alpha.run(as(actors.trusted), async (session) => {
      const entity = session.create();
      entity.add(h.m.mark);
      return entity.id;
    }),
    forbidden,
  );
  h.spy.length = 0;
  await assert.rejects(
    h.mute.run(as(actors.trusted), async (session) => session.create().id),
    forbidden,
  );
  assert.deepEqual(
    h.spy,
    [],
    "a command issued by a module with no guard asks nobody else",
  );
});

/**
 * @intent Reparenting another module's entity through ChildOf asks the module that owns the entity, not the permissive issuer; the same edge on an entity nobody owns yet is the issuer's call.
 * @guards ChildOf/IsA edges belong to the entity they connect (D12): moving a module's entity under another parent changes who can reach it and what deleting the parent removes.
 */
void test("reparenting another module's entity needs that module", async () => {
  const h = harness();
  const mine = await h.alpha.run(
    as(actors.trusted),
    async (session) => session.create().add(h.a.mark).id,
  );
  const theirs = await seedBravo(h);
  await assert.rejects(
    h.alpha.run(as(actors.outsider), async (session) => {
      (await session.load(theirs)).add(h.engine.registry.childOf, mine);
      return theirs;
    }),
    forbidden,
  );
  assert.deepEqual(h.spy, ["bravo:addEdge"]);
  h.spy.length = 0;
  await h.alpha.run(as(actors.trusted), async (session) => {
    (await session.load(theirs)).add(h.engine.registry.childOf, mine);
    return theirs;
  });
  assert.deepEqual(h.spy, ["bravo:addEdge"]);
});

/**
 * @intent Renaming, archiving, restoring (an archived entity) and detaching the parent of another module's entity each ask the module that owns the entity, not the permissive issuer: refused for the actor the owner refuses, with only the owner consulted, and applied for the actor it grants.
 * @guards Every structural mutation named in D12 reaches the owner: a restore or a removeEdge that fell back to the issuer (an archived entity not seen as carrying its owner's tag) would let a permissive module undo or hide another module's data.
 */
void test("rename, archive, restore and parent removal on another module's entity need that module", async () => {
  const structural: readonly {
    type: string;
    prepare?: "archived" | "parented";
    stage: (
      entity: Awaited<ReturnType<Session["load"]>>,
      h: ReturnType<typeof harness>,
      parent: string,
    ) => void;
  }[] = [
    { type: "rename", stage: (entity) => entity.setName("renamed") },
    { type: "archive", stage: (entity) => entity.archive() },
    {
      type: "restore",
      prepare: "archived",
      stage: (entity) => entity.restore(),
    },
    {
      type: "removeEdge",
      prepare: "parented",
      stage: (entity, h, parent) =>
        entity.remove(h.engine.registry.childOf, parent),
    },
  ];

  for (const { type, prepare, stage } of structural) {
    const h = harness();
    const theirs = await seedBravo(h);
    const parent = await h.alpha.run(
      as(actors.trusted),
      async (session) => session.create().add(h.a.mark).id,
    );
    await h.alpha.run(as(actors.trusted), async (session) => {
      const entity = await session.load(theirs);

      if (prepare === "archived") {
        entity.archive();
      } else if (prepare === "parented") {
        entity.add(h.engine.registry.childOf, parent);
      }

      return theirs;
    });
    h.spy.length = 0;
    const run = (actor: string) =>
      h.alpha.run(as(actor), async (session) => {
        stage(await session.load(theirs), h, parent);
        return theirs;
      });
    await assert.rejects(run(actors.outsider), forbidden, type);
    assert.deepEqual(h.spy, [`bravo:${type}`], `${type}: only the owner asked`);
    h.spy.length = 0;
    await run(actors.trusted);
    assert.deepEqual(h.spy, [`bravo:${type}`], `${type}: granted by the owner`);
  }
});

/**
 * @intent A view under another module's prefix is decided by that module, a view under the issuer's own prefix by the issuer, and a view nobody declared by the issuer.
 * @guards View ownership (D12): a permissive module must not publish into another module's stream view.
 */
void test("a view is decided by the module that declared its prefix", async () => {
  const h = harness();
  const publish = (actor: string, view: string) =>
    h.alpha.run(as(actor), async (session) => {
      const id = session.create().id;
      await session.publishView(view, { by: actor });
      return id;
    });
  await assert.rejects(publish(actors.outsider, "bravo:1"), forbidden);
  assert.equal(
    h.spy.includes("alpha:publishView"),
    false,
    "alpha is not asked about bravo's view",
  );
  h.spy.length = 0;
  await publish(actors.outsider, "alpha:1");
  assert.ok(h.spy.includes("alpha:publishView"));
  h.spy.length = 0;
  await publish(actors.outsider, "elsewhere:1");
  assert.ok(
    h.spy.includes("alpha:publishView"),
    "an undeclared view is the issuer's",
  );
  assert.equal(h.spy.includes("bravo:publishView"), false);
});

/**
 * @intent The issuing module decides `create`, so a create is not granted by another module and is not refused by one that has nothing to do with the command; an entity created and destroyed in one command is likewise the issuer's, never "nobody's, so allowed".
 * @guards create and bare-entity mutations name no owned definition (D12): they must not fall back to "any module's grant" (the old OR) nor to "no owner, allow".
 */
void test("create and a same-command destroy are decided by the issuing module", async () => {
  const h = harness();
  // bravo refuses the outsider outright, yet an alpha command may create and destroy a bare entity for it.
  await h.alpha.run(as(actors.outsider), async (session) => {
    const entity = session.create();
    entity.destruct();
    return entity.id;
  });
  assert.deepEqual(h.spy, ["alpha:create", "alpha:destruct"]);
  // gate grants create and refuses everything else: its own destroy of a bare entity is refused, not waved through.
  h.spy.length = 0;
  await assert.rejects(
    h.gate.run(as(actors.trusted), async (session) => {
      const entity = session.create();
      entity.destruct();
      return entity.id;
    }),
    forbidden,
  );
  assert.deepEqual(h.spy, ["gate:create", "gate:destruct"]);
});

/**
 * @intent A shared component is decided by the owners of the entity it is written on: alpha's entity by alpha without asking bravo, bravo's entity by bravo even when alpha issued it.
 * @guards Shared definitions (D12): a platform component has no single owner, so the entity's owners decide; a permissive module must not set it on another module's entity.
 */
void test("a shared component is decided by the owners of the entity", async () => {
  const h = harness();
  await h.alpha.run(as(actors.outsider), async (session) => {
    const entity = session.create();
    entity.add(h.a.mark);
    entity.set(h.b.stamp, 1);
    return entity.id;
  });
  assert.equal(
    h.spy.some((entry) => entry.startsWith("bravo:")),
    false,
    "bravo is not asked about its shared component on alpha's entity",
  );
  const theirs = await seedBravo(h);
  await assert.rejects(
    h.alpha.run(as(actors.outsider), async (session) => {
      (await session.load(theirs)).set(h.b.stamp, 2);
      return theirs;
    }),
    forbidden,
  );
  assert.deepEqual(h.spy, ["bravo:setComponent"]);
});

/**
 * @intent A module cannot take over another module's component by declaring it shared: only the slice that registered a definition can share it, so the component stays with its owner.
 * @guards Sharing is the owner's act (D12): re-exporting a definition from `required` must not grant co-ownership.
 */
void test("only the registering module can share a definition", async () => {
  const h = harness({ shareForeign: true });
  await assert.rejects(
    h.alpha.run(as(actors.outsider), async (session) => {
      const entity = session.create();
      entity.add(h.a.mark);
      entity.set(h.b.secret, "taken");
      return entity.id;
    }),
    forbidden,
  );
  assert.ok(h.spy.includes("bravo:setComponent"));
  assert.equal(h.spy.includes("alpha:setComponent"), false);
});

/**
 * @intent A definition registered outside every slice (on the registry the engine was given) belongs to nobody and cannot be written, even though a module grants everything.
 * @guards Fail closed (D12): an unowned definition has no guard to approve it, so it is forbidden rather than approved by whichever guard answers true.
 */
void test("a definition no module registered cannot be written", async () => {
  const registry = new Registry();
  const loose = registry.tag("Loose");
  const h = harness({ registry });
  await assert.rejects(
    h.alpha.run(as(actors.trusted), async (session) => {
      const entity = session.create();
      entity.add(loose);
      return entity.id;
    }),
    forbidden,
  );
  assert.equal(h.spy.includes("alpha:addTag"), false);
});

/**
 * @intent Extra guards stay AND-only over ownership: they see every mutation whichever module decided it, and one that throws refuses a write the owner granted.
 * @guards `extraGuards` can restrict but never grant (D12 keeps the H4 contract) across the new per-owner decisions.
 */
void test("extra guards still restrict every owner's decision", async () => {
  const seen: string[] = [];
  const h = harness({
    guards: [
      (_context, mutation) => {
        seen.push(mutation.type);

        if (mutation.type === "addTag" && mutation.tag.name === "Bravo") {
          throw new AccessError("forbidden");
        }
      },
    ],
  });
  await assert.rejects(
    h.alpha.run(as(actors.trusted), async (session) => {
      const entity = session.create();
      entity.add(h.a.mark);
      entity.add(h.b.mark);
      return entity.id;
    }),
    forbidden,
  );
  assert.deepEqual(seen, ["create", "addTag", "addTag"]);
});

/**
 * @intent A command issued by no module (a workspace) that stages a mutation naming nothing owned needs every module that has guards to grant it, and a module without guards does not take part.
 * @guards The unattributed fallback never widens (D12): it must not let one module's grant carry a create, and must not let a guard-less module veto it either.
 */
void test("a workspace create needs every guarded module to grant it", async () => {
  const h = harness();
  const bare = (actor: string) =>
    h.engine.workspace(as(actor)).command(
      {
        name: "ownership.bare",
        permission,
        feature,
        idempotencyKey: randomUUID(),
      },
      async (session) => ({ entityId: session.create().id }),
    );
  await assert.rejects(bare(actors.outsider), forbidden);
  await assert.rejects(bare(actors.bravoOnly), forbidden);
  h.spy.length = 0;
  const result = await bare(actors.trusted);
  assert.equal(await h.exists(result.entityId), true);
  assert.deepEqual(h.spy.sort(), [
    "alpha:create",
    "bravo:create",
    "gate:create",
  ]);
});

/**
 * @intent A permissive slice's own create stands without any other module's say-so, while its write to another module's component still goes to that module: the command is attributed to the slice that issued it.
 * @guards Issuer wiring (D12): `ctx.command` carries the issuing slice, so a create naming nothing owned is decided by the issuer and every later write by its owner.
 */
void test("a permissive slice's commands are attributed to it", async () => {
  const spy: Spy = [];
  const h = harness({
    extra: [permissiveSlice(spy) as EcsSlice<unknown, unknown>],
  });
  const permissive = h.engine.slice<Runner>("permissive");
  const o = h.engine.definitions<PermissiveDefinitions>("permissive");
  assert.ok(permissive);
  // bravo refuses the outsider, so the create would be refused if bravo (or anyone else) decided it.
  await permissive.run(as(actors.outsider), async (session) => {
    const entity = session.create();
    entity.add(o.mark);
    return entity.id;
  });
  await assert.rejects(
    permissive.run(as(actors.outsider), async (session) => {
      const entity = session.create();
      entity.add(o.mark);
      entity.set(h.b.secret, "taken");
      return entity.id;
    }),
    forbidden,
  );
  assert.equal(spy.includes("permissive:setComponent"), false);
  assert.ok(h.spy.includes("bravo:setComponent"));
  assert.equal(h.spy.includes("bravo:create"), false);
});

/**
 * @intent A named create (find-or-create by path) is decided by the issuing module only: each created segment asks the issuer for `create` and, under a parent, for its ChildOf `addEdge` (the new entity owns nothing yet, so the issuer decides that too), another module's guard is never asked, an actor the issuer refuses is refused, and a segment that already exists is reused without asking anyone.
 * @guards D12 for the named-create path moved into the core in step 4b: `createNamed` must guard as the issuer (create by the issuer) and must not re-guard what storage found.
 */
void test("a named create is decided by the issuing module and an existing segment is not re-guarded", async () => {
  const h = harness();
  const created = (actor: string) =>
    h.alpha.run(as(actor), async (session) => {
      const made = await session.create({ path: "zone::leaf" });
      return made.id;
    });

  const first = await created(actors.outsider);
  assert.deepEqual(
    h.spy,
    ["alpha:create", "alpha:create", "alpha:addEdge"],
    "two segments created: the root, then the leaf under it",
  );
  h.spy.length = 0;
  assert.equal(await created(actors.outsider), first, "the path is reused");
  assert.deepEqual(h.spy, [], "an existing segment asks nobody");
  await assert.rejects(
    h.alpha.run(as(actors.bravoOnly), async (session) => {
      const made = await session.create({ path: "other::leaf" });
      return made.id;
    }),
    forbidden,
  );
  const consulted: readonly string[] = h.spy;
  assert.equal(
    consulted.some((entry) => entry.startsWith("bravo:")),
    false,
    "no other module is asked",
  );
});

/**
 * @intent A slice whose guard grants everything cannot rename, archive, restore, reparent, detach the parent of, or add an IsA edge on another module's entity: each is decided by the module that owns the entity (and for IsA, also the target's owners; the permissive issuer's own guard is never asked), refused for the actor the owner refuses, and applied for the actor they grant.
 * @guards D12 for every structural mutation and IsA target ownership: guards decide by the entity's (and IsA target's) owners, never the permissive issuer.
 */
void test("a permissive slice's structural writes on another module's entity need that module", async () => {
  const cases: readonly {
    name: string;
    type: string;
    prepare?: "archived" | "parented";
    apply: (
      entity: SessionEntity,
      parent: SessionEntity,
      h: ReturnType<typeof harness>,
    ) => void;
  }[] = [
    {
      name: "rename",
      type: "rename",
      apply: (entity) => void entity.setName("renamed"),
    },
    {
      name: "archive",
      type: "archive",
      apply: (entity) => void entity.archive(),
    },
    {
      name: "restore",
      type: "restore",
      prepare: "archived",
      apply: (entity) => void entity.restore(),
    },
    {
      name: "reparent",
      type: "addEdge",
      apply: (entity, parent, h) =>
        void entity.add(h.engine.registry.childOf, parent),
    },
    {
      name: "detach",
      type: "removeEdge",
      prepare: "parented",
      apply: (entity, parent, h) =>
        void entity.remove(h.engine.registry.childOf, parent),
    },
    {
      name: "IsA",
      type: "addEdge",
      apply: (entity, parent, h) =>
        void entity.add(h.engine.registry.isA, parent),
    },
  ];

  for (const { name, type, prepare, apply } of cases) {
    const permissiveSpy: Spy = [];
    const h = harness({
      extra: [permissiveSlice(permissiveSpy) as EcsSlice<unknown, unknown>],
    });
    const permissive = h.engine.slice<Runner>("permissive");
    assert.ok(permissive);
    const theirs = await seedBravo(h);
    const parent = await h.alpha.run(
      as(actors.trusted),
      async (session) => session.create().add(h.a.mark).id,
    );
    await h.alpha.run(as(actors.trusted), async (session) => {
      const entity = await session.load(theirs);

      if (prepare === "archived") {
        entity.archive();
      } else if (prepare === "parented") {
        entity.add(h.engine.registry.childOf, parent);
      }

      return theirs;
    });
    h.spy.length = 0;
    const run = (actor: string) =>
      permissive.run(as(actor), async (session) => {
        apply(await session.load(theirs), await session.load(parent), h);
        return theirs;
      });
    const expectedGranted =
      name === "IsA" ? [`bravo:${type}`, `alpha:${type}`] : [`bravo:${type}`];
    await assert.rejects(run(actors.outsider), forbidden, name);
    assert.deepEqual(h.spy, [`bravo:${type}`], `${name}: only the owner asked`);
    assert.deepEqual(permissiveSpy, [], `${name}: the issuer is never asked`);
    h.spy.length = 0;
    await run(actors.trusted);
    assert.deepEqual(h.spy, expectedGranted, `${name}: granted by the owner`);
    assert.deepEqual(
      permissiveSpy,
      [],
      `${name}: the issuer is still not asked`,
    );
  }
});

/**
 * @intent `composeSliceGuards` called directly fails closed: with no ownership given, a definition write is forbidden even by a slice that grants everything, while a create is the slices' to grant.
 * @guards The exported composition's default (D12): forgetting to pass ownership must not turn into approve-all.
 */
void test("composeSliceGuards forbids definition writes it was given no owner for", async () => {
  const registry = new Registry();
  const tag = registry.tag("Orphan");
  const guard = composeSliceGuards([
    { name: "everything", guards: [() => true] },
  ]);
  const tx = {} as never;
  await guard(as(actors.trusted), { type: "create", entity: randomUUID() }, tx);
  await assert.rejects(
    async () =>
      guard(
        as(actors.trusted),
        { type: "addTag", entity: randomUUID(), tag },
        tx,
      ),
    forbidden,
  );
});

/**
 * @intent Declaring a view prefix that is malformed (not a name ending in a colon), or one another module already declared, fails when the engine seals; distinct prefixes seal fine.
 * @guards View ownership must be unambiguous (D12): a prefix claimed twice would give a view two owners.
 */
void test("view prefixes must be well formed and disjoint", () => {
  const claiming = (name: string, view: string) =>
    defineSlice({ name, views: [view], definitions: () => ({}) });
  const seal = (...slices: EcsSlice<unknown, unknown>[]) =>
    createEcsEngine({ storage: memoryStorage(), modules: slices }).seal();
  assert.throws(
    () => seal(claiming("one", "docs") as EcsSlice<unknown, unknown>),
    (error: unknown) =>
      error instanceof InvariantError &&
      /invalid view prefix/.test(error.message),
  );
  assert.throws(
    () =>
      seal(
        claiming("one", "a:") as EcsSlice<unknown, unknown>,
        claiming("two", "a:") as EcsSlice<unknown, unknown>,
      ),
    (error: unknown) =>
      error instanceof InvariantError && /overlaps/.test(error.message),
  );
  assert.doesNotThrow(() =>
    seal(
      claiming("one", "a:") as EcsSlice<unknown, unknown>,
      claiming("two", "b:") as EcsSlice<unknown, unknown>,
    ),
  );
});

/** A vault that holds `folder` (tagged `Vault`, so a protected parent) and a permissive module beside it, with the spy cleared. */
async function vaultWorld(options: { protectForeign?: boolean } = {}) {
  const spy: Spy = [];
  const h = harness({
    extra: [vaultSlice(spy), permissiveSlice(spy)],
    ...options,
  });
  const vault = h.engine.slice<Runner>("vault");
  const permissive = h.engine.slice<Runner>("permissive");
  const v = h.engine.definitions<VaultDefinitions>("vault");
  assert.ok(vault && permissive);
  const folder = await vault.run(as(actors.trusted), async (session) => {
    const made = await session.create({ path: "folder" });
    made.add(v.mark);
    return made.id;
  });
  const child = await vault.run(as(actors.trusted), async (session) => {
    const made = await session.create({ path: "folder::child" });
    return made.id;
  });
  spy.length = 0;
  return { h, spy, vault, permissive, v, folder, child };
}

/**
 * @intent A slice with a permissive guard cannot put a child under a protected parent: a path create under it, a ChildOf edge onto it, and a ChildOf edge off it are forbidden for every actor, and neither the owner's guard nor the permissive guard is asked, because the issuer is not the owner.
 * @guards D12 protected parents (D-66): the owner of a container, not whoever issues the command, decides what lives under it; without it a bare entity can be squatted on any path below the container, and a ChildOf edge, decided by the child's owners only, would let the child's issuer approve it.
 */
void test("a permissive slice cannot attach or detach children of a protected parent", async () => {
  const { h, spy, permissive, folder, child } = await vaultWorld();
  const attempts: Record<string, (session: Session) => Promise<string>> = {
    "a path under the parent": async (session) =>
      (await session.create({ path: "folder::squat" })).id,
    "a bare entity moved under the parent": async (session) => {
      const entity = session.create();
      entity.add(h.engine.registry.childOf, await session.load(folder));
      return entity.id;
    },
    "a child detached from the parent": async (session) => {
      const entity = await session.load(child);
      entity.remove(h.engine.registry.childOf, await session.load(folder));
      return entity.id;
    },
    "a child moved to another parent": async (session) => {
      const entity = await session.load(child);
      const elsewhere = session.create();
      entity.add(h.engine.registry.childOf, elsewhere);
      return entity.id;
    },
  };

  for (const [what, attempt] of Object.entries(attempts)) {
    for (const actor of [actors.trusted, actors.outsider]) {
      await assert.rejects(permissive.run(as(actor), attempt), forbidden, what);
    }
  }

  assert.equal(
    spy.some((entry) => entry.startsWith("vault:")),
    false,
    "the owner's guard is not asked about an issuer that is not the owner",
  );
  assert.equal(
    spy.includes("permissive:addEdge") || spy.includes("permissive:removeEdge"),
    false,
    "the permissive guard does not approve an edge it does not own",
  );
  const found = await permissive.run(as(actors.trusted), async (session) => {
    const container = await session.lookup("folder");
    assert.deepEqual(await container?.children(), [child]);
    return container?.id ?? "";
  });
  assert.equal(found, folder);
});

/**
 * @intent The owner of a protected parent decides, and only the owner's own commands reach it: the owner's command attaches a child for an actor its guard grants and is forbidden for one it refuses, while a command issued by no slice (a workspace) cannot attach one at all.
 * @guards D12 protected parents (D-66): the owner's guard still has the last word on its container (a refused actor is refused even when the owner issued), and the fallback for an unattributed command must not become a way around the rule.
 */
void test("only the owner's commands attach children to a protected parent, and its guard decides", async () => {
  const { h, spy, vault, v, folder } = await vaultWorld();
  const made = await vault.run(as(actors.trusted), async (session) => {
    const entity = await session.create({ path: "folder::fresh" });
    assert.equal(entity.name, "fresh");
    return entity.id;
  });
  assert.deepEqual(spy, ["vault:create", "vault:addEdge"]);
  await assert.rejects(
    vault.run(as(actors.outsider), async (session) => {
      const entity = await session.create({ path: "folder::refused" });
      return entity.id;
    }),
    forbidden,
  );
  // An entity the vault owns itself, so that its owners are the vault alone: whether a workspace may attach it is then
  // decided by the rule for protected parents and not by the guard-less fallback (the `gate` slice refuses any edge).
  const loose = await vault.run(as(actors.trusted), async (session) => {
    const entity = session.create();
    entity.add(v.mark);
    return entity.id;
  });
  await assert.rejects(
    h.engine.workspace(as(actors.trusted)).command(
      {
        name: "ownership.workspace-child",
        permission,
        feature,
        idempotencyKey: randomUUID(),
      },
      async (session) => {
        const entity = await session.load(loose);
        entity.add(h.engine.registry.childOf, await session.load(folder));
        return { entityId: entity.id };
      },
    ),
    forbidden,
  );
  assert.equal(
    await vault.run(as(actors.trusted), async (session) => {
      const entity = await session.load(loose);
      entity.add(h.engine.registry.childOf, await session.load(folder));
      return entity.id;
    }),
    loose,
    "the owner's own command attaches the same entity",
  );
  assert.equal(await h.exists(made), true);
});

/**
 * @intent Moving another module's entity under a protected parent needs both the owner of the parent and the owners of the entity: the vault's command is forbidden when the entity's own module refuses the actor, and granted when it does not.
 * @guards D12 protected parents (D-66): the new rule adds the parent's owner to the deciders and must not replace the child's owners, or the container's owner could adopt entities of modules that never agreed.
 */
void test("moving another module's entity under a protected parent still needs that module", async () => {
  const { h, vault, folder } = await vaultWorld();
  const mine = await h.alpha.run(
    as(actors.trusted),
    async (session) => session.create().add(h.a.mark).id,
  );
  const move = (actor: string) =>
    vault.run(as(actor), async (session) => {
      const entity = await session.load(mine);
      entity.add(h.engine.registry.childOf, await session.load(folder));
      return entity.id;
    });
  // Alpha refuses `bravoOnly`; the vault grants it.
  await assert.rejects(move(actors.bravoOnly), forbidden);
  assert.equal(await move(actors.trusted), mine);
});

/**
 * @intent The protection is opt-in and the owner's alone: a parent that carries only a tag nobody marked still takes a child from any slice that grants it, and a slice that marks a tag another slice registered changes nothing for it.
 * @guards D12 (D-66): an automatic rule would make a container module's guard (which grants only its own edges) refuse every child line; marking has to be the owner's declaration, as `shareDefinition` is.
 */
void test("an unmarked parent is unchanged and only the registering slice can mark a tag", async () => {
  const unmarked = harness({ extra: [permissiveSlice([])] });
  const permissive = unmarked.engine.slice<Runner>("permissive");
  assert.ok(permissive);
  const parent = await seedBravo(unmarked);
  const adopted = await permissive.run(as(actors.trusted), async (session) => {
    const entity = session.create();
    entity.add(unmarked.engine.registry.childOf, await session.load(parent));
    return entity.id;
  });
  assert.equal(await unmarked.exists(adopted), true);

  const foreign = harness({
    extra: [permissiveSlice([])],
    protectForeign: true,
  });
  const attached = foreign.engine.slice<Runner>("permissive");
  assert.ok(attached);
  const bravoParent = await seedBravo(foreign);
  const taken = await attached.run(as(actors.trusted), async (session) => {
    const entity = session.create();
    entity.add(
      foreign.engine.registry.childOf,
      await session.load(bravoParent),
    );
    return entity.id;
  });
  assert.equal(await foreign.exists(taken), true);
});

/**
 * @intent A protected tag must be a tag the marking slice owns: marking a component fails when the engine seals, and so does marking a tag the same slice shares.
 * @guards D12 (D-66): a container with no single owner has nobody who could decide its children, so the declaration is rejected rather than silently granting or silently refusing.
 */
void test("protectChildren rejects a component and a shared tag", () => {
  const seal = (slice: EcsSlice<unknown, unknown>) =>
    createEcsEngine({ storage: memoryStorage(), modules: [slice] }).seal();
  const meaning = { description: "d", secondUse: "s" };
  assert.throws(
    () =>
      seal(
        defineSlice({
          name: "bad-component",
          definitions: (registry: Registry) => ({
            mark: protectChildren(
              registry.component("Stamp", z.number(), meaning) as never,
            ),
          }),
        }) as EcsSlice<unknown, unknown>,
      ),
    (error: unknown) =>
      error instanceof InvariantError &&
      /protects the children/.test(error.message),
  );
  assert.throws(
    () =>
      seal(
        defineSlice({
          name: "bad-shared",
          definitions: (registry: Registry) => ({
            mark: protectChildren(shareDefinition(registry.tag("Common"))),
          }),
        }) as EcsSlice<unknown, unknown>,
      ),
    (error: unknown) =>
      error instanceof InvariantError &&
      /protects the children/.test(error.message),
  );
});
