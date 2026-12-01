import type { z } from "zod";
import { frameworkComponent } from "./framework-registration";
import { sliceScope } from "./slice-scope";
import { childOfName, isAName } from "./definition";
import type { Definition, Tag, Relationship, Component } from "./definition";
import type { VocabularyCatalog } from "./vocabulary";
import { InvariantError } from "./errors";

export type { Definition, Tag, Relationship, Component } from "./definition";
export { assertValue } from "./value";

/** A module with a stable scope and synchronous registration. */
export type EcsModule<T> = Readonly<{
  name: string;
  register(registry: Registry): T;
}>;

type ModuleInstallation =
  | { module: EcsModule<unknown>; status: "installing" }
  | { module: EcsModule<unknown>; status: "installed"; identity: unknown };

const registrationMethods = new Set<PropertyKey>([
  "onDestroy",
  "import",
  "tag",
  "relationship",
  "component",
  "freeze",
  "assert",
  "setInheritance",
]);

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    ((typeof value === "object" && value !== null) ||
      typeof value === "function") &&
    "then" in value &&
    typeof value.then === "function"
  );
}

/** Registration metadata is review evidence, not an automated linguistic proof. */
export class Registry {
  #definitions = new Set<Definition>();
  #names = new Set<string>();
  #inheritable = new Set<Definition>();
  #destructors = new Map<Component, (value: unknown) => void>();
  #frameworkComponents = new Map<string, Component>();
  #policyLocked = false;
  #modules = new Map<string, ModuleInstallation>();
  #scope = "";
  #slice: string | undefined;
  #registeredBy = new Map<Definition, string>();
  #frozen = false;
  readonly isA = this.#register<Relationship>({
    kind: "relationship",
    name: isAName,
  });
  readonly childOf = this.#register<Relationship>({
    kind: "relationship",
    name: childOfName,
  });
  readonly #catalog?: VocabularyCatalog;

  constructor(catalog?: VocabularyCatalog) {
    this.#catalog = catalog;

    if (catalog) {
      if (!Number.isSafeInteger(catalog.version) || catalog.version < 1) {
        throw new InvariantError("invalid vocabulary catalogue version");
      }

      for (const [name, entry] of Object.entries(catalog.components)) {
        const [first, second] = entry.contexts;

        if (
          !/^[A-Z][A-Za-z0-9]*$/.test(name) ||
          !entry.description.trim() ||
          !entry.units.trim() ||
          !first.trim() ||
          !second.trim() ||
          first.trim() === second.trim()
        ) {
          throw new InvariantError("invalid approved component metadata");
        }
      }

      this.#policyLocked = true;
    }
  }

  #moduleProxy(name: string, isOpen: () => boolean): Registry {
    return new Proxy(Object.create(Registry.prototype) as Registry, {
      get: (_, key) => {
        if (!isOpen()) {
          throw new InvariantError("module registration expired");
        }

        if (key === "childOf" || key === "isA") {
          return this[key];
        }

        if (!registrationMethods.has(key)) {
          return undefined;
        }

        const member = Reflect.get(this, key) as (
          ...args: unknown[]
        ) => unknown;

        return (...args: unknown[]) => {
          if (!isOpen() || this.#scope !== name) {
            throw new InvariantError("module registration expired");
          }

          return Reflect.apply(member, this, args);
        };
      },
    });
  }

  /**
   * Install a module once and resolve its identity on subsequent imports.
   * Imports close at freeze (ecs.md "Memory and cache rules"): the registry is
   * rebuilt from the installed modules at startup, never mutated afterwards.
   */
  import<T>(module: EcsModule<T>): T {
    if (this.#frozen) {
      throw new InvariantError("registry frozen");
    }

    const { name } = module;
    const installation = this.#modules.get(name);

    if (installation) {
      if (installation.module !== module) {
        throw new InvariantError("duplicate module name");
      }

      if (installation.status === "installing") {
        throw new InvariantError("cyclic module import");
      }

      return installation.identity as T;
    }

    if (!/^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)*$/.test(name)) {
      throw new InvariantError("invalid module name");
    }

    const snapshot = {
      definitions: new Set(this.#definitions),
      destructors: new Map(this.#destructors),
      inheritable: new Set(this.#inheritable),
      frameworkComponents: new Map(this.#frameworkComponents),
      names: new Set(this.#names),
      modules: new Map(this.#modules),
      scope: this.#scope,
    };
    this.#scope = name;
    this.#modules.set(name, { module, status: "installing" });
    let open = true;
    const registration = this.#moduleProxy(name, () => open);

    try {
      const identity = module.register(registration);

      if (isThenable(identity)) {
        void Promise.resolve(identity).catch(() => {});
        throw new InvariantError("module registration must be synchronous");
      }

      this.#modules.set(name, { module, status: "installed", identity });
      return identity;
    } catch (error) {
      this.#definitions = snapshot.definitions;
      this.#destructors = snapshot.destructors;
      this.#inheritable = snapshot.inheritable;
      this.#frameworkComponents = snapshot.frameworkComponents;
      this.#names = snapshot.names;
      this.#modules = snapshot.modules;
      throw error;
    } finally {
      open = false;
      this.#scope = snapshot.scope;
    }
  }
  /** Reject registering a system, observer or pipeline once frozen. */
  assertOpen(): void {
    if (this.#frozen) {
      throw new InvariantError("registry frozen");
    }
  }
  /**
   * Register a unique definition before the registry is frozen.
   * @param definition - Definition to register.
   * @returns The frozen registered definition.
   */
  #register<T extends Definition>(definition: T): T {
    if (this.#frozen) {
      throw new InvariantError("registry frozen");
    }

    const name = this.#scope
      ? `${this.#scope}.${definition.name}`
      : definition.name;

    if (!/^[A-Z][A-Za-z0-9]*$/.test(definition.name) || this.#names.has(name)) {
      throw new InvariantError("invalid or duplicate name");
    }

    Object.assign(definition, { name });
    Object.freeze(definition);
    this.#names.add(name);
    this.#definitions.add(definition);

    if (this.#slice !== undefined) {
      this.#registeredBy.set(definition, this.#slice);
    }

    return definition;
  }
  /**
   * Register a classification tag.
   * @param name - Unique tag name.
   * @returns The registered tag.
   */
  tag(name: string): Tag {
    return this.#register({ kind: "tag", name });
  }
  /**
   * Register an entity relationship.
   * @param name - Unique relationship name.
   * @returns The registered relationship.
   */
  relationship(name: string): Relationship {
    if (!this.#scope && name === childOfName) {
      return this.childOf;
    }

    if (!this.#scope && name === isAName) {
      return this.isA;
    }

    return this.#register({ kind: "relationship", name });
  }
  /**
   * Register a reviewed reusable value component.
   * @param name - Unique component name.
   * @param schema - Schema used to validate values.
   * @param meaning - Description and evidence of a second use. `units` and
   * `contexts` are only checked against an approved catalogue; without one
   * they are not validated or stored.
   * @returns The registered component.
   */
  component<T>(
    name: string,
    schema: z.ZodType<T>,
    meaning: {
      description: string;
      secondUse: string;
      units?: string;
      contexts?: readonly [string, string];
    },
  ): Component<T> {
    if (
      !/^[A-Z][A-Za-z0-9]*$/.test(name) ||
      !meaning.description.trim() ||
      !meaning.secondUse.trim()
    ) {
      throw new InvariantError(
        "component requires a PascalCase noun and reuse evidence",
      );
    }

    if (this.#catalog) {
      const entry = this.#catalog.components[name];

      if (
        !entry ||
        entry.schema !== schema ||
        meaning.description !== entry.description ||
        meaning.units !== entry.units ||
        meaning.contexts?.[0] !== entry.contexts[0] ||
        meaning.contexts[1] !== entry.contexts[1] ||
        meaning.secondUse !== entry.contexts[1]
      ) {
        throw new InvariantError(
          `component does not match approved vocabulary version ${this.#catalog.version}`,
        );
      }
    }

    return this.#register({ kind: "component", name, schema });
  }
  /** Register a synchronous hook for the removal of an owned component value. */
  onDestroy<T>(component: Component<T>, hook: (value: T) => void): void {
    if (!this.#definitions.has(component) || component.kind !== "component") {
      throw new InvariantError("unregistered or wrong kind");
    }

    if (this.#frozen || this.#destructors.has(component)) {
      throw new InvariantError(
        "component destructor registration closed or duplicate",
      );
    }

    this.#destructors.set(component, (value) => {
      const result = hook(structuredClone(component.schema.parse(value)));

      if (isThenable(result)) {
        void Promise.resolve(result).catch(() => {});
        throw new InvariantError("component destructor must be synchronous");
      }
    });
  }

  destructor(component: Component) {
    return this.#destructors.get(component);
  }

  destructors(): Iterable<readonly [Component, (value: unknown) => void]> {
    return this.#destructors.entries();
  }

  /** Register generic framework components without claiming SaaS vocabulary review. */
  [frameworkComponent]<T>(name: string, schema: z.ZodType<T>): Component<T> {
    if (this.#policyLocked) {
      throw new InvariantError(
        "framework components unavailable to policy registry",
      );
    }

    const key = this.#scope ? `${this.#scope}.${name}` : name;
    const existing = this.#frameworkComponents.get(key);

    if (existing) {
      if (existing.schema !== schema) {
        throw new InvariantError("component schema conflict");
      }

      return existing as Component<T>;
    }

    const component = this.#register<Component<T>>({
      kind: "component",
      name,
      schema,
    });
    this.#frameworkComponents.set(key, component);
    return component;
  }

  /**
   * Run one slice's `definitions` so every definition it registers is remembered as the slice's own and only
   * that slice may change its inheritance. Held by `composeSlices` alone: no slice can reach this symbol.
   */
  [sliceScope]<T>(slice: string, work: () => T): T {
    if (this.#slice !== undefined) {
      throw new InvariantError("slice registration cannot nest");
    }

    this.#slice = slice;

    try {
      return work();
    } finally {
      this.#slice = undefined;
    }
  }

  /** Prevent generic registration from being mixed into a policy registry. */
  lockPolicyVocabulary(): void {
    if (this.#frameworkComponents.size) {
      throw new InvariantError(
        "unreviewed framework components in policy registry",
      );
    }

    this.#policyLocked = true;
  }

  /**
   * Set a component or tag's explicit inheritance behavior before freezing. While a slice registers, only the slice
   * that registered the definition may: a definition another slice owns (or one registered outside every slice) is
   * refused, so a slice cannot make a neighbour's data inheritable through IsA. The composition root, outside any
   * slice's `definitions`, may set any definition before freeze.
   */
  setInheritance(
    definition: Tag | Component,
    behavior: "inherit" | "dont_inherit",
  ): void {
    if (
      this.#frozen ||
      !this.#definitions.has(definition) ||
      (definition.kind !== "tag" && definition.kind !== "component")
    ) {
      throw new InvariantError("invalid inheritance definition");
    }

    if (
      this.#slice !== undefined &&
      this.#registeredBy.get(definition) !== this.#slice
    ) {
      throw new InvariantError(
        `slice ${this.#slice} cannot change the inheritance of a definition it did not register`,
      );
    }

    if (behavior === "inherit") {
      this.#inheritable.add(definition);
    } else if (behavior === "dont_inherit") {
      this.#inheritable.delete(definition);
    } else {
      throw new InvariantError("invalid inheritance behavior");
    }
  }

  /** Return the registry's definition order for direct type inspection. */
  definitionsInOrder(): readonly Definition[] {
    return [...this.#definitions];
  }

  /** Whether a registered definition is explicitly inherited. */
  isInheritable(definition: Definition): boolean {
    return this.#inheritable.has(definition);
  }

  /**
   * Prevent further registrations.
   */
  freeze(): void {
    if (this.#scope) {
      throw new InvariantError("module installation in progress");
    }

    if (this.#frozen) {
      return;
    }

    // Object.freeze does not cover #private fields; #frozen gates registration.
    this.#frozen = true;
    Object.freeze(this);
  }
  /**
   * Require the original registered definition and expected kind.
   * @param definition - Definition to check.
   * @param kind - Required definition kind.
   */
  assert(definition: Definition, kind: Definition["kind"]): void {
    if (
      !this.#frozen ||
      !this.#definitions.has(definition) ||
      definition.kind !== kind
    ) {
      throw new InvariantError("unregistered or wrong kind");
    }
  }
}
