import assert from "node:assert/strict";
import { ESLint } from "eslint";

// eslint.lintText requires watch-program mode under CI=true so @typescript-eslint parses in-memory snippets instead of on-disk files.
process.env.TSESTREE_SINGLE_RUN = "false";

const eslint = new ESLint();
const filePath = "src/security/data.ts";
const rule = "architecture/ecs-vocabulary";
const setup = `
  import { z } from "zod";
  import type { Registry } from "../ecs/registry";
  import type { Entity } from "../ecs/transaction";
  import type { Definition, Tag } from "../ecs/definition";
  import type { Pair } from "../ecs/query";
  import { entityIdSchema as identity } from "../contracts/context";
  import { externalId } from "../ecs/value";
  declare const registry: Registry;
  declare const source: Entity;
  declare const target: Entity;
  declare const maybeSource: Entity | undefined;
  declare const maybeRegistry: Registry | undefined;
  declare const anyDefinition: Definition;
  declare const aPair: Pair;
  declare const tagOrComponent: Tag | typeof component;
  const tag = registry.tag("Subject");
  const relationship = registry.relationship("AssignedTo");
  const component = registry.component("Quota", z.number(), { description: "Numeric limit", secondUse: "Rate limiting" });
  const lookalike = { component(...args: unknown[]) { return args.length; } };
  const validCompound = "OrderTotal";
`;
/**
 * @intent The ecs-vocabulary rule accepts PascalCase component and tag names with a description and secondUse, reference-free value schemas, and reference-free set payloads, and rejects bad names, missing meaning, payload or kind misuse, empty marker components, and UUID/foreign-key/owner style reference fields and values.
 * @guards Vocabulary governance at lint time: components must be named, justified and reused, markers must be tags, and entity references must travel through relationships rather than data.
 */
const cases = [
  [
    "registry.component(validCompound, z.number(), { description: 'Total amount', secondUse: 'Billing summary' });",
    null,
  ],
  [
    "registry.component('DueDate', z.string(), { description: 'Due date', secondUse: 'Payment schedule' });",
    null,
  ],
  [
    "registry.component('dueDate', z.string(), { description: 'Due date', secondUse: 'Payment schedule' });",
    "componentName",
  ],
  [
    "registry.component('order_total', z.number(), { description: 'Total amount', secondUse: 'Billing summary' });",
    "componentName",
  ],
  ["registry.tag('order_total');", "definitionName"],
  [
    "registry.component('Quota', z.number(), { description: ' ', secondUse: 'Rate limiting' });",
    "meaning",
  ],
  ["registry.tag('Subject', z.boolean());", "payload"],
  [
    "registry.component('Subject', z.object({}), { description: 'Marker', secondUse: 'Another marker' });",
    "empty",
  ],
  [
    "registry.component('Quota', z.object({ nested: z.array(z.object({ customerId: z.string() })) }), { description: 'Total', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.array(identity), { description: 'Total', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.array(z.string().uuid()), { description: 'Total', secondUse: 'Summary' });",
    "reference",
  ],
  ["void source.add(tag, target);", "payload"],
  ["void source.add(relationship);", "kind"],
  ["void source.add(component, target);", "kind"],
  ["void source.add(relationship, component);", "endpoint"],
  ["void source.add(relationship, 'raw-id');", "endpoint"],
  ["void source.set(component, tag, 7);", "endpoint"],
  [
    "void source.set(component, { nested: [{ isSubject: true }] });",
    "reference",
  ],
  ["void source.add(tag);", null],
  ["void source.add(relationship, target);", null],
  ["void source.set(component, target, 7);", null],
  [
    "registry.component('Quota', z.object({ nested: z.array(z.object({ quantity: z.number(), invalid: z.boolean() })) }), { description: 'Total', secondUse: 'Summary' });",
    null,
  ],
  ["lookalike.component('order_total', {});", null],
  ["void maybeSource?.add(tag, target);", "payload"],
  ["void maybeSource?.add(relationship);", "kind"],
  ["maybeRegistry?.tag('order_total');", "definitionName"],
  ["void source.add(tagOrComponent, target);", null],
  ["void source.add(anyDefinition);", null],
  ["void source.add(anyDefinition, target);", null],
  ["void source.add(aPair);", null],
  ["void maybeSource?.add(tag);", null],
  ["registry.component('Quota', z.number());", "meaning"],
  [
    "registry.component('Quota', z.number(), { secondUse: 'Rate limiting' });",
    "meaning",
  ],
  [
    "registry.component('Quota', z.number(), { description: 'Numeric limit' });",
    "meaning",
  ],
  [
    "registry.component('Quota', z.number(), { description: 'Numeric limit', secondUse: '' });",
    "meaning",
  ],
  [
    "registry.component('Quota', z.number(), { description: 'Numeric limit', ...{ secondUse: 'x' } });",
    null,
  ],
  [
    "registry.component('Subject', z.object({}).strict(), { description: 'Marker', secondUse: 'Another marker' });",
    "empty",
  ],
  [
    "registry.component('Subject', z.void(), { description: 'Marker', secondUse: 'Another marker' });",
    "empty",
  ],
  [
    "registry.component('Subject', z.boolean(), { description: 'Marker', secondUse: 'Another marker' });",
    "empty",
  ],
  [
    "registry.component('Subject', z.literal(true), { description: 'Marker', secondUse: 'Another marker' });",
    "empty",
  ],
  [
    "registry.component('Quota', z.literal('usd'), { description: 'Unit', secondUse: 'Summary' });",
    null,
  ],
  [
    "registry.component('Quota', z.object({ a: z.number() }).strict(), { description: 'Limit', secondUse: 'Summary' });",
    null,
  ],
  ["void source.set(component, {});", "empty"],
  ["void source.set(component, { meta: {} });", null],
  ["void source.set(component, { quantity: 1 });", null],
  [
    "registry.component('Quota', z.object({ isActive: z.boolean(), isPrimary: z.boolean() }), { description: 'Flags', secondUse: 'Summary' });",
    null,
  ],
  [
    "registry.component('Quota', z.object({ isSubject: z.boolean() }), { description: 'Flags', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.object({ is_subject: z.literal(true) }), { description: 'Flags', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.object({ isCount: z.number() }), { description: 'Count', secondUse: 'Summary' });",
    null,
  ],
  ["void source.set(component, { isActive: true });", null],
  ["void source.set(component, { isSubject: true });", "reference"],
  [
    "registry.component('Quota', z.object({ foreignKey: z.string() }), { description: 'Limit', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.object({ customer_fk: z.string() }), { description: 'Limit', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.object({ fk: z.string() }), { description: 'Limit', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.object({ owner: z.string() }), { description: 'Limit', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.object({ ownership: z.string() }), { description: 'Limit', secondUse: 'Summary' });",
    null,
  ],
  [
    "registry.component('Quota', z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i), { description: 'Limit', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('Quota', z.string().regex(/^[A-Z]{3}$/), { description: 'Code', secondUse: 'Summary' });",
    null,
  ],
  [
    "registry.component('Quota', z.uuid(), { description: 'Limit', secondUse: 'Summary' });",
    "reference",
  ],
  [
    "registry.component('StripeLink', z.object({ stripeCustomerId: externalId(), refId: externalId(z.string().uuid()).optional() }), { description: 'External reference', secondUse: 'Sync' });",
    null,
  ],
  [
    "registry.component('ProfileFlags', z.object({ isBillable: z.boolean(), isRecurring: z.boolean() }), { description: 'Flags', secondUse: 'Schedule flags' });",
    null,
  ],
];

for (const [code, expected] of cases) {
  const [result] = await eslint.lintText(`${setup}\n${code}`, { filePath });
  assert.ok(result);
  const messages = result.messages.filter((message) => message.ruleId === rule);
  assert.deepEqual(
    messages.map((message) => message.messageId),
    expected ? [expected] : [],
    code,
  );
}
/**
 * @intent Untyped TypeScript reports an untyped diagnostic and untyped JavaScript stays silent.
 * @guards Silent disablement: when type information is missing in a .ts file the rule must say so rather than pass everything.
 */
for (const [targetPath, code, expected] of [
  ["scripts/untyped.ts", "export const x = 1;", ["untyped"]],
  ["scripts/untyped.mjs", "export const x = 1;", []],
]) {
  const [result] = await eslint.lintText(code, { filePath: targetPath });
  assert.ok(result);
  assert.deepEqual(
    result.messages
      .filter((message) => message.ruleId === rule)
      .map((message) => message.messageId),
    expected,
    targetPath,
  );
}
console.log(`${cases.length} ECS vocabulary lint controls passed`);
