import type { VocabularyCatalog } from "../ecs/vocabulary";
import { securityComponents } from "../security/vocabulary";
import { extendVocabulary, versionApprovedComponent } from "./version";

/**
 * Approved vocabulary catalogue for the standalone FlecsTs security RBAC slice and shared `Version`
 * component. Applications compose their own catalogue on top via `extendVocabulary(securityVocabulary, ...)`.
 */
export const securityVocabulary = extendVocabulary(
  { version: 1 as const, components: securityComponents },
  { Version: versionApprovedComponent },
) satisfies VocabularyCatalog;
