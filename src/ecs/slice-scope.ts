/**
 * Capability only `composeSlices` holds: run one slice's `definitions` with the registry knowing which slice is
 * registering, so a definition remembers the slice that registered it (ecs-core.md D9, D12). Not exported from the index.
 */
export const sliceScope = Symbol("sliceScope");
