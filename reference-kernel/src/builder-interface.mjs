export const CONSEQUENCE_BUILDER_INTERFACE_VERSION = "xguard-consequence-builder-v0.1";

export function assertConsequenceBuilder(builder) {
  if (builder === null || typeof builder !== "object") throw new TypeError("builder must be an object");
  if (builder.interfaceVersion !== CONSEQUENCE_BUILDER_INTERFACE_VERSION) throw new TypeError("unsupported consequence builder interface version");
  if (typeof builder.builderId !== "string" || builder.builderId.length === 0) throw new TypeError("builderId is required");
  if (typeof builder.builderVersion !== "string" || !/^[0-9]+\.[0-9]+\.[0-9]+$/u.test(builder.builderVersion)) throw new TypeError("builderVersion must be semantic version triplet");
  if (typeof builder.supports !== "function" || typeof builder.build !== "function") throw new TypeError("builder must implement supports(proposedExecution) and build(proposedExecution, stateContext)");
  return builder;
}
