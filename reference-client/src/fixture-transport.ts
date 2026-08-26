import { readFile } from "node:fs/promises";
import path from "node:path";
import { ReferenceTransportError } from "./errors";
import type { XGuardTransport } from "./transport";
import type { AuthorizeRequest, VerifyRequest } from "./types";

export type AuthorizeFixtureOutcome = "PASS" | "VIOLATION" | "UNDETERMINED";
export type VerifyFixtureOutcome = "VALID" | "INVALID" | "UNSUPPORTED" | "UNDETERMINED_CONTAINMENT";

export interface FixtureTransportOptions {
  readonly repositoryRoot: string;
  readonly authorizeOutcome?: AuthorizeFixtureOutcome;
  readonly verifyOutcome?: VerifyFixtureOutcome;
}

interface ExampleIndex {
  readonly indexType: string;
  readonly examples: ReadonlyArray<{ readonly path: string; readonly schema: string; readonly status: string }>;
}

const AUTHORIZE_FILES: Record<AuthorizeFixtureOutcome, string> = {
  PASS: "examples/authorize-pass.json",
  VIOLATION: "examples/authorize-violation.json",
  UNDETERMINED: "examples/authorize-undetermined.json"
};

const VERIFY_FILES: Record<VerifyFixtureOutcome, string> = {
  VALID: "examples/verify-valid.json",
  INVALID: "examples/verify-invalid.json",
  UNSUPPORTED: "examples/verify-unsupported.json",
  UNDETERMINED_CONTAINMENT: "examples/verify-undetermined-containment.json"
};

export class FixtureTransport implements XGuardTransport {
  readonly kind = "REFERENCE / FIXTURE TRANSPORT" as const;
  readonly #repositoryRoot: string;
  readonly #authorizeOutcome: AuthorizeFixtureOutcome;
  readonly #verifyOutcome: VerifyFixtureOutcome;

  constructor(options: FixtureTransportOptions) {
    if (!options?.repositoryRoot) throw new ReferenceTransportError("FixtureTransport requires an explicit repositoryRoot");
    this.#repositoryRoot = path.resolve(options.repositoryRoot);
    this.#authorizeOutcome = options.authorizeOutcome ?? "PASS";
    this.#verifyOutcome = options.verifyOutcome ?? "VALID";
  }

  async authorize(_request: AuthorizeRequest): Promise<unknown> {
    return this.#readIndexedFixture(AUTHORIZE_FILES[this.#authorizeOutcome], "AuthorizeResponse");
  }

  async verify(_request: VerifyRequest): Promise<unknown> {
    return this.#readIndexedFixture(VERIFY_FILES[this.#verifyOutcome], "VerifyResponse");
  }

  async #readIndexedFixture(relativePath: string, expectedSchemaName: string): Promise<unknown> {
    try {
      const index = JSON.parse(await readFile(this.#resolve("examples/index.json"), "utf8")) as ExampleIndex;
      if (index.indexType !== "xguard-integration-example-index-v0.1-draft") throw new Error("unexpected examples index type");
      const entry = index.examples.find((candidate) => candidate.path === relativePath);
      if (!entry || !entry.schema.endsWith(`#/components/schemas/${expectedSchemaName}`)) throw new Error(`fixture is not indexed as ${expectedSchemaName}`);
      return JSON.parse(await readFile(this.#resolve(relativePath), "utf8")) as unknown;
    } catch (error) {
      if (error instanceof ReferenceTransportError) throw error;
      throw new ReferenceTransportError(`Unable to read indexed fixture ${relativePath}`, { cause: error });
    }
  }

  #resolve(relativePath: string): string {
    const absolute = path.resolve(this.#repositoryRoot, relativePath);
    const relation = path.relative(this.#repositoryRoot, absolute);
    if (relation === ".." || relation.startsWith(`..${path.sep}`) || path.isAbsolute(relation)) throw new ReferenceTransportError(`Fixture path escapes repository root: ${relativePath}`);
    return absolute;
  }
}
