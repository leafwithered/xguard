import type { AuthorizeRequest, VerifyRequest } from "./types";

export interface XGuardTransport {
  authorize(request: AuthorizeRequest): Promise<unknown>;
  verify(request: VerifyRequest): Promise<unknown>;
}
