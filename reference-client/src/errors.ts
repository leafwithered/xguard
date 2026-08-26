export class ReferenceTransportError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ReferenceTransportError";
  }
}

export class MalformedReferenceRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedReferenceRequestError";
  }
}

export class MalformedReferenceResponseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MalformedReferenceResponseError";
  }
}

export class UnsupportedReferenceVersionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsupportedReferenceVersionError";
  }
}
