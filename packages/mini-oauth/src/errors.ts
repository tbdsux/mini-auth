export class OAuth2Error extends Error {
  /** OAuth error code, e.g. `invalid_grant`. */
  readonly code: string;
  readonly description: string | undefined;
  readonly uri: string | undefined;
  readonly status: number | undefined;

  constructor(code: string, description?: string, status?: number, uri?: string) {
    super(description ? `${code}: ${description}` : code);
    this.name = "OAuth2Error";
    this.code = code;
    this.description = description;
    this.status = status;
    this.uri = uri;
  }

  /** Builds an error from an RFC 6749 §5.2 error body or redirect params. */
  static from(data: unknown, status?: number): OAuth2Error {
    const d = isObject(data) ? data : {};

    return new OAuth2Error(
      str(d.error) ?? "server_error",
      str(d.error_description) ?? (status ? `HTTP ${status}` : undefined),
      status,
      str(d.error_uri),
    );
  }
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function str(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}
