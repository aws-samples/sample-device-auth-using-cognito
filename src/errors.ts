/**
 * Error codes returned in the `error` field. Most come from RFC 6749 section 5.2
 * and RFC 8628 section 3.5. `invalid_user_code` and `unauthorized` are specific to this API.
 */
export type ErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unsupported_grant_type'
  | 'authorization_pending'
  | 'slow_down'
  | 'access_denied'
  | 'expired_token'
  | 'invalid_user_code'
  | 'unauthorized'
  | 'temporarily_unavailable'
  | 'server_error';

/** An error that is safe to show to the caller. */
export class ApiError extends Error {
  constructor(
    readonly statusCode: number,
    readonly code: ErrorCode,
    readonly description: string,
  ) {
    super(`${code}: ${description}`);
    this.name = 'ApiError';
  }

  static invalidRequest(description: string): ApiError {
    return new ApiError(400, 'invalid_request', description);
  }

  static invalidClient(): ApiError {
    return new ApiError(401, 'invalid_client', 'Unknown client_id');
  }

  static invalidGrant(description = 'The device code is invalid'): ApiError {
    return new ApiError(400, 'invalid_grant', description);
  }

  static unauthorized(description = 'A valid access token is required'): ApiError {
    return new ApiError(401, 'unauthorized', description);
  }

  static invalidUserCode(): ApiError {
    return new ApiError(404, 'invalid_user_code', 'The user code is unknown, expired or already used');
  }

  static unavailable(): ApiError {
    return new ApiError(503, 'temporarily_unavailable', 'Please retry');
  }

  static server(): ApiError {
    return new ApiError(500, 'server_error', 'Unexpected error');
  }
}
