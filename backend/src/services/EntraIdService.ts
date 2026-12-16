import { createHash, createPublicKey, randomBytes } from 'crypto';

import jwt from 'jsonwebtoken';

import type { DatabaseAdapter } from '../database/DatabaseAdapter';
import { isHttpsUrl, isIssuerUrl, type EntraIdConfig } from '../config/schema';
import type { AuthenticationService } from './AuthenticationService';
import { FederatedAccountError, type UserService, type User } from './UserService';
import type { UserDTO } from './UserService';
import type { RoleService } from './RoleService';
import type { AuditLoggingService } from './AuditLoggingService';
import type { LoggerService } from './LoggerService';

// --- Error code constants ---
export const ENTRA_ID_ERROR_CODES = {
  INVALID_STATE: 'INVALID_STATE',
  TOKEN_EXCHANGE_FAILED: 'TOKEN_EXCHANGE_FAILED',
  INVALID_ID_TOKEN: 'INVALID_ID_TOKEN',
  AUTH_PROVIDER_ERROR: 'AUTH_PROVIDER_ERROR',
  MISSING_CLAIMS: 'MISSING_CLAIMS',
  JWKS_UNAVAILABLE: 'JWKS_UNAVAILABLE',
  PROVISIONING_FAILED: 'PROVISIONING_FAILED',
  INVALID_AUTH_CODE: 'INVALID_AUTH_CODE',
  IDENTITY_COLLISION: 'IDENTITY_COLLISION',
  GROUPS_UNAVAILABLE: 'GROUPS_UNAVAILABLE',
  DISCOVERY_UNAVAILABLE: 'DISCOVERY_UNAVAILABLE',
} as const;

export type EntraIdErrorCode = typeof ENTRA_ID_ERROR_CODES[keyof typeof ENTRA_ID_ERROR_CODES];

// --- Typed error class ---
export class EntraIdError extends Error {
  readonly code: EntraIdErrorCode;

  constructor(code: EntraIdErrorCode, message: string) {
    super(message);
    this.name = 'EntraIdError';
    this.code = code;
  }
}

// --- IdTokenClaims interface ---
export interface IdTokenClaims {
  sub: string;
  email: string;
  preferred_username: string;
  given_name: string;
  family_name: string;
  nonce: string;
  aud: string;
  iss: string;
  exp: number;
  groups?: string[];
  groupsUnavailable?: boolean;
}

export interface OAuthStateEntry {
  state: string;
  nonce: string;
  codeVerifier: string;
  createdAt: string;
  expiresAt: string;
}

export interface AuthCodeEntry {
  code: string;
  accessToken: string;
  refreshToken: string;
  userId: string;
  idToken: string;
  authMethod: string;
  createdAt: string;
  expiresAt: string;
}

// --- JWKS types ---
interface JwksKey {
  kty: string;
  use?: string;
  kid: string;
  n: string;
  e: string;
  x5c?: string[];
}

interface JwksCache {
  keys: JwksKey[];
  fetchedAt: number;
}

// --- Provider endpoints (fixed for Entra ID, discovered for other OIDC providers) ---
interface OidcEndpoints {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  endSessionEndpoint?: string;
}

interface DiscoveryCache {
  endpoints: OidcEndpoints;
  fetchedAt: number;
}

/**
 * EntraIdService handles Azure Entra ID (OpenID Connect) authentication.
 * When ENTRA_ID_ISSUER_URL is set it works with any OpenID Connect provider:
 * the endpoints then come from the provider's discovery document.
 *
 * This service manages:
 * - Authorization URL generation with PKCE and state/nonce
 * - State store lifecycle (creation + TTL-based expiry cleanup)
 * - Token exchange and ID token validation
 * - JWKS key fetching and caching
 * - Provider metadata for frontend discovery
 */
export class EntraIdService {
  private readonly db: DatabaseAdapter;
  private readonly config: EntraIdConfig;
  readonly authService: AuthenticationService;
  readonly userService: UserService;
  readonly roleService: RoleService;
  readonly auditLogger: AuditLoggingService;
  private readonly logger: LoggerService;
  private jwksCache: JwksCache | null = null;
  private discoveryCache: DiscoveryCache | null = null;

  constructor(
    db: DatabaseAdapter,
    config: EntraIdConfig,
    authService: AuthenticationService,
    userService: UserService,
    roleService: RoleService,
    auditLogger: AuditLoggingService,
    logger: LoggerService,
  ) {
    this.db = db;
    this.config = config;
    this.authService = authService;
    this.userService = userService;
    this.roleService = roleService;
    this.auditLogger = auditLogger;
    this.logger = logger;
  }

  /**
   * Generate an authorization URL for the Entra ID OAuth 2.0 + OIDC flow.
   *
   * Creates cryptographically random state, nonce, and PKCE code_verifier,
   * stores them in oauth_state_store with a 10-minute TTL, then returns
   * the full authorization endpoint URL with all required query parameters.
   */
  async generateAuthorizationUrl(browserBinding: string): Promise<{ url: string; state: string }> {
    const { authorizationEndpoint } = await this.getEndpoints();
    const state = randomBytes(32).toString('hex');
    const nonce = randomBytes(32).toString('hex');
    const codeVerifier = this.generateCodeVerifier(64);
    const codeChallenge = this.computeCodeChallenge(codeVerifier);

    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();

    await this.db.execute(
      `INSERT INTO oauth_state_store (state, nonce, code_verifier, created_at, expires_at, browser_binding)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [state, nonce, codeVerifier, createdAt, expiresAt, this.hashBrowserBinding(browserBinding)],
    );

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      scope: this.config.scopes.join(' '),
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });

    const url = `${authorizationEndpoint}${authorizationEndpoint.includes('?') ? '&' : '?'}${params.toString()}`;

    this.logger.info('Generated authorization URL', {
      component: 'EntraIdService',
      operation: 'generateAuthorizationUrl',
      metadata: this.config.issuerUrl
        ? { issuerUrl: this.config.issuerUrl }
        : { tenantId: this.config.tenantId },
    });

    return { url, state };
  }

  /**
   * Delete expired entries from oauth_state_store.
   *
   * @returns Number of deleted rows
   */
  async cleanupExpiredState(): Promise<number> {
    const now = new Date().toISOString();
    const result = await this.db.execute(
      `DELETE FROM oauth_state_store WHERE expires_at < ?`,
      [now],
    );

    const deleted = result.changes;

    if (deleted > 0) {
      this.logger.info(`Cleaned up ${String(deleted)} expired OAuth state entries`, {
        component: 'EntraIdService',
        operation: 'cleanupExpiredState',
        metadata: { deletedCount: deleted },
      });
    }

    return deleted;
  }

  /**
   * Return provider info for the discovery endpoint.
   */
  getProviderInfo(): { enabled: true; name: string; generic?: true } {
    if (this.config.issuerUrl) {
      return { enabled: true, name: this.config.displayName ?? 'OpenID Connect', generic: true };
    }
    return { enabled: true, name: this.config.displayName ?? 'Microsoft Entra ID' };
  }

  /**
   * The issuer that ID tokens and federated identities are bound to.
   */
  getIssuer(): string {
    return this.config.issuerUrl ?? `https://login.microsoftonline.com/${this.requireTenantId()}/v2.0`;
  }

  /**
   * Handle the OAuth callback: validate state, exchange code for tokens,
   * validate the ID token, provision/lookup user, sync roles, issue session.
   *
   * Returns an AuthCodeEntry containing the single-use authorization code
   * that the frontend will exchange for the actual JWT pair.
   */
  async handleCallback(code: string, state: string, browserBinding: string): Promise<AuthCodeEntry> {
    const logMeta = { component: 'EntraIdService', operation: 'handleCallback' };

    // 1. Look up state entry
    const stateEntry = await this.db.queryOne<{
      state: string;
      nonce: string;
      code_verifier: string;
      created_at: string;
      expires_at: string;
    }>(
      `SELECT state, nonce, code_verifier, created_at, expires_at
       FROM oauth_state_store WHERE state = ? AND browser_binding = ?`,
      [state, this.hashBrowserBinding(browserBinding)],
    );

    // 2. Delete state entry immediately (one-time use, even on failure)
    const claim = await this.db.execute(
      `DELETE FROM oauth_state_store WHERE state = ? AND browser_binding = ?`,
      [state, this.hashBrowserBinding(browserBinding)],
    );

    // 3. Validate state exists
    if (!stateEntry || claim.changes !== 1) {
      this.logger.warn('OAuth callback received with invalid state', logMeta);
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_STATE,
        'State parameter missing or mismatched',
      );
    }

    // 4. Verify state not expired
    const now = new Date();
    const expiresAt = new Date(stateEntry.expires_at);
    if (now > expiresAt) {
      this.logger.warn('OAuth callback received with expired state', logMeta);
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_STATE,
        'Authentication session expired',
      );
    }

    // 5. Exchange authorization code for tokens
    const tokenResponse = await this.exchangeCodeForTokens(
      code,
      stateEntry.code_verifier,
    );

    // 6. Fetch JWKS keys (cached, refreshed once when the token's key is unknown)
    const jwksKeys = await this.getVerificationKeys(tokenResponse.id_token);

    // 7. Verify ID token
    const claims = this.verifyIdToken(
      tokenResponse.id_token,
      jwksKeys,
      stateEntry.nonce,
    );

    this.logger.info('ID token validated successfully', {
      ...logMeta,
      metadata: { sub: claims.sub },
    });

    // 8. Provision or look up the user
    const user = await this.provisionUser(claims);

    // 9. Sync group-to-role mapping
    const identity = await this.db.queryOne<{ id: string }>(
      'SELECT id FROM federated_identities WHERE user_id = ? AND provider = ? AND issuer = ? AND subject = ?',
      [user.id, 'entra-id', claims.iss, claims.sub],
    );
    if (!identity) throw new EntraIdError(ENTRA_ID_ERROR_CODES.PROVISIONING_FAILED, 'Authenticating identity is missing');
    await this.syncGroupRoles(identity.id, claims.groupsUnavailable ? [] : claims.groups);
    if (claims.groupsUnavailable && this.config.groupMapping) {
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.GROUPS_UNAVAILABLE, "Complete group membership is required for login");
    }

    // 10. Issue session tokens and generate auth code
    const authCodeEntry = await this.issueSessionTokens(
      user,
      identity.id,
      tokenResponse.id_token,
      browserBinding,
    );

    return authCodeEntry;
  }

  /**
   * Provision or locate a user based on validated ID token claims.
   *
   * Flow:
   * 1. Reject if email AND preferred_username are both missing
   * 2. Look up federated_identities by provider, issuer and subject
   * 3. If found: return existing user without updating profile (immutability)
   * 4. If not found: check users by email
   * 5. Reject email collisions; enrollment requires explicit authority
   * 6. If no match: create new federated user
   *
   * @param claims - Validated ID token claims
   * @returns The provisioned or existing user
   */
  async provisionUser(claims: IdTokenClaims): Promise<User> {
    const logMeta = { component: 'EntraIdService', operation: 'provisionUser' };

    // 1. Reject if both email and preferred_username are missing
    if (!claims.email && !claims.preferred_username) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.MISSING_CLAIMS,
        'Required identity claims absent: email and preferred_username',
      );
    }

    // 2. Look up by federated identity
    const existingUser = await this.userService.findByFederatedIdentity(
      'entra-id',
      claims.sub,
      claims.iss,
    );

    if (existingUser) {
      this.requireActiveUser(existingUser);
      // 3. Returning user — do NOT update profile claims (immutability)
      this.logger.info('Returning federated user found', {
        ...logMeta,
        metadata: { userId: existingUser.id, sub: claims.sub },
      });
      return existingUser;
    }

    if (claims.email && (await this.userService.findAllByEmail(claims.email)).length > 0) {
      const winner = await this.userService.findByFederatedIdentity('entra-id', claims.sub, claims.iss);
      if (winner) {
        this.requireActiveUser(winner);
        return winner;
      }
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.IDENTITY_COLLISION, 'Existing accounts require explicit administrative enrollment');
    }

    // 6. No match — create new federated user
    try {
      const newUser = await this.userService.createFederatedUser({
        provider: 'entra-id', issuer: claims.iss, subject: claims.sub,
        username: /^[a-zA-Z0-9_]{3,50}$/.test(claims.preferred_username)
          ? claims.preferred_username
          : claims.email.split('@')[0].replace(/[^a-zA-Z0-9_]/g, '_').slice(0, 50),
        email: claims.email || null, displayName: null,
        firstName: claims.given_name || '', lastName: claims.family_name || '',
        defaultRole: 'configured',
      });
      this.requireActiveUser(newUser);

      this.logger.info('New federated user created', {
        ...logMeta,
        metadata: { userId: newUser.id, sub: claims.sub },
      });

      return newUser;
    } catch (err: unknown) {
      const winner = await this.userService.findByFederatedIdentity('entra-id', claims.sub, claims.iss);
      if (winner) {
        this.requireActiveUser(winner);
        return winner;
      }
      if (err instanceof FederatedAccountError && err.code === 'IDENTITY_COLLISION') {
        throw new EntraIdError(ENTRA_ID_ERROR_CODES.IDENTITY_COLLISION, err.message);
      }
      const message = err instanceof Error ? err.message : String(err);
      this.logger.error('Failed to create federated user', {
        ...logMeta,
        metadata: { error: message },
      });
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.PROVISIONING_FAILED,
        'Account creation failed',
      );
    }
  }

  private requireActiveUser(user: User): void {
    if (user.isActive !== 1) {
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.PROVISIONING_FAILED, 'Account is inactive');
    }
  }

  /**
   * Issue Pabawi JWT session tokens and generate a single-use authorization code.
   *
   * Steps:
   * 1. Generate access + refresh tokens via AuthenticationService
   * 2. Generate a crypto-random single-use authorization code
   * 3. Store the code in oauth_auth_codes with 60s TTL
   * 4. Update user's last_login_at timestamp
   * 5. Record audit log (AUTH, LOGIN_SUCCESS, method=entra-id)
   *
   * @returns AuthCodeEntry for the frontend to exchange
   */
  private async issueSessionTokens(
    user: User,
    identityId: string,
    idToken: string,
    browserBinding: string,
  ): Promise<AuthCodeEntry> {
    const logMeta = { component: 'EntraIdService', operation: 'issueSessionTokens' };

    this.requireActiveUser(user);
    // 1. Generate Pabawi JWT tokens
    const { token: accessToken, refreshToken } = await this.authService.generateTokenPair(user, { provider: 'entra-id', identityId });

    // 2. Generate single-use authorization code (32 bytes of entropy)
    const authCode = randomBytes(32).toString('hex');

    // 3. Store in oauth_auth_codes with 60-second TTL
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + 60 * 1000).toISOString();

    await this.db.execute(
      `INSERT INTO oauth_auth_codes (code, access_token, refresh_token, user_id, id_token, auth_method, created_at, expires_at, exchanged, browser_binding)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      [authCode, accessToken, refreshToken, user.id, idToken, 'entra-id', createdAt, expiresAt, this.hashBrowserBinding(browserBinding)],
    );

    // 4. Update user's last_login_at
    const loginTime = now.toISOString();
    await this.db.execute(
      `UPDATE users SET last_login_at = ? WHERE id = ?`,
      [loginTime, user.id],
    );

    // 5. Record audit log
    await this.auditLogger.logAuthenticationAttempt(
      user.username,
      true,
      user.id,
      undefined,
      undefined,
      'method=entra-id',
    );

    this.logger.info('Session tokens issued for SSO user', {
      ...logMeta,
      metadata: { userId: user.id },
    });

    return {
      code: authCode,
      accessToken,
      refreshToken,
      userId: user.id,
      idToken,
      authMethod: 'entra-id',
      createdAt,
      expiresAt,
    };
  }

  /**
   * Exchange a single-use authorization code for Pabawi JWT tokens + user DTO.
   *
   * Validates that the code exists, is not expired, and has not been exchanged.
   * Marks the code as exchanged atomically. Returns the stored tokens and user.
   *
   * @throws EntraIdError with INVALID_AUTH_CODE if code is invalid, expired, or already used.
   */
  async exchangeAuthCode(code: string, browserBinding: string): Promise<{
    accessToken: string;
    refreshToken: string;
    user: UserDTO;
  }> {
    const logMeta = { component: 'EntraIdService', operation: 'exchangeAuthCode' };
    if (!/^[a-f0-9]{64}$/.test(browserBinding)) {
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE, 'Authorization code invalid');
    }

    // 1. Look up the code
    const entry = await this.db.queryOne<{
      code: string;
      accessToken: string;
      refreshToken: string;
      userId: string;
      idToken: string;
      authMethod: string;
      createdAt: string;
      expiresAt: string;
      exchanged: number;
    }>(
      `SELECT code,
              access_token  AS "accessToken",
              refresh_token AS "refreshToken",
              user_id       AS "userId",
              id_token      AS "idToken",
              auth_method   AS "authMethod",
              created_at    AS "createdAt",
              expires_at    AS "expiresAt",
              exchanged
       FROM oauth_auth_codes WHERE code = ? AND browser_binding = ?`,
      [code, this.hashBrowserBinding(browserBinding)],
    );

    // 2. Verify code exists
    if (!entry) {
      this.logger.warn('Auth code exchange attempted with invalid code', logMeta);
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE,
        'Authorization code invalid',
      );
    }

    // 3. Verify not already exchanged
    if (entry.exchanged === 1) {
      this.logger.warn('Auth code exchange attempted with already-used code', logMeta);
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE,
        'Authorization code invalid',
      );
    }

    // 4. Verify not expired
    const now = new Date();
    const expiresAt = new Date(entry.expiresAt);
    if (now > expiresAt) {
      this.logger.warn('Auth code exchange attempted with expired code', logMeta);
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE,
        'Authorization code invalid',
      );
    }

    try {
      await this.authService.verifyToken(entry.accessToken);
    } catch {
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE, 'Authorization code invalid');
    }

    // 5. Mark as exchanged
    const claim = await this.db.execute(
      `UPDATE oauth_auth_codes SET exchanged = 1 WHERE code = ? AND exchanged = 0 AND expires_at > ? AND browser_binding = ?`,
      [code, new Date().toISOString(), this.hashBrowserBinding(browserBinding)],
    );
    if (claim.changes !== 1) {
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE, 'Authorization code invalid');
    }
    await this.authService.verifyToken(entry.accessToken);

    // 6. Look up the user
    const user = await this.userService.getUserById(entry.userId);
    if (user?.isActive !== 1) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_AUTH_CODE,
        'Authorization code invalid',
      );
    }

    this.logger.info('Auth code exchanged successfully', {
      ...logMeta,
      metadata: { userId: user.id },
    });

    return {
      accessToken: entry.accessToken,
      refreshToken: entry.refreshToken,
      user: this.userService.toUserDTO(user),
    };
  }

  /**
   * Exchange authorization code at the Entra ID token endpoint.
   * Uses AbortSignal.timeout(10000) for 10-second timeout.
   */
  private async exchangeCodeForTokens(
    code: string,
    codeVerifier: string,
  ): Promise<{ id_token: string; access_token: string }> {
    const logMeta = { component: 'EntraIdService', operation: 'exchangeCodeForTokens' };
    const { tokenEndpoint: tokenUrl } = await this.getEndpoints();

    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      code,
      redirect_uri: this.config.redirectUri,
      code_verifier: codeVerifier,
    });

    let response: Response;
    try {
      response = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(10000),
      });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unknown error';
      this.logger.error('Token exchange network failure', {
        ...logMeta,
        metadata: { error: message },
      });
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.TOKEN_EXCHANGE_FAILED,
        'Token endpoint unreachable',
      );
    }

    if (!response.ok) {
      this.logger.error('Token exchange returned non-2xx', {
        ...logMeta,
        metadata: { status: response.status },
      });
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.TOKEN_EXCHANGE_FAILED,
        'Could not exchange authorization code',
      );
    }

    const data = await response.json() as { id_token?: string; access_token?: string };

    if (!data.id_token || !data.access_token) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.TOKEN_EXCHANGE_FAILED,
        'Token response missing required fields',
      );
    }

    return { id_token: data.id_token, access_token: data.access_token };
  }

  /**
   * Fetch JWKS keys from the Entra ID discovery endpoint.
   * Caches keys with configurable TTL. Falls back to cache on failure.
   * forceRefresh skips a still-valid cache (used when a token names an unknown key).
   */
  private async getJwksKeys(forceRefresh = false): Promise<JwksKey[]> {
    const logMeta = { component: 'EntraIdService', operation: 'getJwksKeys' };
    const ttl = this.config.jwksCacheTtlMs;

    // Return cached keys if still valid
    if (!forceRefresh && this.jwksCache && (Date.now() - this.jwksCache.fetchedAt) < ttl) {
      return this.jwksCache.keys;
    }

    try {
      const { jwksUri: jwksUrl } = await this.getEndpoints();
      const response = await fetch(jwksUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });

      if (!response.ok) {
        throw new Error(`JWKS endpoint returned ${String(response.status)}`);
      }

      const data = await response.json() as { keys?: unknown };
      if (!Array.isArray(data.keys)) {
        throw new Error('JWKS response has no keys array');
      }
      const keys = data.keys as JwksKey[];
      this.jwksCache = { keys, fetchedAt: Date.now() };
      return keys;
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unknown error';
      this.logger.warn('JWKS fetch failed, attempting cache fallback', {
        ...logMeta,
        metadata: { error: message },
      });

      // Fallback to stale cache if available
      if (this.jwksCache) {
        this.logger.warn('Using stale JWKS cache', logMeta);
        return this.jwksCache.keys;
      }

      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.JWKS_UNAVAILABLE,
        'Cannot verify token signatures',
      );
    }
  }

  /**
   * Return the cached JWKS keys, fetching them again once when the token names a
   * key the cache does not hold (the provider may have rotated its keys).
   */
  private async getVerificationKeys(idToken: string): Promise<JwksKey[]> {
    const keys = await this.getJwksKeys();
    const decoded = jwt.decode(idToken, { complete: true });
    if (!decoded || typeof decoded === 'string') return keys;
    const kid = decoded.header.kid;
    if (!kid || this.findSigningKey(keys, kid)) return keys;
    return this.getJwksKeys(true);
  }

  /**
   * Find the RSA signature key for a kid, ignoring the other key types and
   * encryption keys that providers such as Keycloak publish in the same set.
   */
  private findSigningKey(keys: JwksKey[], kid: string | undefined): JwksKey | undefined {
    return keys.find((k) => k.kid === kid && k.kty === 'RSA' && (k.use === undefined || k.use === 'sig'));
  }

  /**
   * Verify the ID token: signature (RS256 via JWKS), nonce, aud, iss, exp.
   */
  private verifyIdToken(
    idToken: string,
    jwksKeys: JwksKey[],
    expectedNonce: string,
  ): IdTokenClaims {
    // Decode header to find kid
    const decoded = jwt.decode(idToken, { complete: true });
    if (!decoded || typeof decoded === 'string') {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN,
        'Token could not be decoded',
      );
    }

    const kid = decoded.header.kid;
    const key = this.findSigningKey(jwksKeys, kid);
    if (!key) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN,
        'Token signature verification failed - key not found',
      );
    }

    // Convert JWK to PEM
    const pem = this.jwkToPem(key);

    // Verify signature, exp (with 5min clockTolerance), aud, iss
    const expectedIssuer = this.getIssuer();

    let payload: jwt.JwtPayload;
    try {
      payload = jwt.verify(idToken, pem, {
        algorithms: ['RS256'],
        audience: this.config.clientId,
        issuer: expectedIssuer,
        clockTolerance: 300, // 5 minutes in seconds
      }) as jwt.JwtPayload;
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Token verification failed';
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN,
        message,
      );
    }

    // Validate nonce
    if (payload.nonce !== expectedNonce) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN,
        'Token nonce validation failed',
      );
    }

    // Validate required claims presence
    const audClaim = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;

    const missingClaims: string[] = [];
    if (typeof payload.sub !== 'string' || !payload.sub) missingClaims.push('sub');
    if (!payload.email && !payload.preferred_username) {
      missingClaims.push('email or preferred_username');
    }

    if (missingClaims.length > 0) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.MISSING_CLAIMS,
        `Required identity claims absent: ${missingClaims.join(', ')}`,
      );
    }

    // Narrow the registered claims that jwt.verify guarantees when audience,
    // issuer and expiry are validated. The JwtPayload type marks them optional,
    // so assert their presence explicitly instead of using non-null assertions.
    if (!payload.sub || !audClaim || !payload.iss || payload.exp === undefined) {
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN,
        'Token is missing required registered claims (sub, aud, iss or exp)',
      );
    }

    return {
      sub: payload.sub,
      email: String(payload.email ?? ''),
      preferred_username: String(payload.preferred_username ?? ''),
      given_name: String(payload.given_name ?? ''),
      family_name: String(payload.family_name ?? ''),
      nonce: payload.nonce as string,
      aud: audClaim,
      iss: payload.iss,
      exp: payload.exp,
      groups: Array.isArray(payload.groups) && payload.groups.every((group: unknown) => typeof group === 'string')
        ? payload.groups : undefined,
      groupsUnavailable: 'hasgroups' in payload ||
        (typeof payload._claim_names === 'object' && payload._claim_names !== null && 'groups' in payload._claim_names) ||
        (payload.groups !== undefined && !(Array.isArray(payload.groups) && payload.groups.every((group: unknown) => typeof group === 'string'))),
    };
  }

  /**
   * Convert a JWK RSA key to PEM format using Node.js crypto.
   */
  private jwkToPem(key: JwksKey): string {
    const publicKey = createPublicKey({
      key: {
        kty: key.kty,
        n: key.n,
        e: key.e,
      },
      format: 'jwk',
    });

    return publicKey.export({ type: 'spki', format: 'pem' }) as string;
  }

  /** Replace only provider-owned grants, including grants from removed mappings. */
  async syncGroupRoles(identityId: string, groups: string[] | undefined): Promise<void> {
    await this.db.withTransaction(async () => {
      const identity = await this.db.queryOne<{ userId: string }>(
        `SELECT user_id AS "userId" FROM federated_identities WHERE id = ? AND provider = 'entra-id' AND issuer = ?`,
        [identityId, this.getIssuer()],
      );
      if (!identity) throw new EntraIdError(ENTRA_ID_ERROR_CODES.PROVISIONING_FAILED, 'Authenticating identity is missing');
      const { userId } = identity;
      // Serialize reconciliation of this account across PostgreSQL connections.
      await this.db.execute('UPDATE users SET updated_at = updated_at WHERE id = ?', [userId]);
      await this.db.execute(`DELETE FROM user_roles WHERE user_id = ? AND role_id IN
        (SELECT role_id FROM legacy_federated_user_roles WHERE user_id = ?)`, [userId, userId]);
      await this.db.execute('DELETE FROM federated_user_roles WHERE identity_id = ?', [identityId]);
      const normalizedGroups = new Set((groups ?? []).map(group => group.toLowerCase()));
      for (const [group, roleName] of Object.entries(this.config.groupMapping ?? {})) {
        if (!normalizedGroups.has(group.toLowerCase())) continue;
        const role = await this.db.queryOne<{ id: string }>('SELECT id FROM roles WHERE LOWER(name) = LOWER(?)', [roleName]);
        if (!role) throw new EntraIdError(ENTRA_ID_ERROR_CODES.PROVISIONING_FAILED, 'Group mapping references an unknown role');
        await this.db.execute(`INSERT INTO federated_user_roles (user_id, role_id, identity_id, source_key) VALUES (?, ?, ?, ?)
          ON CONFLICT(identity_id, role_id, source_key) DO NOTHING`, [userId, role.id, identityId, `group:${group.toLowerCase()}`]);
      }
    });
  }

  private hashBrowserBinding(binding: string): string {
    if (!/^[a-f0-9]{64}$/.test(binding)) {
      throw new EntraIdError(ENTRA_ID_ERROR_CODES.INVALID_STATE, 'Browser login binding is missing or invalid');
    }
    return createHash('sha256').update(binding).digest('hex');
  }

  /**
   * Build the end-session URL for single sign-out.
   *
   * Constructs the logout URL with:
   * - post_logout_redirect_uri: from config (or fallback to base URL)
   * - id_token_hint: the user's stored ID token
   *
   * Other OpenID Connect providers use the end_session_endpoint of their
   * discovery document; without one, or when discovery fails, no URL is
   * returned and only the local logout happens.
   *
   * @param idToken - The ID token stored from the user's SSO session
   * @returns Full logout URL, or null when the provider has no end-session endpoint
   */
  async buildLogoutUrl(idToken: string): Promise<string | null> {
    let baseLogoutUrl: string | undefined;
    try {
      baseLogoutUrl = (await this.getEndpoints()).endSessionEndpoint;
    } catch {
      return null;
    }
    if (!baseLogoutUrl) return null;

    const postLogoutRedirectUri = this.config.postLogoutRedirectUri ?? this.config.redirectUri;

    const params = new URLSearchParams({
      post_logout_redirect_uri: postLogoutRedirectUri,
      id_token_hint: idToken,
    });

    return `${baseLogoutUrl}${baseLogoutUrl.includes('?') ? '&' : '?'}${params.toString()}`;
  }

  private requireTenantId(): string {
    if (!this.config.tenantId) {
      throw new Error('ENTRA_ID_TENANT_ID is required when ENTRA_ID_ISSUER_URL is not set');
    }
    return this.config.tenantId;
  }

  /**
   * Resolve the provider endpoints. Entra ID endpoints are fixed by the tenant;
   * with ENTRA_ID_ISSUER_URL they come from the discovery document, which is
   * cached for jwksCacheTtlMs. When a refresh cannot be fetched (network, timeout,
   * HTTP status) the cached copy is used; a document that fails validation is
   * refused and drops the cache. With no usable copy it throws
   * DISCOVERY_UNAVAILABLE and the next call tries again.
   */
  private async getEndpoints(): Promise<OidcEndpoints> {
    const issuerUrl = this.config.issuerUrl;
    if (!issuerUrl) {
      const base = `https://login.microsoftonline.com/${this.requireTenantId()}`;
      return {
        authorizationEndpoint: `${base}/oauth2/v2.0/authorize`,
        tokenEndpoint: `${base}/oauth2/v2.0/token`,
        jwksUri: `${base}/discovery/v2.0/keys`,
        endSessionEndpoint: `${base}/oauth2/v2.0/logout`,
      };
    }

    const logMeta = { component: 'EntraIdService', operation: 'getEndpoints' };
    if (this.discoveryCache && (Date.now() - this.discoveryCache.fetchedAt) < this.config.jwksCacheTtlMs) {
      return this.discoveryCache.endpoints;
    }

    let body: string;
    try {
      body = await this.fetchDiscoveryDocument(issuerUrl);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unknown error';
      this.logger.warn('OpenID Connect discovery failed', {
        ...logMeta,
        metadata: { issuerUrl, error: message },
      });
      if (this.discoveryCache) {
        this.logger.warn('Using stale discovery cache', logMeta);
        return this.discoveryCache.endpoints;
      }
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
        'OpenID Connect discovery failed',
      );
    }

    try {
      const endpoints = this.parseDiscoveryDocument(issuerUrl, body);
      this.discoveryCache = { endpoints, fetchedAt: Date.now() };
      return endpoints;
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Unknown error';
      this.logger.warn('OpenID Connect discovery document refused', {
        ...logMeta,
        metadata: { issuerUrl, error: message },
      });
      this.discoveryCache = null;
      throw new EntraIdError(
        ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
        'OpenID Connect discovery failed',
      );
    }
  }

  /**
   * Fetch `<issuer>/.well-known/openid-configuration` and return its body.
   * Redirects are refused. Throws on a network failure, a timeout or a non-2xx status.
   */
  private async fetchDiscoveryDocument(issuerUrl: string): Promise<string> {
    if (!isIssuerUrl(issuerUrl)) {
      throw new Error('Issuer URL must be https without query, fragment or credentials');
    }

    const response = await fetch(`${issuerUrl.replace(/\/+$/, '')}/.well-known/openid-configuration`, {
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      throw new Error(`Discovery endpoint returned ${String(response.status)}`);
    }

    return response.text();
  }

  /**
   * Validate a discovery document. Its `issuer` must equal the configured issuer
   * exactly; the authorization, token and JWKS endpoints must be present and https.
   */
  private parseDiscoveryDocument(issuerUrl: string, body: string): OidcEndpoints {
    const document: unknown = JSON.parse(body);
    if (typeof document !== 'object' || document === null) {
      throw new Error('Discovery document is not a JSON object');
    }
    const fields = document as Record<string, unknown>;

    if (fields.issuer !== issuerUrl) {
      throw new Error('Discovery document issuer does not match the configured issuer');
    }
    const { authorization_endpoint: authorizationEndpoint, token_endpoint: tokenEndpoint, jwks_uri: jwksUri } = fields;
    if (!isHttpsUrl(authorizationEndpoint) || !isHttpsUrl(tokenEndpoint) || !isHttpsUrl(jwksUri)) {
      throw new Error('Discovery document lacks an https authorization_endpoint, token_endpoint or jwks_uri');
    }

    const endSessionEndpoint = fields.end_session_endpoint;
    return {
      authorizationEndpoint,
      tokenEndpoint,
      jwksUri,
      endSessionEndpoint: isHttpsUrl(endSessionEndpoint) ? endSessionEndpoint : undefined,
    };
  }

  /**
   * Generate a code_verifier per RFC 7636 Section 4.1.
   * Uses unreserved characters [A-Z, a-z, 0-9, "-", ".", "_", "~"].
   */
  private generateCodeVerifier(length: number): string {
    const unreserved = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    const bytes = randomBytes(length);
    let verifier = '';
    for (let i = 0; i < length; i++) {
      verifier += unreserved[bytes[i] % unreserved.length];
    }
    return verifier;
  }

  /**
   * Compute code_challenge from code_verifier using S256 method.
   * SHA-256 hash → base64url encoding (no padding).
   */
  private computeCodeChallenge(codeVerifier: string): string {
    const hash = createHash('sha256').update(codeVerifier).digest();
    return hash.toString('base64url');
  }
}
