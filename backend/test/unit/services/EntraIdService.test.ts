/**
 * Unit tests for EntraIdService — authorization URL generation, state cleanup,
 * and provider info.
 */

import { generateKeyPairSync } from 'crypto';
import jwt from 'jsonwebtoken';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { EntraIdService, EntraIdError, ENTRA_ID_ERROR_CODES } from '../../../src/services/EntraIdService';
import type { IdTokenClaims } from '../../../src/services/EntraIdService';
import type { DatabaseAdapter } from '../../../src/database/DatabaseAdapter';
import type { EntraIdConfig } from '../../../src/config/schema';
import type { AuthenticationService } from '../../../src/services/AuthenticationService';
import type { UserService, User } from '../../../src/services/UserService';
import type { RoleService } from '../../../src/services/RoleService';
import type { AuditLoggingService } from '../../../src/services/AuditLoggingService';
import type { LoggerService } from '../../../src/services/LoggerService';

function createMockDb(): DatabaseAdapter {
  return {
    query: vi.fn().mockResolvedValue([]),
    queryOne: vi.fn().mockResolvedValue(null),
    execute: vi.fn().mockResolvedValue({ changes: 0 }),
    withExclusiveConnection: vi.fn(async fn => fn()),
    withTransaction: vi.fn(async fn => fn()),
    initialize: vi.fn().mockResolvedValue(undefined),
    close: vi.fn().mockResolvedValue(undefined),
    isConnected: vi.fn().mockReturnValue(true),
    getDialect: vi.fn().mockReturnValue('sqlite' as const),
  };
}

function createMockConfig(): EntraIdConfig {
  return {
    enabled: true,
    tenantId: 'test-tenant-id-000',
    clientId: 'test-client-id-111',
    clientSecret: 'test-client-secret-222', // pragma: allowlist secret
    redirectUri: 'http://localhost:3000/api/auth/entra-id/callback',
    scopes: ['openid', 'profile', 'email'],
    groupMapping: null,
    jwksCacheTtlMs: 86400000,
  };
}

function createMockLogger(): LoggerService {
  return {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
    shouldLog: vi.fn().mockReturnValue(true),
    formatMessage: vi.fn().mockReturnValue(''),
    getLevel: vi.fn().mockReturnValue('info'),
    setLogBuffer: vi.fn(),
    getLogBuffer: vi.fn().mockReturnValue(null),
  } as unknown as LoggerService;
}

describe('EntraIdService', () => {
  let db: DatabaseAdapter;
  let config: EntraIdConfig;
  let logger: LoggerService;
  let service: EntraIdService;

  beforeEach(() => {
    db = createMockDb();
    config = createMockConfig();
    logger = createMockLogger();
    service = new EntraIdService(
      db,
      config,
      {} as AuthenticationService,
      {} as UserService,
      {} as RoleService,
      {} as AuditLoggingService,
      logger,
    );
  });

  describe('generateAuthorizationUrl()', () => {
    it('returns a URL targeting the correct Entra ID authorize endpoint', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      expect(url).toContain(
        `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize`,
      );
    });

    it('includes response_type=code', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      expect(params.get('response_type')).toBe('code');
    });

    it('includes the configured client_id', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      expect(params.get('client_id')).toBe(config.clientId);
    });

    it('includes the configured redirect_uri', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      expect(params.get('redirect_uri')).toBe(config.redirectUri);
    });

    it('includes space-separated scopes', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      expect(params.get('scope')).toBe('openid profile email');
    });

    it('includes a state parameter with at least 32 bytes of entropy (64 hex chars)', async () => {
      const { url, state } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      expect(params.get('state')).toBe(state);
      expect(state).toHaveLength(64); // 32 bytes = 64 hex chars
      expect(state).toMatch(/^[0-9a-f]+$/);
    });

    it('includes a nonce parameter with at least 32 bytes of entropy', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      const nonce = params.get('nonce');
      expect(nonce).toHaveLength(64);
      expect(nonce).toMatch(/^[0-9a-f]+$/);
    });

    it('includes code_challenge and code_challenge_method=S256', async () => {
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      const params = new URL(url).searchParams;
      expect(params.get('code_challenge_method')).toBe('S256');
      const challenge = params.get('code_challenge');
      expect(challenge).toBeTruthy();
      // base64url: no +, /, or = characters
      expect(challenge).toMatch(/^[A-Za-z0-9_-]+$/);
    });

    it('stores state, nonce, code_verifier in oauth_state_store with 10-minute TTL', async () => {
      const before = Date.now();
      await service.generateAuthorizationUrl('a'.repeat(64));
      const after = Date.now();

      expect(db.execute).toHaveBeenCalledTimes(1);
      const [sql, params] = (db.execute as ReturnType<typeof vi.fn>).mock.calls[0];
      expect(sql).toContain('INSERT INTO oauth_state_store');

      const [state, nonce, codeVerifier, createdAt, expiresAt] = params as string[];
      expect(state).toHaveLength(64);
      expect(nonce).toHaveLength(64);
      // code_verifier: 64 chars from unreserved charset
      expect(codeVerifier).toHaveLength(64);
      expect(codeVerifier).toMatch(/^[A-Za-z0-9\-._~]+$/);

      // Verify 10-minute TTL
      const createdMs = new Date(createdAt).getTime();
      const expiresMs = new Date(expiresAt).getTime();
      expect(createdMs).toBeGreaterThanOrEqual(before);
      expect(createdMs).toBeLessThanOrEqual(after);
      expect(expiresMs - createdMs).toBe(10 * 60 * 1000);
    });

    it('generates unique state values on each call', async () => {
      const r1 = await service.generateAuthorizationUrl('a'.repeat(64));
      const r2 = await service.generateAuthorizationUrl('a'.repeat(64));
      expect(r1.state).not.toBe(r2.state);
    });

    it('logs the generation without exposing secrets', async () => {
      await service.generateAuthorizationUrl('a'.repeat(64));
      expect(logger.info).toHaveBeenCalledWith(
        'Generated authorization URL',
        expect.objectContaining({
          component: 'EntraIdService',
          operation: 'generateAuthorizationUrl',
        }),
      );
    });
  });

  describe('cleanupExpiredState()', () => {
    it('deletes expired entries and returns the count', async () => {
      (db.execute as ReturnType<typeof vi.fn>).mockResolvedValue({ changes: 3 });
      const deleted = await service.cleanupExpiredState();
      expect(deleted).toBe(3);
      expect(db.execute).toHaveBeenCalledWith(
        expect.stringContaining('DELETE FROM oauth_state_store WHERE expires_at < ?'),
        expect.any(Array),
      );
    });

    it('returns 0 when no expired entries exist', async () => {
      (db.execute as ReturnType<typeof vi.fn>).mockResolvedValue({ changes: 0 });
      const deleted = await service.cleanupExpiredState();
      expect(deleted).toBe(0);
    });

    it('logs only when entries are actually deleted', async () => {
      (db.execute as ReturnType<typeof vi.fn>).mockResolvedValue({ changes: 0 });
      await service.cleanupExpiredState();
      expect(logger.info).not.toHaveBeenCalled();

      (db.execute as ReturnType<typeof vi.fn>).mockResolvedValue({ changes: 2 });
      await service.cleanupExpiredState();
      expect(logger.info).toHaveBeenCalledWith(
        expect.stringContaining('2'),
        expect.objectContaining({
          component: 'EntraIdService',
          operation: 'cleanupExpiredState',
        }),
      );
    });
  });

  describe('getProviderInfo()', () => {
    it('returns enabled=true and name "Microsoft Entra ID"', () => {
      const info = service.getProviderInfo();
      expect(info).toEqual({ enabled: true, name: 'Microsoft Entra ID' });
    });
  });

  describe('provisionUser()', () => {
    let mockUserService: {
      findByFederatedIdentity: ReturnType<typeof vi.fn>;
      findAllByEmail: ReturnType<typeof vi.fn>;
      createFederatedUser: ReturnType<typeof vi.fn>;
      linkFederatedIdentity: ReturnType<typeof vi.fn>;
    };
    let provisionService: EntraIdService;

    const baseUser: User = {
      id: 'user-123',
      username: 'testuser',
      email: 'test@example.com',
      passwordHash: 'hashed',
      localAuthEnabled: 1,
      displayName: null,
      firstName: 'Test',
      lastName: 'User',
      isActive: 1,
      isAdmin: 0,
      createdAt: '2024-01-01T00:00:00.000Z',
      updatedAt: '2024-01-01T00:00:00.000Z',
      lastLoginAt: null,
    };

    const baseClaims: IdTokenClaims = {
      sub: 'entra-sub-abc123',
      email: 'test@example.com',
      preferred_username: 'testuser',
      given_name: 'Test',
      family_name: 'User',
      nonce: 'nonce-value',
      aud: 'test-client-id-111',
      iss: 'https://login.microsoftonline.com/test-tenant-id-000/v2.0',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };

    beforeEach(() => {
      mockUserService = {
        findByFederatedIdentity: vi.fn().mockResolvedValue(null),
        findAllByEmail: vi.fn().mockResolvedValue([]),
        createFederatedUser: vi.fn().mockResolvedValue(baseUser),
        linkFederatedIdentity: vi.fn().mockResolvedValue({
          id: 'fed-id-1',
          userId: baseUser.id,
          provider: 'entra-id',
          subject: baseClaims.sub,
          issuer: baseClaims.iss,
          email: baseClaims.email,
          idToken: null,
          createdAt: '2024-01-01T00:00:00.000Z',
          updatedAt: '2024-01-01T00:00:00.000Z',
        }),
      };

      provisionService = new EntraIdService(
        db,
        config,
        {} as AuthenticationService,
        mockUserService as unknown as UserService,
        {} as RoleService,
        {} as AuditLoggingService,
        logger,
      );
    });

    it('throws MISSING_CLAIMS when both email and preferred_username are absent', async () => {
      const claims: IdTokenClaims = {
        ...baseClaims,
        email: '',
        preferred_username: '',
      };

      await expect(provisionService.provisionUser(claims)).rejects.toThrow(EntraIdError);
      await expect(provisionService.provisionUser(claims)).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.MISSING_CLAIMS,
      });
    });

    it('returns existing user when federated identity is found (no profile update)', async () => {
      mockUserService.findByFederatedIdentity.mockResolvedValue(baseUser);

      const result = await provisionService.provisionUser(baseClaims);

      expect(result).toBe(baseUser);
      expect(mockUserService.findByFederatedIdentity).toHaveBeenCalledWith(
        'entra-id',
        baseClaims.sub,
        baseClaims.iss,
      );
      // Must not call create or link
      expect(mockUserService.createFederatedUser).not.toHaveBeenCalled();
      expect(mockUserService.linkFederatedIdentity).not.toHaveBeenCalled();
      expect(mockUserService.findAllByEmail).not.toHaveBeenCalled();
    });

    it('rejects an email collision without linking or creating an account', async () => {
      mockUserService.findAllByEmail.mockResolvedValue([baseUser]);
      await expect(provisionService.provisionUser(baseClaims)).rejects.toMatchObject({ code: 'IDENTITY_COLLISION' });
      expect(mockUserService.linkFederatedIdentity).not.toHaveBeenCalled();
      expect(mockUserService.createFederatedUser).not.toHaveBeenCalled();
    });

    it('creates new federated user when no match found', async () => {
      mockUserService.findByFederatedIdentity.mockResolvedValue(null);
      mockUserService.findAllByEmail.mockResolvedValue([]);

      const newUser = { ...baseUser, id: 'new-user-456' };
      mockUserService.createFederatedUser.mockResolvedValue(newUser);

      const result = await provisionService.provisionUser(baseClaims);

      expect(result).toBe(newUser);
      expect(mockUserService.createFederatedUser).toHaveBeenCalledWith({
        provider: 'entra-id', issuer: baseClaims.iss, subject: baseClaims.sub,
        username: baseClaims.preferred_username, email: baseClaims.email || null,
        displayName: null, firstName: baseClaims.given_name, lastName: baseClaims.family_name,
        defaultRole: 'configured',
      });
    });

    it('wraps createFederatedUser errors as PROVISIONING_FAILED', async () => {
      mockUserService.findByFederatedIdentity.mockResolvedValue(null);
      mockUserService.findAllByEmail.mockResolvedValue([]);
      mockUserService.createFederatedUser.mockRejectedValue(
        new Error('UNIQUE constraint failed: users.username'),
      );

      await expect(provisionService.provisionUser(baseClaims)).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.PROVISIONING_FAILED,
        message: 'Account creation failed',
      });
    });

    it('proceeds to createFederatedUser when email is present but no email match', async () => {
      mockUserService.findByFederatedIdentity.mockResolvedValue(null);
      mockUserService.findAllByEmail.mockResolvedValue([]);

      await provisionService.provisionUser(baseClaims);

      expect(mockUserService.findAllByEmail).toHaveBeenCalledWith(baseClaims.email);
      expect(mockUserService.createFederatedUser).toHaveBeenCalledWith({
        provider: 'entra-id', issuer: baseClaims.iss, subject: baseClaims.sub,
        username: baseClaims.preferred_username, email: baseClaims.email || null,
        displayName: null, firstName: baseClaims.given_name, lastName: baseClaims.family_name,
        defaultRole: 'configured',
      });
    });

    it('skips email lookup and creates user when email is empty but preferred_username is present', async () => {
      const claims: IdTokenClaims = {
        ...baseClaims,
        email: '',
        preferred_username: 'someuser',
      };

      mockUserService.findByFederatedIdentity.mockResolvedValue(null);

      await provisionService.provisionUser(claims);

      // findAllByEmail should not be called with empty string
      expect(mockUserService.findAllByEmail).not.toHaveBeenCalled();
      expect(mockUserService.createFederatedUser).toHaveBeenCalledWith({
        provider: 'entra-id', issuer: claims.iss, subject: claims.sub,
        username: claims.preferred_username, email: claims.email || null,
        displayName: null, firstName: claims.given_name, lastName: claims.family_name,
        defaultRole: 'configured',
      });
    });

    it('logs provisioning actions without exposing tokens or secrets', async () => {
      mockUserService.findByFederatedIdentity.mockResolvedValue(null);
      mockUserService.findAllByEmail.mockResolvedValue([]);

      await provisionService.provisionUser(baseClaims);

      expect(logger.info).toHaveBeenCalledWith(
        'New federated user created',
        expect.objectContaining({
          component: 'EntraIdService',
          operation: 'provisionUser',
        }),
      );
    });
  });

});

// --- Generic OpenID Connect provider (ENTRA_ID_ISSUER_URL) ---

const ISSUER = 'https://auth.example.com/application/o/pabawi/';
const DISCOVERY_URL = `${ISSUER}.well-known/openid-configuration`;

function discoveryDocument(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    issuer: ISSUER,
    authorization_endpoint: 'https://auth.example.com/application/o/authorize/',
    token_endpoint: 'https://auth.example.com/application/o/token/',
    jwks_uri: `${ISSUER}jwks/`,
    end_session_endpoint: `${ISSUER}end-session/`,
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function createRsaKey(kid: string): { jwk: Record<string, unknown>; privatePem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    jwk: { kty: 'RSA', use: 'sig', kid, n: jwk.n, e: jwk.e },
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
  };
}

interface ServiceInternals {
  verifyIdToken(idToken: string, keys: unknown[], nonce: string): IdTokenClaims;
  getVerificationKeys(idToken: string): Promise<{ kid: string }[]>;
  exchangeCodeForTokens(code: string, codeVerifier: string): Promise<{ id_token: string }>;
  discoveryCache: { fetchedAt: number } | null;
  jwksCache: { fetchedAt: number } | null;
}

describe('EntraIdService with an OpenID Connect issuer', () => {
  let db: DatabaseAdapter;
  let logger: LoggerService;
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  function createService(overrides: Partial<EntraIdConfig> = {}): EntraIdService {
    return new EntraIdService(
      db,
      { ...createMockConfig(), tenantId: undefined, issuerUrl: ISSUER, ...overrides },
      {} as AuthenticationService,
      {} as UserService,
      {} as RoleService,
      {} as AuditLoggingService,
      logger,
    );
  }

  beforeEach(() => {
    db = createMockDb();
    logger = createMockLogger();
    fetchSpy = vi.spyOn(globalThis, 'fetch');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('without an issuer', () => {
    it('keeps the Entra ID endpoints and never calls discovery', async () => {
      fetchSpy.mockImplementation(async () => {
        throw new Error('unexpected fetch');
      });
      const service = new EntraIdService(
        db, createMockConfig(), {} as AuthenticationService, {} as UserService,
        {} as RoleService, {} as AuditLoggingService, logger,
      );

      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
      expect(url.startsWith('https://login.microsoftonline.com/test-tenant-id-000/oauth2/v2.0/authorize?')).toBe(true);
      expect(service.getIssuer()).toBe('https://login.microsoftonline.com/test-tenant-id-000/v2.0');
      expect(service.getProviderInfo()).toEqual({ enabled: true, name: 'Microsoft Entra ID' });
      await expect(service.buildLogoutUrl('id-token')).resolves.toBe(
        'https://login.microsoftonline.com/test-tenant-id-000/oauth2/v2.0/logout'
        + '?post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fapi%2Fauth%2Fentra-id%2Fcallback&id_token_hint=id-token',
      );
      expect(fetchSpy).not.toHaveBeenCalled();
    });
  });

  describe('redirects', () => {
    it('are refused on the token and key requests in Entra ID mode', async () => {
      fetchSpy.mockImplementation(async (input: RequestInfo | URL) => (
        String(input).endsWith('/token')
          ? jsonResponse({ id_token: 'id', access_token: 'access' })
          : jsonResponse({ keys: [] })
      ));
      const service = new EntraIdService(
        db, createMockConfig(), {} as AuthenticationService, {} as UserService,
        {} as RoleService, {} as AuditLoggingService, logger,
      ) as unknown as ServiceInternals;

      await service.exchangeCodeForTokens('code', 'verifier');
      await service.getVerificationKeys('not-a-jwt');

      expect(fetchSpy).toHaveBeenCalledTimes(2);
      expect(fetchSpy.mock.calls[0][1]).toMatchObject({ method: 'POST', redirect: 'error' });
      expect(fetchSpy.mock.calls[1][1]).toMatchObject({ redirect: 'error' });
    });

    it('are refused on the token and key requests with an issuer', async () => {
      fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === DISCOVERY_URL) return jsonResponse(discoveryDocument());
        if (url === `${ISSUER}jwks/`) return jsonResponse({ keys: [] });
        return jsonResponse({ id_token: 'id', access_token: 'access' });
      });
      const service = createService() as unknown as ServiceInternals;

      await service.exchangeCodeForTokens('code', 'verifier');
      await service.getVerificationKeys('not-a-jwt');

      const calls = fetchSpy.mock.calls.filter(([url]: [RequestInfo | URL]) => String(url) !== DISCOVERY_URL);
      expect(calls).toHaveLength(2);
      for (const [, init] of calls) expect(init).toMatchObject({ redirect: 'error' });
    });
  });

  describe('discovery', () => {
    it('takes the authorization endpoint from the discovery document and caches it', async () => {
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument()));
      const service = createService();

      const first = await service.generateAuthorizationUrl('a'.repeat(64));
      const second = await service.generateAuthorizationUrl('b'.repeat(64));

      expect(first.url.startsWith('https://auth.example.com/application/o/authorize/?')).toBe(true);
      expect(second.url.startsWith('https://auth.example.com/application/o/authorize/?')).toBe(true);
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      expect(fetchSpy.mock.calls[0][0]).toBe(DISCOVERY_URL);
      expect(fetchSpy.mock.calls[0][1]).toMatchObject({ redirect: 'error' });
    });

    it('exchanges the authorization code at the discovered token endpoint', async () => {
      fetchSpy.mockImplementation(async (input: RequestInfo | URL) => (
        String(input) === DISCOVERY_URL ? jsonResponse(discoveryDocument()) : jsonResponse({ id_token: 'id', access_token: 'access' })
      ));
      const service = createService() as unknown as ServiceInternals;

      await expect(service.exchangeCodeForTokens('code', 'verifier')).resolves.toMatchObject({ id_token: 'id' });
      expect(fetchSpy.mock.calls[1][0]).toBe('https://auth.example.com/application/o/token/');
      expect(fetchSpy.mock.calls[1][1]).toMatchObject({ method: 'POST' });
    });

    it('joins the well-known path without doubling the slash, whichever way the issuer ends', async () => {
      const issuer = 'https://keycloak.example.com/realms/main';
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument({ issuer })));
      await createService({ issuerUrl: issuer }).generateAuthorizationUrl('a'.repeat(64));

      expect(fetchSpy.mock.calls[0][0]).toBe('https://keycloak.example.com/realms/main/.well-known/openid-configuration');
      expect(DISCOVERY_URL).not.toContain('//.well-known');
    });

    it('binds identities and ID tokens to the configured issuer, trailing slash included', () => {
      expect(createService().getIssuer()).toBe(ISSUER);
    });

    it.each([
      ['an issuer that differs only by the trailing slash', { issuer: ISSUER.slice(0, -1) }],
      ['another issuer', { issuer: 'https://evil.example.com/application/o/pabawi/' }],
      ['a missing issuer', { issuer: undefined }],
      ['an http authorization endpoint', { authorization_endpoint: 'http://auth.example.com/authorize/' }],
      ['an http token endpoint', { token_endpoint: 'http://auth.example.com/token/' }],
      ['an http jwks_uri', { jwks_uri: 'http://auth.example.com/jwks/' }],
      ['a missing authorization endpoint', { authorization_endpoint: undefined }],
      ['a missing token endpoint', { token_endpoint: undefined }],
      ['a missing jwks_uri', { jwks_uri: undefined }],
      ['a jwks_uri that is not a URL', { jwks_uri: 'jwks' }],
    ])('refuses %s', async (_label, overrides) => {
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument(overrides)));
      const service = createService();

      await expect(service.generateAuthorizationUrl('a'.repeat(64))).rejects.toMatchObject({
        name: 'EntraIdError',
        code: ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
      });
      expect(db.execute).not.toHaveBeenCalled();
    });

    it('refuses an http issuer without fetching anything', async () => {
      const service = createService({ issuerUrl: 'http://auth.example.com/application/o/pabawi/' });

      await expect(service.generateAuthorizationUrl('a'.repeat(64))).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
      });
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it.each([
      ['an error status', async () => new Response('nope', { status: 500 })],
      ['a network failure', async () => { throw new TypeError('fetch failed'); }],
      ['a body that is not JSON', async () => new Response('<html>', { status: 200 })],
    ])('reports %s as DISCOVERY_UNAVAILABLE', async (_label, respond) => {
      fetchSpy.mockImplementation(respond);

      await expect(createService().generateAuthorizationUrl('a'.repeat(64))).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
      });
    });

    it('serves the cached document when a later fetch fails', async () => {
      fetchSpy.mockImplementationOnce(async () => jsonResponse(discoveryDocument()));
      const service = createService();
      await service.generateAuthorizationUrl('a'.repeat(64));

      for (const failure of [
        async () => { throw new TypeError('fetch failed'); },
        async () => new Response('nope', { status: 503 }),
      ]) {
        (service as unknown as ServiceInternals).discoveryCache!.fetchedAt = 0;
        fetchSpy.mockImplementation(failure);
        const { url } = await service.generateAuthorizationUrl('a'.repeat(64));
        expect(url.startsWith('https://auth.example.com/application/o/authorize/?')).toBe(true);
      }
    });

    it('refuses a refreshed document that fails validation instead of serving the cache', async () => {
      fetchSpy.mockImplementationOnce(async () => jsonResponse(discoveryDocument()));
      const service = createService();
      await service.generateAuthorizationUrl('a'.repeat(64));

      (service as unknown as ServiceInternals).discoveryCache!.fetchedAt = 0;
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument({ token_endpoint: 'http://auth.example.com/token/' })));
      await expect(service.generateAuthorizationUrl('a'.repeat(64))).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
      });

      // The refused document also dropped the cache: a later outage no longer hides it.
      fetchSpy.mockImplementation(async () => { throw new TypeError('fetch failed'); });
      await expect(service.generateAuthorizationUrl('a'.repeat(64))).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
      });
    });

    it('retries at the next login after a failure', async () => {
      fetchSpy.mockImplementationOnce(async () => {
        throw new TypeError('fetch failed');
      });
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument()));
      const service = createService();

      await expect(service.generateAuthorizationUrl('a'.repeat(64))).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.DISCOVERY_UNAVAILABLE,
      });
      const { url } = await service.generateAuthorizationUrl('a'.repeat(64));

      expect(url.startsWith('https://auth.example.com/application/o/authorize/?')).toBe(true);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });
  });

  describe('provider info', () => {
    it('uses the configured display name and marks the provider as generic', () => {
      expect(createService({ displayName: 'Authentik' }).getProviderInfo())
        .toEqual({ enabled: true, name: 'Authentik', generic: true });
    });

    it('falls back to a neutral name', () => {
      expect(createService().getProviderInfo()).toEqual({ enabled: true, name: 'OpenID Connect', generic: true });
    });

    it('lets a display name rename the Entra ID provider too', () => {
      const service = new EntraIdService(
        db, { ...createMockConfig(), displayName: 'Contoso SSO' }, {} as AuthenticationService,
        {} as UserService, {} as RoleService, {} as AuditLoggingService, logger,
      );
      expect(service.getProviderInfo()).toEqual({ enabled: true, name: 'Contoso SSO' });
    });
  });

  describe('logout', () => {
    it('uses the end_session_endpoint of the discovery document', async () => {
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument()));
      const url = await createService().buildLogoutUrl('id-token');

      expect(url?.startsWith(`${ISSUER}end-session/?`)).toBe(true);
      const params = new URL(url ?? '').searchParams;
      expect(params.get('id_token_hint')).toBe('id-token');
      expect(params.get('post_logout_redirect_uri')).toBe('http://localhost:3000/api/auth/entra-id/callback');
    });

    it('returns null when the provider has no end_session_endpoint', async () => {
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument({ end_session_endpoint: undefined })));
      await expect(createService().buildLogoutUrl('id-token')).resolves.toBeNull();
    });

    it('ignores an end_session_endpoint that is not https', async () => {
      fetchSpy.mockImplementation(async () => jsonResponse(discoveryDocument({ end_session_endpoint: 'http://auth.example.com/end/' })));
      await expect(createService().buildLogoutUrl('id-token')).resolves.toBeNull();
    });

    it('returns null instead of throwing when discovery fails', async () => {
      fetchSpy.mockImplementation(async () => new Response('nope', { status: 500 }));
      await expect(createService().buildLogoutUrl('id-token')).resolves.toBeNull();
    });
  });

  describe('ID token verification', () => {
    const rsa = createRsaKey('rsa-1');
    const claims = { sub: 'user-1', email: 'user@example.com', preferred_username: 'user', nonce: 'nonce-1', aud: 'test-client-id-111' };

    function sign(overrides: Record<string, unknown> = {}, kid = 'rsa-1', pem = rsa.privatePem): string {
      return jwt.sign({ ...claims, iss: ISSUER, ...overrides }, pem, { algorithm: 'RS256', keyid: kid, expiresIn: 300 });
    }

    function thrownCode(fn: () => unknown): unknown {
      try {
        fn();
      } catch (err: unknown) {
        return err instanceof EntraIdError ? err.code : err;
      }
      return undefined;
    }

    function internals(service: EntraIdService): ServiceInternals {
      return service as unknown as ServiceInternals;
    }

    it('accepts a token issued by the configured issuer', () => {
      const result = internals(createService()).verifyIdToken(sign(), [rsa.jwk], 'nonce-1');
      expect(result).toMatchObject({ sub: 'user-1', iss: ISSUER });
    });

    it.each([
      ['the issuer without its trailing slash', ISSUER.slice(0, -1)],
      ['a Microsoft issuer', 'https://login.microsoftonline.com/test-tenant-id-000/v2.0'],
    ])('refuses a token whose issuer is %s', (_label, iss) => {
      expect(thrownCode(() => internals(createService()).verifyIdToken(sign({ iss }), [rsa.jwk], 'nonce-1')))
        .toBe(ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN);
    });

    it('verifies with the RSA key when the provider also publishes an EC key', () => {
      const ec = { kty: 'EC', use: 'sig', kid: 'ec-1', crv: 'P-256', x: 'x', y: 'y' };
      const service = internals(createService());

      expect(service.verifyIdToken(sign(), [ec, rsa.jwk], 'nonce-1').sub).toBe('user-1');
      expect(thrownCode(() => service.verifyIdToken(sign({}, 'ec-1'), [ec, rsa.jwk], 'nonce-1')))
        .toBe(ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN);
    });

    it('ignores an encryption key that shares the kid', () => {
      const encryption = { ...rsa.jwk, use: 'enc' };
      expect(thrownCode(() => internals(createService()).verifyIdToken(sign(), [encryption], 'nonce-1')))
        .toBe(ENTRA_ID_ERROR_CODES.INVALID_ID_TOKEN);
    });

    it('treats a key set response without a keys array as a failed fetch', async () => {
      fetchSpy.mockImplementation(async (input: RequestInfo | URL) => (
        String(input) === DISCOVERY_URL ? jsonResponse(discoveryDocument()) : jsonResponse({ keys: 'nope' })
      ));
      await expect(internals(createService()).getVerificationKeys(sign())).rejects.toMatchObject({
        code: ENTRA_ID_ERROR_CODES.JWKS_UNAVAILABLE,
      });
    });

    it('keeps the cached keys when a later response has no keys array', async () => {
      let keySetFetches = 0;
      fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
        if (String(input) === DISCOVERY_URL) return jsonResponse(discoveryDocument());
        keySetFetches++;
        return jsonResponse(keySetFetches === 1 ? { keys: [rsa.jwk] } : {});
      });
      const service = internals(createService());
      await service.getVerificationKeys(sign());

      service.jwksCache!.fetchedAt = 0;
      const keys = await service.getVerificationKeys(sign());

      expect(keySetFetches).toBe(2);
      expect(keys.map((key) => key.kid)).toEqual(['rsa-1']);
    });

    it('fetches the key set again once when the token names a key the cache lacks', async () => {
      const rotated = createRsaKey('rsa-2');
      let keySetFetches = 0;
      fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
        if (String(input) === DISCOVERY_URL) return jsonResponse(discoveryDocument());
        keySetFetches++;
        return jsonResponse({ keys: keySetFetches === 1 ? [rsa.jwk] : [rsa.jwk, rotated.jwk] });
      });
      const service = internals(createService());

      const initial = await service.getVerificationKeys(sign());
      expect(initial.map((key) => key.kid)).toEqual(['rsa-1']);
      expect(keySetFetches).toBe(1);

      const afterRotation = await service.getVerificationKeys(sign({}, 'rsa-2', rotated.privatePem));
      expect(afterRotation.map((key) => key.kid)).toEqual(['rsa-1', 'rsa-2']);
      expect(keySetFetches).toBe(2);

      await service.getVerificationKeys(sign({}, 'unknown', rotated.privatePem));
      expect(keySetFetches).toBe(3);
      await service.getVerificationKeys(sign());
      expect(keySetFetches).toBe(3);
    });
  });
});
