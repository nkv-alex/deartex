import type { IncomingMessage, Server, ServerResponse } from 'node:http';

declare namespace deartex {
  type Tier = 'serve' | 'challenge' | 'decoy';
  type HeadersMap = Record<string, string>;
  type PathPattern = string | RegExp;
  type WordPressSurface = 'front' | 'rest' | 'admin' | 'cron' | 'ajax' | 'xmlrpc' | 'feed' | 'asset' | 'internal';

  interface RequestProfile {
    requestId: string;
    method: string;
    url: string;
    path: string;
    query: Record<string, string>;
    queryString: string;
    headers: Record<string, string>;
    rawHeaders: string[];
    headerOrder: string[];
    httpVersion: string;
    host: string;
    ip: string;
    proto: 'http' | 'https';
    isTls: boolean;
    userAgent: string;
    cookies: Record<string, string>;
    bodyText: string;
    bodyJson: unknown;
    wordpress?: {
      surface: WordPressSurface;
      sitePath: string;
      relativePath: string;
      restRoute: string | null;
      isAdmin: boolean;
      isCron: boolean;
      isXmlRpc: boolean;
      isFeed: boolean;
      isStatic: boolean;
      isRest: boolean;
    };
    handshake: {
      tls: {
        protocol: string | null;
        cipher: string | null;
        cipherVersion: string | null;
        alpn: string | null;
        sni: string | null;
        reused: boolean | null;
      } | null;
      ja3: string | null;
      ja3Hash: string | null;
      ja4: string | null;
      h2: { settings: Record<string, unknown> | null; hash: string | null } | null;
      source: 'socket' | 'headers' | 'option' | 'none';
    };
  }

  interface DetectorFinding {
    detector: string;
    points: number;
    weight?: number;
    weightedPoints?: number;
    tags: string[];
    reasons: string[];
    classes: string[];
    evidence: Record<string, unknown>;
  }

  interface Analysis {
    requestId: string;
    canary: string;
    tier: Tier;
    score: number;
    tags: string[];
    reasons: string[];
    classes: string[];
    detectors: Record<string, DetectorFinding>;
    findings: Record<string, DetectorFinding>;
    clearance: { valid: boolean; reason: string; exp?: number | null };
    reputation: { flagged: boolean; reason?: string; until?: number } | null;
    allowed: boolean;
    forced: boolean;
    handshakeSource: string;
    privacy: PrivacyState;
    verifiedCrawler?: CrawlerVerification;
  }

  interface PrivacyState {
    probeAllowed: boolean;
    fingerprintingAllowed: boolean;
    respectGpc: boolean;
    consented: boolean;
    minimalSignals: boolean;
    difficulty: number;
    powBudgetMs: number;
  }

  interface CrawlerVerification {
    verified: boolean;
    crawler: string | null;
    method: 'cidr' | 'rdns+forward' | null;
    range?: string;
    ptr?: string;
  }

  interface VerifiedCrawler {
    name: string;
    cidrs: string[];
    uaPatterns: RegExp[];
    dnsSuffixes: string[];
  }

  interface Context {
    profile: RequestProfile;
    config: ResolvedConfig;
    requestId: string;
    canary: string;
    origin: string;
    now: number;
    tier: Tier;
    analysis: Analysis;
    privacy: PrivacyState;
    scope: { allowPromptInjection: boolean };
    verifiedCrawler?: CrawlerVerification;
    createRng(salt?: string): () => number;
    randomId(prefix?: string): string;
  }

  interface BrowserSignals {
    webdriver?: boolean;
    languages?: number;
    plugins?: number;
    hasChrome?: boolean;
    brands?: string[] | null;
    brandVersions?: number[] | null;
    mobile?: boolean | null;
    platform?: string;
    hardwareConcurrency?: number;
    deviceMemory?: number;
    touchPoints?: number;
    outerWidth?: number;
    outerHeight?: number;
    innerWidth?: number;
    innerHeight?: number;
    screenWidth?: number;
    screenHeight?: number;
    screenDepth?: number;
    webglVendor?: string;
    webglRenderer?: string;
    timezone?: string;
    timezoneOffset?: number;
    notificationPermission?: string | null;
    outerEqualsInner?: boolean;
    pointerMoved?: boolean;
    dwellMs?: number;
    scriptErrors?: number;
    [key: string]: unknown;
  }

  interface BrowserSignalEvaluation {
    points: number;
    tags: string[];
    reasons: string[];
    flagged: boolean;
  }

  interface Detector {
    name: string;
    detect(profile: RequestProfile, config: ResolvedConfig, state: Record<string, unknown>): Partial<DetectorFinding>;
    evaluateBrowserSignals?(signals: BrowserSignals, profile: RequestProfile, config: ResolvedConfig): BrowserSignalEvaluation;
  }

  interface Thresholds {
    challenge: number;
    decoy: number;
  }

  interface Config {
    enabled?: boolean;
    debug?: boolean;
    identify?: boolean;
    secret?: string | Buffer | null;
    trustProxy?: boolean;
    thresholds?: Partial<Thresholds>;
    detectors?: {
      webfetch?: { enabled?: boolean; weight?: number; extraUserAgents?: string[]; allowUserAgents?: string[] };
      curlJs?: { enabled?: boolean; weight?: number };
      browser?: {
        enabled?: boolean;
        weight?: number;
        probePath?: string;
        beaconPath?: string;
        flagThreshold?: number;
        reputationTtlMs?: number;
      };
      aiInput?: { enabled?: boolean; weight?: number; maxScanBytes?: number; extraPatterns?: Array<string | RegExp | { pattern: string | RegExp; points?: number }> };
      handshake?: {
        enabled?: boolean;
        weight?: number;
        trustHeaders?: boolean;
        headerNames?: { ja3?: string; ja3Hash?: string; ja4?: string; h2?: string };
        h2Profiles?: Record<string, Record<string, unknown>>;
        fingerprintDb?: { ja3?: Record<string, unknown>; ja4?: Record<string, unknown> };
      };
    };
    challenge?: {
      enabled?: boolean;
      cookieName?: string;
      vidCookieName?: string;
      scriptPath?: string;
      verifyPath?: string;
      difficulty?: number;
      ttlMs?: number;
      nonceTtlMs?: number;
      bindUserAgent?: boolean;
      bindIp?: boolean;
      saveDataDifficulty?: number;
      mobileMaxDifficulty?: number;
      maxPowBudgetMs?: number;
    };
    seo?: {
      enabled?: boolean;
      verifyDns?: boolean;
      dnsTimeoutMs?: number;
      cacheTtlMs?: number;
      negativeCacheTtlMs?: number;
      extraCidrs?: string[];
      extraDomains?: string[];
      strictEquivalence?: boolean;
    };
    privacy?: {
      enabled?: boolean;
      requireConsent?: boolean;
      consentCookie?: string;
      consentTtlMs?: number;
      consentPath?: string;
      respectGpc?: boolean;
      minimizeFingerprinting?: boolean;
    };
    scope?: {
      requireAttestation?: boolean;
      attestOwnership?: boolean;
      allowedHosts?: string[];
      onOutOfScope?: 'passive' | 'error';
      thirdPartyPromptInjection?: boolean;
    };
    transform?: {
      html?: boolean;
      prompt?: boolean;
      metadata?: boolean;
      probe?: boolean;
      applyOnServe?: boolean;
      maxHtmlBytes?: number;
    };
    htmlInjection?: { level?: 'light' | 'standard' | 'aggressive' };
    promptInjection?: {
      enabled?: boolean;
      intensity?: 'light' | 'standard' | 'aggressive';
      languages?: string[];
      canaryPrefix?: string;
      honeypotPath?: string;
      decoyHost?: string | null;
      channels?: Record<string, boolean>;
    };
    metadata?: {
      enabled?: boolean;
      canaryPrefix?: string;
      honeypotPath?: string;
      jsonLd?: boolean;
      metaTags?: boolean;
      linkTags?: boolean;
      headers?: boolean;
      decoyHeaders?: Record<string, string>;
      extraMeta?: Array<{ name: string; content: string }>;
    };
    decoy?: {
      enabled?: boolean;
      status?: number;
      siteName?: string;
      theme?: 'portal' | 'shop' | 'docs' | string;
      fakeRecords?: number;
      apiPrefix?: string;
    };
    tarpit?: { enabled?: boolean; minDelayMs?: number; maxDelayMs?: number };
    reputation?: { enabled?: boolean; maxEntries?: number; ttlMs?: number };
    exclusions?: { paths?: PathPattern[]; methods?: string[] };
    allow?: { userAgents?: PathPattern[]; paths?: PathPattern[]; ips?: string[] };
    database?: DatabaseAdapter | null;
    onEvent?: ((event: Record<string, unknown>) => void) | null;
    wordpress?: {
      sitePath?: string;
      restApiPath?: string;
      excludeWpCron?: boolean;
      excludeAdminAjax?: boolean;
      proxy?: { upstream?: string | null; timeoutMs?: number };
      bridge?: {
        enabled?: boolean;
        path?: string;
        transformPath?: string;
        secret?: string | null;
        allowedIps?: string[];
        clockSkewMs?: number;
        maxBodyBytes?: number;
      };
    };
  }

  interface DatabaseClientIdentity {
    /** HMAC-SHA256 of IP + User-Agent; stable while both and the configured secret remain unchanged. */
    clientKey: string;
    /** Present for allowlist checks only; avoid persisting unless required by your policy. */
    ip?: string;
    host?: string;
  }

  interface DatabaseSuspicionRecord extends DatabaseClientIdentity {
    score: number;
    tier: 'challenge' | 'decoy';
    tags: string[];
    expiresAt: number;
  }

  interface DatabaseReputation {
    flagged: boolean;
    expiresAt?: number;
  }

  interface DatabaseAdapter {
    /** Return true to bypass detection and serve the application response unchanged. */
    isAllowlisted?(identity: DatabaseClientIdentity): boolean | Promise<boolean>;
    /** Return a flagged record to force subsequent requests into the decoy tier. */
    getReputation?(identity: DatabaseClientIdentity): DatabaseReputation | null | Promise<DatabaseReputation | null>;
    /** Persist challenge/decoy decisions; use an upsert keyed by clientKey. */
    recordSuspicion?(record: DatabaseSuspicionRecord): void | Promise<void>;
  }

  interface ResolvedConfig extends Required<Omit<Config, 'secret' | 'onEvent'>> {
    secret: string;
    onEvent: ((event: Record<string, unknown>) => void) | null;
    __generatedSecret?: boolean;
    detectors: Required<NonNullable<Config['detectors']>>;
    challenge: Required<NonNullable<Config['challenge']>>;
    seo: Required<NonNullable<Config['seo']>>;
    privacy: Required<NonNullable<Config['privacy']>>;
    scope: Required<NonNullable<Config['scope']>>;
    transform: Required<NonNullable<Config['transform']>>;
    metadata: Required<NonNullable<Config['metadata']>>;
    promptInjection: Required<NonNullable<Config['promptInjection']>>;
    decoy: Required<NonNullable<Config['decoy']>>;
    thresholds: Thresholds;
  }

  interface AnalyzeOptions {
    body?: unknown;
    handshake?: Partial<RequestProfile['handshake']> & { h2?: unknown };
    now?: number;
    forceTier?: Tier;
    requestId?: string;
    skipAllow?: boolean;
    extraTags?: string[];
    extraReasons?: string[];
    verifiedCrawler?: CrawlerVerification;
    databaseAllowlisted?: boolean;
    databaseReputation?: DatabaseReputation;
  }

  interface BuiltResponse {
    status: number;
    headers: Record<string, string | string[]>;
    body: Buffer;
    contentType: 'html' | 'json';
  }

  interface ChallengeResult extends BuiltResponse {
    challenge: { nonce: string; difficulty: number; vid: string; vidIsNew: boolean; cookies: string[] };
    cookies: string[];
  }

  interface VerifyResult {
    ok: boolean;
    status: number;
    flagged?: boolean;
    reason?: string;
    token?: string;
    cookie?: string;
    cookies?: string[];
    expiresAt?: number;
    points?: number;
    tags?: string[];
    reasons?: string[];
  }

  interface BeaconResult {
    ok: boolean;
    flagged: boolean;
    reason?: string;
    points?: number;
    tags?: string[];
    reasons?: string[];
  }

  interface Core {
    config: ResolvedConfig;
    reputation: { flag(key: string, reason?: string, ttlMs?: number): void; get(key: string): unknown; isFlagged(key: string): boolean; unflag(key: string): void; clear(): void; readonly size: number };
    metrics: Record<string, number>;
    middleware: Middleware;
    handle: Middleware;
    analyze(req: IncomingMessage | Record<string, unknown>, options?: AnalyzeOptions): Context;
    analyzeProfile(profile: RequestProfile, options?: AnalyzeOptions): Context;
    buildProfile(req: IncomingMessage | Record<string, unknown>, options?: { body?: unknown; handshake?: unknown; requestId?: string }): RequestProfile;
    issueChallenge(ctx: Context): ChallengeResult;
    handleVerify(profile: RequestProfile, body: Record<string, unknown>): VerifyResult;
    handleBeacon(profile: RequestProfile, body: Record<string, unknown>): BeaconResult;
    handleConsent(profile: RequestProfile, body: Record<string, unknown>): { ok: boolean; reason?: string; cookie?: string };
    isHostAllowed(host: string): boolean;
    transformHtml(html: string, ctx: Context): string;
    transformHeaders(headers: Record<string, unknown>, ctx: Context): Record<string, unknown>;
    buildDecoyResponse(ctx: Context, options?: { json?: boolean }): BuiltResponse;
    buildChallengeResponse(ctx: Context, challenge: Record<string, unknown>): BuiltResponse;
    probeScript(ctx?: Pick<Context, 'privacy'>): string;
    challengeScript(ctx?: Pick<Context, 'privacy'>): string;
    emit(event: Record<string, unknown>): void;
    getMetrics(): Record<string, number>;
    reset(): void;
  }

  interface Middleware {
    (req: IncomingMessage, res: ServerResponse, next?: (err?: unknown) => void): void;
    core: Core;
    config: ResolvedConfig;
    analyze: Core['analyze'];
    analyzeProfile: Core['analyzeProfile'];
    buildProfile: Core['buildProfile'];
    issueChallenge: Core['issueChallenge'];
    handleVerify: Core['handleVerify'];
    handleBeacon: Core['handleBeacon'];
    handleConsent: Core['handleConsent'];
    transformHtml: Core['transformHtml'];
    transformHeaders: Core['transformHeaders'];
    buildDecoyResponse: Core['buildDecoyResponse'];
    reset(): void;
    getMetrics(): Record<string, number>;
  }
}

declare function deartex(userConfig?: deartex.Config): deartex.Middleware;

declare namespace deartex {
  function create(userConfig?: Config): Middleware;
  function express(userConfig?: Config): Middleware;
  function connect(userConfig?: Config): Middleware;
  function createCore(userConfig?: Config): Core;
  function resolveConfig(userConfig?: Config): ResolvedConfig;
  function buildProfile(req: IncomingMessage | Record<string, unknown>, config: ResolvedConfig, options?: Record<string, unknown>): RequestProfile;
  const DEFAULTS: Config;
  const version: string;
  const challenge: {
    fnv1a32(input: string): number;
    verifyPow(nonce: string, answer: string | number, difficulty: number): boolean;
    buildChallengeNonce(secret: string | Buffer, payload: Record<string, unknown>): string;
    verifyChallengeNonce(nonce: string, secret: string | Buffer, options?: Record<string, unknown>): boolean;
    challengeNonceDifficulty(nonce: string): number | null;
    solvePow(nonce: string, difficulty: number, maxIterations?: number): number | null;
    issueClearanceToken(secret: string | Buffer, payload: Record<string, unknown>): string;
    verifyClearanceToken(token: string, secret: string | Buffer, options?: Record<string, unknown>): { valid: boolean; reason?: string; payload?: Record<string, unknown> };
    [key: string]: unknown;
  };
  const seo: {
    VERIFIED_CRAWLERS: VerifiedCrawler[];
    isInVerifiedRange(ip: string, config?: Config['seo']): { verified: boolean; crawler: string | null; range: string | null };
    matchesCrawlerUserAgent(userAgent: string, config?: Config['seo']): VerifiedCrawler | null;
    verifyCrawlerSync(request: { ip: string; userAgent: string }, config?: Config['seo']): CrawlerVerification;
    verifyCrawlerDns(
      request: { ip: string; userAgent: string },
      config?: Config['seo'],
      resolver?: {
        reverse(ip: string): Promise<string[]>;
        resolve4(host: string): Promise<string[]>;
        resolve6(host: string): Promise<string[]>;
      }
    ): Promise<CrawlerVerification>;
    createCrawlerCache(ttlMs: number, negativeTtlMs: number): { get(key: string): CrawlerVerification | null; set(key: string, value: CrawlerVerification): void; clear(): void };
  };
  const privacy: {
    hasConsent(profile: RequestProfile, config: ResolvedConfig): boolean;
    respectsGpc(profile: RequestProfile, config: ResolvedConfig): boolean;
    evaluatePrivacy(profile: RequestProfile, config: ResolvedConfig): PrivacyState;
    serializeConsentCookie(config: ResolvedConfig, profile: RequestProfile, value?: 'granted' | 'revoked'): string;
  };
  const transformers: Record<string, unknown>;
  const clientScripts: {
    buildProbeScript(config: ResolvedConfig, options?: { minimal?: boolean }): string;
    buildChallengeScript(config: ResolvedConfig, options?: { minimal?: boolean; difficulty?: number; powBudgetMs?: number }): string;
  };
  const detectors: {
    webfetch: Detector;
    curlJs: Detector;
    browser: Detector & { evaluateBrowserSignals(signals: BrowserSignals, profile: RequestProfile, config: ResolvedConfig): BrowserSignalEvaluation };
    aiInput: Detector;
    handshake: Detector;
  };
  const tlsFingerprint: Record<string, unknown>;

  interface WordPressBridgeRequest {
    method?: string;
    url?: string;
    path?: string;
    headers?: Record<string, string | string[]>;
    rawHeaders?: string[];
    ip?: string;
    proto?: 'http' | 'https';
    cookies?: Record<string, string>;
    body?: unknown;
    query?: Record<string, string>;
  }

  interface WordPressBridgePayload {
    request: WordPressBridgeRequest;
    requestId?: string;
    html?: string;
    now?: number;
  }

  interface WordPressDecision {
    ok: boolean;
    tier: Tier;
    score: number;
    tags: string[];
    reasons: string[];
    requestId: string;
    canary: string;
    status: number;
    headers: Record<string, string | string[]>;
    body: string;
    scripts: { probe: string; challenge: string };
  }

  interface WordPressTransformResult {
    ok: boolean;
    tier: Tier;
    html?: string;
    headers?: Record<string, string | string[]>;
    status?: number;
    body?: string;
  }

  interface WordPressGuard extends Middleware {
    core: Core;
    config: ResolvedConfig;
    wordpress: NonNullable<Config['wordpress']>;
    decisionService: Middleware;
  }

  interface WordPressProxy extends (req: IncomingMessage, res: ServerResponse) => void {
    core: Core;
    guard: WordPressGuard;
    config: ResolvedConfig;
    upstream: URL;
  }

  interface WordPressBridgeServer {
    server: Server;
    guard: WordPressGuard;
    host: string;
    port: number;
  }

  const wordpress: {
    WORDPRESS_DEFAULTS: Config;
    WP_SURFACES: Record<string, WordPressSurface>;
    resolveWordPressConfig(userConfig?: Config): ResolvedConfig;
    buildWordPressProfile(req: IncomingMessage | Record<string, unknown>, config: ResolvedConfig, options?: Record<string, unknown>): RequestProfile;
    profileFromBridgePayload(payload: WordPressBridgeRequest, config: ResolvedConfig, options?: Record<string, unknown>): RequestProfile;
    signBridgeRequest(payload: WordPressBridgePayload, secret: string, timestampMs?: number): { ts: string; body: string; signature: string };
    verifyBridgeRequest(rawBody: string | Buffer, headers: Record<string, string | string[] | undefined>, options: {
      secret: string;
      allowedIps?: string[];
      clockSkewMs?: number;
      now?: number;
      remoteIp?: string;
      maxBodyBytes?: number;
    }): { ok: true; payload: WordPressBridgePayload; ts: number } | { ok: false; error: string };
    createDecisionService(core: Core, options?: Record<string, unknown>): Middleware;
    createBridgeClient(options: {
      url: string;
      secret: string;
      path?: string;
      transformPath?: string;
      timeoutMs?: number;
      remoteIp?: string;
    }): {
      call(path: string, payload: WordPressBridgePayload): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: unknown }>;
      decide(requestData: WordPressBridgePayload): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: WordPressDecision | Record<string, unknown> }>;
      transform(requestData: WordPressBridgePayload): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: WordPressTransformResult | Record<string, unknown> }>;
    };
    createWordPressGuard(userConfig?: Config): WordPressGuard;
    createWordPressBridgeServer(env?: Record<string, string | undefined>): WordPressBridgeServer;
    createWordPressProxy(options: {
      upstream?: string | null;
      guardConfig?: Config;
      guard?: WordPressGuard;
      timeoutMs?: number;
      preserveHost?: boolean;
      headers?: Record<string, string>;
      [key: string]: unknown;
    }): WordPressProxy;
    createCore(userConfig?: Config): Core;
  };
}

export = deartex;
