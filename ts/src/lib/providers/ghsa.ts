/**
 * GitHub Security Advisories (GHSA) IoC Provider
 * Integration with the GitHub Advisory Database REST API (GET /advisories)
 *
 * The REST endpoint works without a token (60 requests/hour per IP); set
 * GITHUB_TOKEN or NULLVOID_GITHUB_TOKEN for 5,000/hour. It replaced a GraphQL
 * query that GitHub stopped accepting (`securityAdvisories` no longer takes
 * `package`/`ecosystem`) and that always failed with 403 without a token.
 */

import type {
  IoCProvider,
  IoCProviderConfig,
  IoCQueryOptions,
  IoCResponse,
  IoCResult,
  VulnerabilitySeverity,
  CVEInfo,
} from '../../types/ioc-types';
import { logger } from '../logger';
import { providerFetch } from './providerHttpClient';
import { versionInRange } from './versionRange';

/**
 * One global security advisory from GET https://api.github.com/advisories
 */
export interface GHSARestAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  html_url: string;
  summary: string;
  description: string | null;
  type?: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  identifiers?: Array<{ type: string; value: string }>;
  references?: string[];
  published_at: string;
  updated_at: string;
  withdrawn_at: string | null;
  vulnerabilities: Array<{
    package: { ecosystem: string; name: string | null } | null;
    vulnerable_version_range: string | null;
    first_patched_version: string | null;
  }> | null;
  cvss?: { vector_string: string | null; score: number | null } | null;
  cvss_severities?: {
    cvss_v3?: { vector_string: string | null; score: number | null } | null;
    cvss_v4?: { vector_string: string | null; score: number | null } | null;
  } | null;
  cwes?: Array<{ cwe_id: string; name: string }> | null;
}

const API_URL = 'https://api.github.com/advisories';
const PER_PAGE = 100;

/** Rate-limit warnings are printed once per process, not once per package. */
let rateLimitWarned = false;

/** Test hook: allow the one-time warning to fire again. */
export function resetGHSAWarnings(): void {
  rateLimitWarned = false;
}

/**
 * GitHub Security Advisories IoC Provider Implementation
 */
export class GHSAProvider implements IoCProvider {
  readonly name = 'ghsa' as const;
  readonly config: IoCProviderConfig;

  constructor(config: IoCProviderConfig) {
    this.config = config;
  }

  /**
   * Check if provider is available
   */
  isAvailable(): boolean {
    // The advisory REST API is public; a token only raises the rate limit.
    return this.config.enabled;
  }

  /**
   * Get provider health status
   */
  async getHealth(): Promise<{ healthy: boolean; message?: string }> {
    try {
      const response = await this.get(`${API_URL}?ecosystem=npm&per_page=1`);
      if (response.ok) {
        return { healthy: true };
      }
      return { healthy: false, message: await this.describeFailure(response) };
    } catch (error) {
      return {
        healthy: false,
        message: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /**
   * Query vulnerabilities for a package
   */
  async query(options: IoCQueryOptions): Promise<IoCResponse> {
    const startTime = Date.now();
    const metadata = (error?: string): IoCResponse['metadata'] => ({
      provider: this.name,
      timestamp: Date.now(),
      responseTime: Date.now() - startTime,
      fromCache: false,
      ...(error ? { error } : {}),
    });

    if (!this.isAvailable()) {
      return { results: [], metadata: metadata('Provider not enabled') };
    }

    try {
      // `affects=name@version` makes GitHub return only advisories whose
      // vulnerable range includes that version; `affects=name` returns all.
      const affects = options.version
        ? `${options.packageName}@${options.version}`
        : options.packageName;
      const perPage = Math.min(options.maxResults || PER_PAGE, PER_PAGE);
      const url =
        `${API_URL}?ecosystem=npm&affects=${encodeURIComponent(affects)}` + `&per_page=${perPage}`;

      const response = await this.get(url);
      if (!response.ok) {
        throw new Error(await this.describeFailure(response));
      }

      const body = (await response.json()) as unknown;
      const advisories = Array.isArray(body) ? (body as GHSARestAdvisory[]) : [];

      const results = advisories
        .filter((advisory) => !advisory.withdrawn_at)
        .flatMap((advisory) =>
          this.convertToIoCResults(advisory, options.packageName, options.version)
        );

      return {
        results: options.maxResults ? results.slice(0, options.maxResults) : results,
        metadata: metadata(),
      };
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error);
      if (/rate limit/i.test(errorMessage)) {
        logger.debug(`Rate limit hit for GHSA:${options.packageName}`, { error: errorMessage });
      } else {
        logger.error(`Error querying GHSA for ${options.packageName}`, { error: errorMessage });
      }
      return { results: [], metadata: metadata(errorMessage) };
    }
  }

  private get(url: string): ReturnType<typeof providerFetch> {
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (this.config.apiKey) {
      headers['Authorization'] = `Bearer ${this.config.apiKey}`;
    }
    return providerFetch(url, { headers, timeout: this.config.timeout });
  }

  /**
   * Turn a non-2xx response into an error message, warning once per process
   * when the cause is GitHub's rate limit so a scan does not silently lose
   * GHSA coverage.
   */
  private async describeFailure(
    response: Awaited<ReturnType<typeof providerFetch>>
  ): Promise<string> {
    let detail = '';
    try {
      const body = (await response.json()) as { message?: unknown } | null;
      if (body && typeof body.message === 'string') detail = body.message;
    } catch {
      // Body was not JSON; fall back to the status line.
    }

    const remaining = response.headers?.get?.('x-ratelimit-remaining');
    const rateLimited =
      response.status === 429 ||
      (response.status === 403 && (remaining === '0' || /rate limit/i.test(detail)));

    if (rateLimited) {
      if (!rateLimitWarned) {
        rateLimitWarned = true;
        logger.warn(
          this.config.apiKey
            ? 'GitHub advisory API rate limit reached; GHSA results are missing for the rest of this scan.'
            : 'GitHub advisory API rate limit reached (60 requests/hour without a token); ' +
                'GHSA results are missing for the rest of this scan. Set GITHUB_TOKEN for 5,000/hour.'
        );
      }
      return `GitHub API returned status ${response.status}: rate limit exceeded`;
    }

    return `GitHub API returned status ${response.status}: ${detail || response.statusText}`;
  }

  /**
   * Convert one advisory to IoCResults: one per affected range of the queried
   * package that includes the version (an advisory often lists sibling
   * packages too, e.g. lodash-es next to lodash).
   */
  private convertToIoCResults(
    advisory: GHSARestAdvisory,
    packageName: string,
    version?: string
  ): IoCResult[] {
    const severityMap: Record<string, VulnerabilitySeverity> = {
      critical: 'CRITICAL',
      high: 'HIGH',
      medium: 'MEDIUM',
      moderate: 'MEDIUM',
      low: 'LOW',
    };
    const severity = severityMap[advisory.severity] || 'MEDIUM';

    const cveIds = [
      ...new Set(
        [
          advisory.cve_id,
          ...(advisory.identifiers ?? []).filter((i) => i.type === 'CVE').map((i) => i.value),
        ].filter((id): id is string => Boolean(id))
      ),
    ];
    const vulnerabilityId = cveIds[0] || advisory.ghsa_id;

    const references = [
      ...new Set([
        advisory.html_url,
        ...cveIds.map((cve) => `https://nvd.nist.gov/vuln/detail/${cve}`),
        ...(advisory.references ?? []),
      ]),
    ].filter(Boolean);

    const rawCvss = advisory.cvss_severities?.cvss_v3?.score
      ? { ...advisory.cvss_severities.cvss_v3, version: '3.1' }
      : advisory.cvss_severities?.cvss_v4?.score
        ? { ...advisory.cvss_severities.cvss_v4, version: '4.0' }
        : advisory.cvss?.score
          ? { ...advisory.cvss, version: '3.1' }
          : undefined;
    const cvss =
      rawCvss && rawCvss.score && rawCvss.vector_string
        ? { version: rawCvss.version, baseScore: rawCvss.score, vector: rawCvss.vector_string }
        : undefined;

    const description = advisory.description || advisory.summary;
    const cve: CVEInfo | undefined = cveIds[0]
      ? {
          id: cveIds[0],
          description,
          publishedDate: advisory.published_at,
          modifiedDate: advisory.updated_at,
          ...(cvss ? { cvss } : {}),
          references,
        }
      : undefined;

    const results: IoCResult[] = [];
    for (const vuln of advisory.vulnerabilities ?? []) {
      if (vuln.package?.ecosystem?.toLowerCase() !== 'npm') continue;
      if (vuln.package.name !== packageName) continue;
      const range = vuln.vulnerable_version_range ?? '';
      if (version && range && !versionInRange(version, range)) continue;

      results.push({
        packageName,
        version: version || 'unknown',
        vulnerabilityId,
        title: advisory.summary,
        description,
        severity,
        ...(cvss ? { cvss } : {}),
        ...(cve ? { cve } : {}),
        affectedVersions: range,
        ...(vuln.first_patched_version ? { fixedVersions: [vuln.first_patched_version] } : {}),
        source: this.name,
        providerData: {
          ghsaId: advisory.ghsa_id,
          reviewed: advisory.type === 'reviewed',
          cwes: (advisory.cwes ?? []).map((cwe) => cwe.cwe_id),
        },
        publishedDate: advisory.published_at,
        modifiedDate: advisory.updated_at,
        references,
      });
    }
    return results;
  }
}

/**
 * Default GHSA provider configuration
 */
export const defaultGHSAConfig: IoCProviderConfig = {
  enabled: true, // the advisory REST API is public; a token raises the rate limit
  rateLimit: 60, // 60 requests per hour without auth, 5000/hour with auth
  cacheTTL: 60 * 60 * 1000, // 1 hour
  timeout: 15000, // 15 seconds
  maxRetries: 3,
  retryDelay: 1000, // 1 second
};

/**
 * Create GHSA provider factory
 */
export function createGHSAProvider(config: Partial<IoCProviderConfig> = {}): IoCProvider {
  const apiKey =
    config.apiKey || process.env['GITHUB_TOKEN'] || process.env['NULLVOID_GITHUB_TOKEN'];
  const finalConfig: IoCProviderConfig = {
    ...defaultGHSAConfig,
    ...config,
    ...(apiKey ? { apiKey } : {}),
  };

  return new GHSAProvider(finalConfig);
}
