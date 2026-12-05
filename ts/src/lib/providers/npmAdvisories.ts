/**
 * npm Security Advisories IoC Provider
 * Integration with npm's bulk security advisory API (the one `npm audit` uses)
 */

import type {
  IoCProvider,
  IoCProviderConfig,
  IoCQueryOptions,
  IoCResponse,
  IoCResult,
  VulnerabilitySeverity,
} from '../../types/ioc-types';
import { logger } from '../logger';
import { providerFetch } from './providerHttpClient';
import { versionInRange } from './versionRange';

/**
 * One advisory as returned by the bulk advisory endpoint
 * (POST /-/npm/v1/security/advisories/bulk). The old per-package listing
 * (GET advisories?package=…) was retired and now answers 404 for every
 * package, which this provider used to read as "no advisories".
 */
export interface NpmBulkAdvisory {
  id: number;
  url: string;
  title: string;
  severity: 'critical' | 'high' | 'moderate' | 'low' | 'info';
  vulnerable_versions: string;
  cwe?: string[];
  cvss?: {
    score: number;
    vectorString: string | null;
  };
}

/** Bulk response: package name to the advisories affecting the versions sent. */
type NpmBulkAdvisoriesResponse = Record<string, NpmBulkAdvisory[]>;

/** Abbreviated packument, used to list versions when the caller gave none. */
interface AbbreviatedPackument {
  versions?: Record<string, unknown>;
}

const GHSA_ID = /GHSA(-[23456789cfghjmpqrvwx]{4}){3}/;

/**
 * npm Security Advisories IoC Provider Implementation
 */
export class NpmAdvisoriesProvider implements IoCProvider {
  readonly name = 'npm' as const;
  readonly config: IoCProviderConfig;
  private readonly registryUrl = 'https://registry.npmjs.org';
  private readonly bulkUrl = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk';

  constructor(config: IoCProviderConfig) {
    this.config = config;
  }

  /**
   * Check if provider is available
   */
  isAvailable(): boolean {
    return this.config.enabled;
  }

  /**
   * Get provider health status
   */
  async getHealth(): Promise<{ healthy: boolean; message?: string }> {
    try {
      const response = await this.postBulk({});

      if (response.ok) {
        return { healthy: true };
      } else {
        return { healthy: false, message: `API returned status ${response.status}` };
      }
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
      const version = options.version ? normalizeVersion(options.version) : undefined;
      // The bulk endpoint only answers for the versions it is given. Without a
      // version, ask about every published one to get the package's history.
      const versions = version ? [version] : await this.listVersions(options.packageName);
      if (versions.length === 0) {
        return { results: [], metadata: metadata() };
      }

      const response = await this.postBulk({ [options.packageName]: versions });
      if (!response.ok) {
        throw new Error(
          `npm Advisories API returned status ${response.status}: ${response.statusText}`
        );
      }

      const data = (await response.json()) as NpmBulkAdvisoriesResponse | null;
      const listed = data?.[options.packageName];
      let advisories = Array.isArray(listed) ? listed : [];

      // The server already filters by version; check again locally so a
      // response covering more versions can never over-report.
      if (version) {
        advisories = this.filterByVersion(advisories, version);
      }

      if (options.maxResults) {
        advisories = advisories.slice(0, options.maxResults);
      }

      const results: IoCResult[] = advisories.map((advisory) =>
        this.convertToIoCResult(advisory, options.packageName, options.version)
      );

      return { results, metadata: metadata() };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error(`Error querying npm Advisories for ${options.packageName}`, { error: message });
      return { results: [], metadata: metadata(message) };
    }
  }

  private postBulk(body: Record<string, string[]>): ReturnType<typeof providerFetch> {
    return providerFetch(this.bulkUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
      timeout: this.config.timeout,
    });
  }

  /**
   * Every published version of a package (empty when it does not exist).
   */
  private async listVersions(packageName: string): Promise<string[]> {
    const url = `${this.registryUrl}/${packageName.replace('/', '%2F')}`;
    const response = await providerFetch(url, {
      headers: { Accept: 'application/vnd.npm.install-v1+json' },
      timeout: this.config.timeout,
    });
    if (response.status === 404) return [];
    if (!response.ok) {
      throw new Error(`npm registry returned status ${response.status}: ${response.statusText}`);
    }
    const doc = (await response.json()) as AbbreviatedPackument | null;
    return Object.keys(doc?.versions ?? {});
  }

  /**
   * Filter advisories by version
   */
  private filterByVersion(advisories: NpmBulkAdvisory[], version: string): NpmBulkAdvisory[] {
    return advisories.filter((advisory) => {
      if (advisory.vulnerable_versions) {
        return versionInRange(version, advisory.vulnerable_versions);
      }
      return true; // Include if no version info
    });
  }

  /**
   * Convert npm advisory to IoCResult
   */
  private convertToIoCResult(
    advisory: NpmBulkAdvisory,
    packageName: string,
    version?: string
  ): IoCResult {
    const severityMap: Record<string, VulnerabilitySeverity> = {
      critical: 'CRITICAL',
      high: 'HIGH',
      moderate: 'MEDIUM',
      low: 'LOW',
      info: 'LOW',
    };
    const severity = severityMap[advisory.severity] || 'MEDIUM';

    // Each advisory links to its GitHub advisory page; the bulk endpoint
    // carries no CVE ids, so the GHSA id is the stable identifier.
    const ghsaId = GHSA_ID.exec(advisory.url ?? '')?.[0];
    const vulnerabilityId = ghsaId || `npm-${advisory.id}`;

    const cvss =
      advisory.cvss && advisory.cvss.score > 0 && advisory.cvss.vectorString
        ? {
            version: advisory.cvss.vectorString.startsWith('CVSS:4') ? '4.0' : '3.1',
            baseScore: advisory.cvss.score,
            vector: advisory.cvss.vectorString,
          }
        : undefined;

    // The bulk endpoint returns no dates; stamp the time we saw it.
    const seen = new Date().toISOString();

    return {
      packageName,
      version: version || 'unknown',
      vulnerabilityId,
      title: advisory.title,
      description: advisory.title,
      severity,
      ...(cvss ? { cvss } : {}),
      affectedVersions: advisory.vulnerable_versions,
      source: this.name,
      providerData: {
        advisoryId: advisory.id,
        ...(ghsaId ? { ghsaId } : {}),
        cwe: advisory.cwe,
      },
      publishedDate: seen,
      modifiedDate: seen,
      references: advisory.url ? [advisory.url] : [],
    };
  }
}

/**
 * Reduce a declared version to the plain x.y.z[-pre] the bulk endpoint
 * understands ("v4.17.15" → "4.17.15", "4.17" → "4.17.0").
 */
export function normalizeVersion(version: string): string {
  const full = /(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?/.exec(version);
  if (full) return full[0];
  const partial = /(\d+)(?:\.(\d+))?/.exec(version);
  if (partial) return `${partial[1]}.${partial[2] ?? '0'}.0`;
  return version.trim();
}

/**
 * Default npm Advisories provider configuration
 */
export const defaultNpmAdvisoriesConfig: IoCProviderConfig = {
  enabled: true, // npm advisories are public, no API key needed
  rateLimit: 100, // 100 requests per minute
  cacheTTL: 60 * 60 * 1000, // 1 hour
  timeout: 10000, // 10 seconds
  maxRetries: 3,
  retryDelay: 1000, // 1 second
};

/**
 * Create npm Advisories provider factory
 */
export function createNpmAdvisoriesProvider(config: Partial<IoCProviderConfig> = {}): IoCProvider {
  const finalConfig: IoCProviderConfig = {
    ...defaultNpmAdvisoriesConfig,
    ...config,
  };

  return new NpmAdvisoriesProvider(finalConfig);
}
