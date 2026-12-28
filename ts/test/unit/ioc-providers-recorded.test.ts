/**
 * IoC providers against recorded HTTP responses (no network).
 * Fixtures: test/fixtures/http/*.json; harness: test/helpers/recordedHttp.ts.
 */
import { describe, it, expect, beforeEach, jest } from '@jest/globals';

jest.mock('../../src/lib/providers/fetchWithTimeout');

import { useRecordedHttp } from '../helpers/recordedHttp';
import { createNpmAdvisoriesProvider } from '../../src/lib/providers/npmAdvisories';
import { createGHSAProvider, resetGHSAWarnings } from '../../src/lib/providers/ghsa';
import { fetchWithTimeout } from '../../src/lib/providers/fetchWithTimeout';
import { logger } from '../../src/lib/logger';
import { createCVEProvider } from '../../src/lib/providers/cve';
import { createSnykProvider } from '../../src/lib/providers/snyk';
import { providerFetch } from '../../src/lib/providers/providerHttpClient';

const http = useRecordedHttp();

beforeEach(() => http.reset());

describe('npm advisories provider', () => {
  const provider = createNpmAdvisoriesProvider({ enabled: true, timeout: 1000 });
  const BULK = 'registry.npmjs.org/-/npm/v1/security/advisories/bulk';

  it('posts the package and version to the bulk endpoint and maps the advisories', async () => {
    http.on(BULK, 'npm-bulk-lodash');

    const r = await provider.query({ packageName: 'lodash', version: '4.17.15' });
    expect(http.calls).toHaveLength(1);
    expect(http.calls[0]?.method).toBe('POST');
    expect(JSON.parse(http.calls[0]?.body ?? '{}')).toEqual({ lodash: ['4.17.15'] });
    expect(r.metadata.error).toBeUndefined();

    // The fixture's last entry (<4.17.12) does not cover 4.17.15 and is dropped locally.
    expect(r.results.map((x) => x.vulnerabilityId)).toEqual([
      'GHSA-35jh-r3h4-6jhm',
      'GHSA-p6mc-m468-83gw',
      'GHSA-29mw-wpgm-hmr9',
    ]);
    expect(r.results[1]).toMatchObject({
      packageName: 'lodash',
      version: '4.17.15',
      title: 'Prototype Pollution in lodash',
      severity: 'HIGH',
      affectedVersions: '>=3.7.0 <4.17.19',
      source: 'npm',
      cvss: { baseScore: 7.4, version: '3.1' },
      references: ['https://github.com/advisories/GHSA-p6mc-m468-83gw'],
      providerData: { advisoryId: 1106920, ghsaId: 'GHSA-p6mc-m468-83gw' },
    });
    expect(r.results[2]?.severity).toBe('MEDIUM'); // "moderate"
  });

  it('returns no results when the bulk endpoint lists nothing for the version', async () => {
    http.on(BULK, { body: {} });
    const r = await provider.query({ packageName: 'lodash', version: '4.18.1' });
    expect(r.results).toEqual([]);
    expect(r.metadata.error).toBeUndefined();
  });

  it('normalises declared versions before sending them', async () => {
    http.on(BULK, { body: {} });
    await provider.query({ packageName: 'lodash', version: 'v4.17.15' });
    await provider.query({ packageName: 'lodash', version: '4.17' });
    expect(http.calls.map((c) => JSON.parse(c.body ?? '{}'))).toEqual([
      { lodash: ['4.17.15'] },
      { lodash: ['4.17.0'] },
    ]);
  });

  it('asks about every published version when no version is given', async () => {
    http.on('registry.npmjs.org/lodash', {
      body: { versions: { '4.17.11': {}, '4.17.15': {}, '4.17.21': {} } },
    });
    http.on(BULK, 'npm-bulk-lodash');

    const r = await provider.query({ packageName: 'lodash' });
    expect(http.calls[0]?.url).toBe('https://registry.npmjs.org/lodash');
    expect(JSON.parse(http.calls[1]?.body ?? '{}')).toEqual({
      lodash: ['4.17.11', '4.17.15', '4.17.21'],
    });
    // No version to filter on: everything the endpoint returned is kept.
    expect(r.results).toHaveLength(4);
    expect(r.results[3]).toMatchObject({ severity: 'CRITICAL', version: 'unknown' });
  });

  it('encodes scoped package names when listing versions', async () => {
    http.on('registry.npmjs.org/@scope%2Fpkg', 'http-404');
    const r = await provider.query({ packageName: '@scope/pkg' });
    expect(http.calls[0]?.url).toBe('https://registry.npmjs.org/@scope%2Fpkg');
    expect(r.results).toEqual([]);
    expect(http.calls).toHaveLength(1);
  });

  it('reports a 404 from the advisory endpoint as an error instead of "no advisories"', async () => {
    http.on(BULK, 'http-404');
    const r = await provider.query({ packageName: 'lodash', version: '4.17.15' });
    expect(r.results).toEqual([]);
    expect(r.metadata.error).toMatch(/404/);
  });

  it('reports other HTTP errors in metadata and returns no results', async () => {
    http.on(BULK, 'http-429');
    const r = await provider.query({ packageName: 'lodash', version: '4.17.15' });
    expect(r.results).toEqual([]);
    expect(r.metadata.error).toMatch(/429/);
  });

  it('returns nothing when disabled, without touching the network', async () => {
    const off = createNpmAdvisoriesProvider({ enabled: false });
    const r = await off.query({ packageName: 'lodash' });
    expect(r.results).toEqual([]);
    expect(http.calls).toHaveLength(0);
  });
});

describe('GHSA provider', () => {
  const REST = 'api.github.com/advisories';

  beforeEach(() => resetGHSAWarnings());

  it('queries the REST advisory API without a token and maps the advisories', async () => {
    http.on(REST, 'ghsa-rest-lodash');
    const provider = createGHSAProvider({ enabled: true, apiKey: '', timeout: 1000 });

    const r = await provider.query({ packageName: 'lodash', version: '4.17.15' });
    expect(http.calls).toHaveLength(1);
    expect(http.calls[0]?.method).toBe('GET');
    expect(http.calls[0]?.url).toBe(
      'https://api.github.com/advisories?ecosystem=npm&affects=lodash%404.17.15&per_page=100'
    );
    expect(r.metadata.error).toBeUndefined();

    // The withdrawn advisory is dropped; sibling packages (lodash-es, lodash.set…)
    // listed on the same advisories are not reported against lodash.
    expect(r.results.map((x) => x.vulnerabilityId)).toEqual(['CVE-2026-4800', 'CVE-2020-8203']);
    expect(r.results.every((x) => x.packageName === 'lodash')).toBe(true);
    expect(r.results[1]).toMatchObject({
      version: '4.17.15',
      title: 'Prototype Pollution in lodash',
      severity: 'HIGH',
      affectedVersions: '>= 3.7.0, < 4.17.19',
      fixedVersions: ['4.17.19'],
      source: 'ghsa',
      cvss: { version: '3.1', baseScore: 7.4 },
      cve: { id: 'CVE-2020-8203' },
      providerData: { ghsaId: 'GHSA-p6mc-m468-83gw', reviewed: true },
    });
    expect(r.results[1]?.references[0]).toBe('https://github.com/advisories/GHSA-p6mc-m468-83gw');
  });

  it('drops advisories whose range does not include the version', async () => {
    http.on(REST, 'ghsa-rest-lodash');
    const provider = createGHSAProvider({ enabled: true, apiKey: '', timeout: 1000 });
    const r = await provider.query({ packageName: 'lodash', version: '4.17.20' });
    expect(r.results.map((x) => x.vulnerabilityId)).toEqual(['CVE-2026-4800']);
  });

  it('sends the token as a bearer header when one is configured', async () => {
    http.on(REST, { body: [] });
    const provider = createGHSAProvider({ enabled: true, apiKey: 'ghp_test', timeout: 1000 });
    const spy = fetchWithTimeout as unknown as jest.Mock;
    await provider.query({ packageName: 'lodash' });
    const options = spy.mock.calls[spy.mock.calls.length - 1]?.[1] as {
      headers: Record<string, string>;
    };
    expect(options.headers['Authorization']).toBe('Bearer ghp_test');
    expect(http.calls[0]?.url).toContain('affects=lodash&');
  });

  it('surfaces a 403 as a rate-limit error and warns once per process', async () => {
    http.on(REST, 'ghsa-rate-limit');
    const warn = jest.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const provider = createGHSAProvider({ enabled: true, apiKey: '', timeout: 1000 });

    const r = await provider.query({ packageName: 'minimist' });
    await provider.query({ packageName: 'lodash' });
    expect(r.results).toEqual([]);
    expect(r.metadata.error).toMatch(/rate limit/i);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/GITHUB_TOKEN/);
    expect((await provider.getHealth()).healthy).toBe(false);
    warn.mockRestore();
  });
});

describe('NVD CVE provider', () => {
  it('keeps CVEs whose CPE or description names the package and drops keyword noise', async () => {
    http.on('services.nvd.nist.gov', 'nvd-node-forge');
    const provider = createCVEProvider({ enabled: true, timeout: 1000 });

    const r = await provider.query({ packageName: 'node-forge', version: '1.2.0' });
    expect(http.calls[0]?.url).toContain('keywordSearch=node-forge');
    // CVE-2019-99999 ("Total Commander ... forge file names") is a substring hit and must go.
    expect(r.results.map((x) => x.vulnerabilityId)).toEqual(['CVE-2022-24771']);
    expect(r.results[0]).toMatchObject({ severity: 'CRITICAL', source: 'cve' });
    expect(r.results[0]?.cvss?.baseScore).toBe(9.8);
    expect(r.results[0]?.references).toContain('https://nvd.nist.gov/vuln/detail/CVE-2022-24771');
  });

  // Real NVD responses that a scan pinned on unrelated npm packages: Nitro PDF, Chrome's
  // bindings, Nuxt Content, Deno and Dokploy. Each only mentions the package's name.
  it.each([
    ['nitro', '3.0.261103-rc'],
    ['bindings', '1.5.0'],
    ['better-sqlite3', '12.11.1'],
    ['typescript', '5.9.3'],
    ['libsql', '0.4.7'],
    ['nitro', undefined],
  ])('reports nothing for %s@%s when CVEs only share its name', async (packageName, version) => {
    http.on('services.nvd.nist.gov', 'nvd-name-collisions');
    const provider = createCVEProvider({ enabled: true, timeout: 1000 });
    const r = await provider.query({ packageName, ...(version ? { version } : {}) });
    expect(r.metadata.error).toBeUndefined();
    expect(r.results).toEqual([]);
  });

  it("checks the version against the package's own range, not other listed products", async () => {
    http.on('services.nvd.nist.gov', 'nvd-lodash');
    const provider = createCVEProvider({ enabled: true, timeout: 1000 });
    const idsFor = async (version: string) =>
      (await provider.query({ packageName: 'lodash', version })).results.map(
        (x) => x.vulnerabilityId
      );

    expect(await idsFor('4.17.11')).toEqual(
      expect.arrayContaining(['CVE-2019-10744', 'CVE-2021-23337'])
    );
    expect(await idsFor('4.17.15')).not.toContain('CVE-2019-10744');
    expect(await idsFor('4.17.15')).toContain('CVE-2021-23337');
    // axios CVE that mentions lodash
    expect(await idsFor('4.17.11')).not.toContain('CVE-2026-44490');
  });

  describe('CPE matching', () => {
    const query = async (
      packageName: string,
      version: string,
      criteria: string,
      range: Record<string, string> = {},
      description = 'A flaw.'
    ) => {
      http.on('services.nvd.nist.gov', {
        body: {
          vulnerabilities: [
            {
              cve: {
                id: 'CVE-2020-0001',
                descriptions: [{ lang: 'en', value: description }],
                references: [],
                configurations: [
                  {
                    nodes: [
                      { operator: 'OR', cpeMatch: [{ vulnerable: true, criteria, ...range }] },
                    ],
                  },
                ],
              },
            },
          ],
        },
      });
      const provider = createCVEProvider({ enabled: true, timeout: 1000 });
      return (await provider.query({ packageName, version })).results.length;
    };

    it.each([
      ['tar', 'cpe:2.3:a:npmjs:tar:*:*:*:*:*:node.js:*:*', 1],
      ['babel', 'cpe:2.3:a:babeljs:babel:*:*:*:*:*:nodejs:*:*', 1],
      ['tar', 'cpe:2.3:a:gnu:tar:*:*:*:*:*:*:*:*', 0],
      ['lodash', 'cpe:2.3:a:lodash:lodash-es:*:*:*:*:*:node.js:*:*', 0],
      ['lodash', 'cpe:2.3:a:lodash:other:*:*:*:*:*:node.js:*:*', 0],
      [
        '@awsui/components-react',
        'cpe:2.3:a:amazon:awsui\\/components-react:*:*:*:*:*:node.js:*:*',
        1,
      ],
      ['@acme/utils', 'cpe:2.3:a:acme:utils:*:*:*:*:*:node.js:*:*', 1],
      ['@acme/utils', 'cpe:2.3:a:other:utils:*:*:*:*:*:node.js:*:*', 0],
    ])('%s against %s gives %i', async (name, criteria, expected) => {
      expect(await query(name, '1.0.0', criteria)).toBe(expected);
    });

    it('honours a single version named in the CPE', async () => {
      const cpe = 'cpe:2.3:a:x:event-thing:3.3.6:*:*:*:*:node.js:*:*';
      expect(await query('event-thing', '3.3.6', cpe)).toBe(1);
      expect(await query('event-thing', '3.3.5', cpe)).toBe(0);
    });

    it('trusts the CPE range over a fixed version from another release line', async () => {
      const cpe = 'cpe:2.3:a:x:multi:*:*:*:*:*:node.js:*:*';
      const range = { versionStartIncluding: '2.0.0', versionEndExcluding: '2.0.5' };
      const text = 'Fixed in 1.2.3 and 2.0.5.';
      expect(await query('multi', '2.0.1', cpe, range, text)).toBe(1);
      expect(await query('multi', '2.0.5', cpe, range, text)).toBe(0);
    });
  });

  it('returns an empty result with the error recorded when NVD rate-limits', async () => {
    http.on('services.nvd.nist.gov', 'http-429');
    const provider = createCVEProvider({ enabled: true, timeout: 1000 });
    const r = await provider.query({ packageName: 'lodash' });
    expect(r.results).toEqual([]);
    expect(r.metadata.error).toMatch(/429/);
  });
});

describe('Snyk provider', () => {
  it('is unavailable without an API key and never calls the network', async () => {
    const provider = createSnykProvider({ enabled: true });
    expect(provider.isAvailable()).toBe(false);
    const r = await provider.query({ packageName: 'lodash' });
    expect(r.results).toEqual([]);
    expect(http.calls).toHaveLength(0);
  });

  it('sends the token and maps vulnerabilities with semver filtering', async () => {
    http.on('api.snyk.io/v1/vuln/npm/lodash', 'snyk-lodash');
    const provider = createSnykProvider({ enabled: true, apiKey: 'snyk-token', timeout: 1000 });

    const vulnerable = await provider.query({ packageName: 'lodash', version: '4.17.20' });
    expect(vulnerable.results).toHaveLength(1);
    expect(vulnerable.results[0]).toMatchObject({
      vulnerabilityId: 'CVE-2020-28500',
      severity: 'MEDIUM',
      source: 'snyk',
    });

    const fixed = await provider.query({ packageName: 'lodash', version: '4.17.21' });
    expect(fixed.results).toHaveLength(0);
  });
});

describe('providerFetch', () => {
  it('passes the URL and options through to fetchWithTimeout', async () => {
    http.on('example.test', { status: 200, body: { ok: true } });
    const res = await providerFetch('https://example.test/x', { timeout: 123 });
    expect(res.ok).toBe(true);
    expect(await res.json()).toEqual({ ok: true });
    expect(http.calls).toEqual([{ url: 'https://example.test/x', method: 'GET', body: undefined }]);
  });
});
