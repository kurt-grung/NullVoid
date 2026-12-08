/**
 * ML_SERVICE_URL (the deployed scorer) must win over ML_MODEL_URL from .nullvoidrc,
 * which points at a local scorer for development.
 */

import { describe, it, expect, beforeAll, afterAll, jest } from '@jest/globals';
import * as http from 'http';
import type { AddressInfo } from 'net';

jest.mock('../../src/lib/config', () => {
  const actual = jest.requireActual<typeof import('../../src/lib/config')>('../../src/lib/config');
  return {
    ...actual,
    DEPENDENCY_CONFUSION_CONFIG: {
      ...actual.DEPENDENCY_CONFUSION_CONFIG,
      // Nothing listens here, like localhost:8000 on a hosted API
      ML_DETECTION: { ML_MODEL_URL: 'http://127.0.0.1:9/score', MODEL_TIMEOUT: 2000 },
    },
  };
});

describe('computeThreatScoreFromModel with ML_SERVICE_URL', () => {
  let server: http.Server;
  const paths: string[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      paths.push(req.url ?? '');
      res.setHeader('content-type', 'application/json');
      res.end(req.url === '/score' ? JSON.stringify({ score: 0.42 }) : '{}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    process.env['ML_SERVICE_URL'] = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  });

  afterAll(async () => {
    delete process.env['ML_SERVICE_URL'];
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('scores with the ML service instead of the configured local URL', async () => {
    const { buildFeatureVector, computeThreatScoreFromModel } = await import(
      '../../src/lib/mlDetection'
    );
    const features = buildFeatureVector({
      recentCommitCount: 0,
      scopeType: null,
      suspiciousPatternsCount: 0,
      registryName: 'npm',
    });
    const result = await computeThreatScoreFromModel(features);
    expect(result.score).toBe(0.42);
    expect(paths).toContain('/score');
  });
});
