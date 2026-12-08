/**
 * ML Detection scaffold
 *
 * Lightweight threat scoring from timeline + pattern + commit-pattern features.
 * Supports rule-based weights, commit pattern analysis, and pluggable ML model
 * (external API or local Node module).
 */

import * as path from 'path';
import * as http from 'http';
import * as https from 'https';
import { DEPENDENCY_CONFUSION_CONFIG } from './config';
import { ML_FEATURE_SCHEMA_VERSION } from './mlFeatureKeys';
import { resolveEmbeddedMlServiceUrl } from './embeddedModel';
import { analyzeTimeline } from './timelineAnalysis';
import {
  analyzeCommitPatterns,
  commitPatternAnomalyScore,
  type CommitPatterns,
} from './commitPatternAnalysis';
import type { NlpAnalysisResult } from './nlpAnalysis';
import type { CommunityAnalysisResult } from './communityAnalysis';
import { PUBLISH_HISTORY_FEATURE_KEYS, type PublishHistoryFeatures } from './publishHistory';

const DEFAULT_ML_WEIGHTS: Record<string, number> = {
  timelineAnomaly: 0.4,
  scopePrivate: 0.15,
  suspiciousPatterns: 0.15,
  lowActivityRecent: 0.08,
  commitPatternAnomaly: 0.08,
  nlpSecurityScore: 0.08,
  crossPackageAnomaly: 0.03,
  behavioralAnomaly: 0.03,
  reviewSecurityScore: 0.05,
  popularityScore: 0.02,
  trustScore: 0.05,
};

const ML_CFG =
  (DEPENDENCY_CONFUSION_CONFIG as { ML_DETECTION?: MLDetectionConfig }).ML_DETECTION ?? {};
const ML_ENABLED = ML_CFG.ML_SCORING !== false;
const ANOMALY_THRESHOLD = ML_CFG.ML_ANOMALY_THRESHOLD ?? 0.7;
const ML_WEIGHTS = ML_CFG.ML_WEIGHTS ?? DEFAULT_ML_WEIGHTS;
const ML_MODEL_URL = ML_CFG.ML_MODEL_URL || null;
const ML_ENSEMBLE_URL = ML_CFG.ML_ENSEMBLE_URL || null;
const ML_MODEL_PATH = ML_CFG.ML_MODEL_PATH || null;
const ML_EXPLAIN = ML_CFG.ML_EXPLAIN === true;
const COMMIT_PATTERN_ENABLED = ML_CFG.COMMIT_PATTERN_ANALYSIS !== false;
const MODEL_TIMEOUT = ML_CFG.MODEL_TIMEOUT ?? 15000;
const PREDICTIVE_THRESHOLD = ML_CFG.ML_PREDICTIVE_THRESHOLD ?? 0.4;

/** One-time schema version check against the remote ML service */
let schemaVersionChecked = false;
async function checkSchemaVersionOnce(serviceUrl: string): Promise<void> {
  if (schemaVersionChecked) return;
  schemaVersionChecked = true;
  try {
    const infoUrl = serviceUrl.replace(/\/$/, '') + '/model-info';
    const u = new URL(infoUrl);
    const mod = u.protocol === 'https:' ? https : http;
    await new Promise<void>((resolve) => {
      const req = mod.get(
        {
          hostname: u.hostname,
          port: u.port || (u.protocol === 'https:' ? 443 : 80),
          path: u.pathname,
          timeout: 15000,
        },
        (res) => {
          let data = '';
          res.on('data', (chunk) => (data += chunk));
          res.on('end', () => {
            try {
              const info = JSON.parse(data) as { feature_schema_version?: number };
              const serverVersion = info.feature_schema_version;
              if (serverVersion != null && serverVersion !== ML_FEATURE_SCHEMA_VERSION) {
                console.warn(
                  `[mlDetection] Feature schema version mismatch: scanner has v${ML_FEATURE_SCHEMA_VERSION}, ` +
                    `ML service at ${serviceUrl} has v${serverVersion}. ` +
                    'Scores may be inaccurate. Retrain or redeploy to align versions.'
                );
              }
            } catch {
              /* non-JSON or empty response, ignore */
            }
            resolve();
          });
        }
      );
      req.on('error', () => resolve());
      req.on('timeout', () => {
        req.destroy();
        resolve();
      });
    });
  } catch {
    /* never let a version check crash the scanner */
  }
}

export interface MLDetectionConfig {
  ML_SCORING?: boolean;
  ML_ANOMALY_THRESHOLD?: number;
  ML_WEIGHTS?: Record<string, number>;
  ML_MODEL_URL?: string | null;
  ML_ENSEMBLE_URL?: string | null;
  ML_MODEL_PATH?: string | null;
  BEHAVIORAL_MODEL_URL?: string | null;
  ML_EXPLAIN?: boolean;
  COMMIT_PATTERN_ANALYSIS?: boolean;
  MODEL_TIMEOUT?: number;
  ML_PREDICTIVE_THRESHOLD?: number;
}

export interface FeatureVector {
  daysDifference: number;
  recentCommitCount: number;
  scopePrivate: number;
  suspiciousPatternsCount: number;
  timelineAnomaly: number;
  registryIsNpm: number;
  authorCount?: number;
  totalCommitCount?: number;
  dominantAuthorShare?: number;
  commitPatternAnomaly?: number;
  branchCount?: number;
  recentCommitCount90d?: number;
  messageAnomalyScore?: number;
  diffAnomalyScore?: number;
  nlpSecurityScore?: number;
  nlpSuspiciousCount?: number;
  crossPackageAnomaly?: number;
  behavioralAnomaly?: number;
  reviewSecurityScore?: number;
  popularityScore?: number;
  trustScore?: number;
  // Publish-history features (feature schema v2), see publishHistory.ts
  versionCount?: number;
  publishSpanDays?: number;
  firstToSecondVersionHours?: number;
  versionsPerWeek?: number;
  ageAtReferenceDays?: number;
  nameLength?: number;
  nameEntropy?: number;
  nameDigitRatio?: number;
  nameSeparatorCount?: number;
}

export interface MLDetectionParams {
  creationDate?: Date | string | null;
  registryCreated?: Date | string | null;
  firstCommitDate?: Date | string | null;
  recentCommitCount?: number;
  scopeType?: 'PRIVATE' | 'PUBLIC' | 'UNKNOWN' | null;
  suspiciousPatternsCount?: number;
  registryName?: string | null;
  packagePath?: string;
  commitPatterns?: CommitPatterns | null;
  nlpResult?: NlpAnalysisResult | null;
  crossPackageAnomaly?: number | null;
  behavioralAnomaly?: number | null;
  communityResult?: CommunityAnalysisResult | null;
  trustScore?: number | null;
  /** Registry publish-history features; computed from the registry `time` map */
  publishHistory?: PublishHistoryFeatures | null;
}

export interface MLDetectionResult {
  enabled: boolean;
  anomalyScore: number;
  threatScore: number;
  aboveThreshold: boolean;
  predictiveScore: number;
  predictiveRisk: boolean;
  features: FeatureVector;
  modelUsed: boolean;
  /** Human-readable reasons when explain requested and model supports it */
  reasons?: string[];
  /** Feature importance when explain requested */
  importance?: Record<string, number>;
}

/**
 * Build a feature vector for a package (for rule-based or ML model)
 */
export function buildFeatureVector(
  params: MLDetectionParams & {
    daysDifference?: number | null | undefined;
    registryCreated?: Date | string | null | undefined;
    creationDate?: Date | string | null | undefined;
  }
): FeatureVector {
  const {
    daysDifference = null,
    recentCommitCount = 0,
    scopeType = null,
    suspiciousPatternsCount = 0,
    registryName = null,
    commitPatterns = null,
    nlpResult = null,
    crossPackageAnomaly = null,
    behavioralAnomaly = null,
    communityResult = null,
    trustScore = null,
    publishHistory = null,
  } = params;
  const timeline = analyzeTimeline({
    registryCreated: params.registryCreated ?? params.creationDate ?? null,
    firstCommitDate: params.firstCommitDate ?? null,
    recentCommitCount,
    scopeType: scopeType ?? null,
  });
  const features: FeatureVector = {
    daysDifference: daysDifference ?? timeline.daysDifference ?? 365,
    recentCommitCount,
    scopePrivate: scopeType === 'PRIVATE' ? 1 : 0,
    suspiciousPatternsCount,
    timelineAnomaly: timeline.anomalyScore,
    registryIsNpm: registryName === 'npm' ? 1 : 0,
  };
  if (commitPatterns) {
    features.authorCount = commitPatterns.authorCount ?? 0;
    features.totalCommitCount = commitPatterns.totalCommitCount ?? 0;
    features.dominantAuthorShare = commitPatterns.dominantAuthorShare ?? 0;
    features.commitPatternAnomaly = commitPatternAnomalyScore(commitPatterns);
    features.branchCount = commitPatterns.branchCount ?? 0;
    features.recentCommitCount90d = commitPatterns.recentCommitCount90d ?? 0;
    if (commitPatterns.messageAnomalyScore != null)
      features.messageAnomalyScore = commitPatterns.messageAnomalyScore;
    if (commitPatterns.diffAnomalyScore != null)
      features.diffAnomalyScore = commitPatterns.diffAnomalyScore;
  }
  if (nlpResult) {
    features.nlpSecurityScore = nlpResult.nlpSecurityScore ?? nlpResult.securityScore ?? 0;
    features.nlpSuspiciousCount =
      nlpResult.nlpSuspiciousCount ?? nlpResult.suspiciousPhrases?.length ?? 0;
  }
  if (crossPackageAnomaly != null) features.crossPackageAnomaly = crossPackageAnomaly;
  if (behavioralAnomaly != null) features.behavioralAnomaly = behavioralAnomaly;
  if (communityResult) {
    features.reviewSecurityScore = 1 - (communityResult.reviewSecurityScore ?? 0.5);
    features.popularityScore = 1 - (communityResult.popularityScore ?? 0.5);
  }
  if (trustScore != null) features.trustScore = 1 - trustScore;
  if (publishHistory) {
    for (const key of PUBLISH_HISTORY_FEATURE_KEYS) {
      const v = publishHistory[key];
      if (typeof v === 'number' && Number.isFinite(v)) features[key] = v;
    }
  }
  return features;
}

/**
 * Compute a single threat score (0–1) from features using configurable ML weights
 */
export function computeThreatScore(
  features: FeatureVector,
  weights: Record<string, number> = ML_WEIGHTS
): number {
  let score = 0;
  if (features.timelineAnomaly != null && weights['timelineAnomaly'])
    score += weights['timelineAnomaly'] * features.timelineAnomaly;
  if (features.scopePrivate === 1 && weights['scopePrivate']) score += weights['scopePrivate'];
  if (features.suspiciousPatternsCount > 0 && weights['suspiciousPatterns'])
    score += Math.min(
      weights['suspiciousPatterns'],
      0.1 * features.suspiciousPatternsCount * (weights['suspiciousPatterns'] / 0.2)
    );
  if (
    weights['lowActivityRecent'] &&
    features.recentCommitCount < 5 &&
    features.daysDifference < 30
  )
    score += weights['lowActivityRecent'];
  if (features.commitPatternAnomaly != null && weights['commitPatternAnomaly'])
    score += weights['commitPatternAnomaly'] * features.commitPatternAnomaly;
  if (features.nlpSecurityScore != null && weights['nlpSecurityScore'])
    score += weights['nlpSecurityScore'] * features.nlpSecurityScore;
  if (features.crossPackageAnomaly != null && weights['crossPackageAnomaly'])
    score += weights['crossPackageAnomaly'] * features.crossPackageAnomaly;
  if (features.behavioralAnomaly != null && weights['behavioralAnomaly'])
    score += weights['behavioralAnomaly'] * features.behavioralAnomaly;
  if (features.reviewSecurityScore != null && weights['reviewSecurityScore'])
    score += weights['reviewSecurityScore'] * features.reviewSecurityScore;
  if (features.popularityScore != null && weights['popularityScore'])
    score += weights['popularityScore'] * features.popularityScore;
  if (features.trustScore != null && weights['trustScore'])
    score += weights['trustScore'] * features.trustScore;
  return Math.min(1, score);
}

/**
 * Call external ML model API (POST features, expect { score: 0-1 })
 * When explain is true, sends { features, explain: true } and may receive { score, reasons?, importance? }
 */
function fetchModelScoreFromUrl(
  url: string,
  features: FeatureVector,
  timeout: number = MODEL_TIMEOUT,
  explain: boolean = false
): Promise<{ score: number | null; reasons?: string[]; importance?: Record<string, number> }> {
  return new Promise((resolve) => {
    const payload = JSON.stringify({ features, explain });
    const u = new URL(url);
    const options = {
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        'User-Agent': 'NullVoid-Security-Scanner/2.0',
      },
      timeout,
    };
    const protocol = u.protocol === 'https:' ? https : http;
    const req = protocol.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        try {
          const json = data ? JSON.parse(data) : null;
          const score = json != null && typeof json.score === 'number' ? json.score : null;
          const clamped = score != null ? Math.max(0, Math.min(1, score)) : null;
          resolve({
            score: clamped,
            reasons: Array.isArray(json?.reasons) ? json.reasons : undefined,
            importance:
              json?.importance && typeof json.importance === 'object' ? json.importance : undefined,
          });
        } catch {
          resolve({ score: null });
        }
      });
    });
    req.on('error', () => resolve({ score: null }));
    req.setTimeout(timeout, () => {
      req.destroy();
      resolve({ score: null });
    });
    req.write(payload);
    req.end();
  });
}

function normalizeModelBaseUrl(url: string): string {
  const trimmed = url.replace(/\/$/, '');
  if (trimmed.endsWith('/score')) return trimmed.slice(0, -'/score'.length);
  return trimmed;
}

function fetchModelExplainFromUrl(
  url: string,
  features: FeatureVector,
  timeout: number = MODEL_TIMEOUT
): Promise<{ reasons?: string[]; importance?: Record<string, number> }> {
  return new Promise((resolve) => {
    const explainUrl = `${normalizeModelBaseUrl(url)}/explain`;
    const payload = JSON.stringify({ features });
    const u = new URL(explainUrl);
    const options = {
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        'User-Agent': 'NullVoid-Security-Scanner/2.0',
      },
      timeout,
    };
    const protocol = u.protocol === 'https:' ? https : http;
    const req = protocol.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        try {
          const json = data ? JSON.parse(data) : {};
          const reasons = Array.isArray(json?.reasons) ? (json.reasons as string[]) : undefined;
          let importance: Record<string, number> | undefined;
          if (json?.importance && typeof json.importance === 'object') {
            importance = json.importance as Record<string, number>;
          } else if (json?.contributions && typeof json.contributions === 'object') {
            importance = json.contributions as Record<string, number>;
          }
          const result: { reasons?: string[]; importance?: Record<string, number> } = {};
          if (reasons) result.reasons = reasons;
          if (importance) result.importance = importance;
          resolve(result);
        } catch {
          resolve({});
        }
      });
    });
    req.on('error', () => resolve({}));
    req.setTimeout(timeout, () => {
      req.destroy();
      resolve({});
    });
    req.write(payload);
    req.end();
  });
}

/**
 * Call local ML model module (exports score(features) => number)
 */
async function getModelScoreFromPath(
  modulePath: string,
  features: FeatureVector
): Promise<number | null> {
  try {
    const { createRequire } = await import('module');
    const requireMod = createRequire(require.resolve('./config'));
    const absPath = path.isAbsolute(modulePath)
      ? modulePath
      : path.resolve(process.cwd(), modulePath);
    const mod = requireMod(absPath) as {
      score?: (f: FeatureVector) => number;
      predict?: (f: FeatureVector) => number;
      default?: (f: FeatureVector) => number;
    };
    const fn = mod.score ?? mod.predict ?? mod.default;
    if (typeof fn !== 'function') return null;
    const score = fn(features);
    if (typeof score !== 'number') return null;
    return Math.max(0, Math.min(1, score));
  } catch {
    return null;
  }
}

/**
 * Get threat score from configured ML model (API or local module), or null to use rule-based
 */
async function computeThreatScoreFromModel(
  features: FeatureVector
): Promise<{ score: number | null; reasons?: string[]; importance?: Record<string, number> }> {
  // An explicit ML_SERVICE_URL (the deployed scorer) wins over ML_MODEL_URL from .nullvoidrc,
  // which points at a local scorer for development
  const envServiceUrl = process.env['ML_SERVICE_URL']?.replace(/\/$/, '') || null;
  const modelUrl = envServiceUrl ? `${envServiceUrl}/score` : ML_MODEL_URL;
  const embeddedUrl = resolveEmbeddedMlServiceUrl();
  const activeUrl = ML_ENSEMBLE_URL ?? envServiceUrl ?? ML_MODEL_URL ?? embeddedUrl;
  if (activeUrl) await checkSchemaVersionOnce(activeUrl);
  if (ML_ENSEMBLE_URL) {
    const result = await fetchModelScoreFromUrl(
      ML_ENSEMBLE_URL,
      features,
      MODEL_TIMEOUT,
      ML_EXPLAIN
    );
    if (result.score != null) return result;
  }
  if (modelUrl) {
    const result = await fetchModelScoreFromUrl(modelUrl, features, MODEL_TIMEOUT, ML_EXPLAIN);
    if (result.score != null) return result;
  }
  if (!modelUrl && !ML_ENSEMBLE_URL && embeddedUrl) {
    // embeddedUrl is the service base URL; the scorer lives at /score
    const result = await fetchModelScoreFromUrl(
      `${embeddedUrl}/score`,
      features,
      MODEL_TIMEOUT,
      ML_EXPLAIN
    );
    if (result.score != null) return result;
  }
  if (ML_MODEL_PATH) {
    const score = await getModelScoreFromPath(ML_MODEL_PATH, features);
    if (score != null) return { score };
  }
  return { score: null };
}

/**
 * Compute a predictive risk score (0–1) from features
 */
export function computePredictiveScore(features: FeatureVector): number {
  let s = 0;
  if (features.timelineAnomaly != null) s += 0.4 * features.timelineAnomaly;
  if (features.commitPatternAnomaly != null) s += 0.25 * features.commitPatternAnomaly;
  if (features.recentCommitCount < 5 && (features.daysDifference ?? 365) < 90) s += 0.15;
  if (features.nlpSecurityScore != null) s += 0.15 * features.nlpSecurityScore;
  if (features.crossPackageAnomaly != null) s += 0.05 * features.crossPackageAnomaly;
  if (features.reviewSecurityScore != null) s += 0.05 * features.reviewSecurityScore;
  if (features.popularityScore != null) s += 0.05 * features.popularityScore;
  return Math.min(1, s);
}

/**
 * Run ML-style detection: anomaly score + threat score (rule-based or model)
 */
export async function runMLDetection(params: MLDetectionParams): Promise<MLDetectionResult> {
  const enabled = ML_ENABLED;
  let commitPatterns = params.commitPatterns ?? null;
  if (COMMIT_PATTERN_ENABLED && params.packagePath && !commitPatterns)
    commitPatterns = analyzeCommitPatterns(params.packagePath);

  const timeline = analyzeTimeline({
    registryCreated: params.creationDate ?? params.registryCreated ?? null,
    firstCommitDate: params.firstCommitDate ?? null,
    recentCommitCount: params.recentCommitCount ?? 0,
    scopeType: params.scopeType ?? null,
  });
  const buildParams: Parameters<typeof buildFeatureVector>[0] = {
    daysDifference: timeline.daysDifference ?? undefined,
    recentCommitCount: params.recentCommitCount ?? 0,
    scopeType: params.scopeType ?? null,
    suspiciousPatternsCount: params.suspiciousPatternsCount ?? 0,
    registryName: params.registryName ?? null,
    creationDate: params.creationDate ?? null,
    firstCommitDate: params.firstCommitDate ?? null,
    commitPatterns: commitPatterns ?? null,
    nlpResult: params.nlpResult ?? null,
    crossPackageAnomaly: params.crossPackageAnomaly ?? null,
    behavioralAnomaly: params.behavioralAnomaly ?? null,
    communityResult: params.communityResult ?? null,
    trustScore: params.trustScore ?? null,
    publishHistory: params.publishHistory ?? null,
  };
  const features = buildFeatureVector(buildParams);

  let threatScore: number | null = null;
  let modelUsed = false;
  let reasons: string[] | undefined;
  let importance: Record<string, number> | undefined;
  if (ML_MODEL_URL || ML_MODEL_PATH || ML_ENSEMBLE_URL) {
    const result = await computeThreatScoreFromModel(features);
    threatScore = result.score;
    if (threatScore != null) modelUsed = true;
    reasons = result.reasons;
    importance = result.importance;
    if (modelUsed && ML_EXPLAIN && !reasons?.length) {
      const explainUrl = ML_ENSEMBLE_URL || ML_MODEL_URL;
      if (explainUrl) {
        const explainResult = await fetchModelExplainFromUrl(explainUrl, features, MODEL_TIMEOUT);
        if (explainResult.reasons?.length) reasons = explainResult.reasons;
        if (explainResult.importance && Object.keys(explainResult.importance).length > 0) {
          importance = explainResult.importance;
        }
      }
    }
  }
  if (threatScore == null) threatScore = computeThreatScore(features);

  const anomalyScore = timeline.anomalyScore;
  const aboveThreshold =
    enabled && (threatScore >= ANOMALY_THRESHOLD || anomalyScore >= ANOMALY_THRESHOLD);
  const predictiveScore = computePredictiveScore(features);
  const predictiveRisk = enabled && !aboveThreshold && predictiveScore >= PREDICTIVE_THRESHOLD;
  return {
    enabled,
    anomalyScore,
    threatScore,
    aboveThreshold,
    predictiveScore,
    predictiveRisk,
    features,
    modelUsed,
    ...(reasons && { reasons }),
    ...(importance && { importance }),
  };
}

export { computeThreatScoreFromModel };
