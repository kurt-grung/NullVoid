/**
 * Dependency Confusion Detection Module
 *
 * Detects potential dependency confusion attacks by analyzing:
 * - Git history vs npm registry creation dates
 * - Scope ownership and namespace conflicts
 * - Package name similarity patterns
 * - Timeline-based threat indicators (enhanced timeline, ML scoring)
 */

import * as fs from 'fs';
import * as http from 'http';
import * as https from 'https';
import * as path from 'path';
import { execSync } from 'child_process';
import { gitEnv } from './commitPatternAnalysis';
import { Threat, createThreat } from '../types/core';
import { DEPENDENCY_CONFUSION_CONFIG, DETECTION_PATTERNS } from './config';
import { getPackageCreationDateMulti } from './registries';
import { publishHistoryFeatures } from './publishHistory';
import { behavioralFeaturesFromManifest, type ManifestLike } from './behavioralFeatures';
import { analyzeTimeline } from './timelineAnalysis';
import { runMLDetection } from './mlDetection';
import { runNlpAnalysis } from './nlpAnalysis';
import { runCommunityAnalysis } from './communityAnalysis';
import { getTrustScore } from './trustNetwork';
import {
  computeBehavioralAnomaly,
  computeCrossPackageAnomaly,
  type SimilarPackageStats,
} from './anomalyDetection';
import { NLP_CONFIG, COMMUNITY_CONFIG, TRUST_CONFIG } from './config';

const BEHAVIORAL_MODEL_TIMEOUT = 15000;

const PRIVATE_IP_PATTERN =
  /^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1|fd[0-9a-f]{2}:)/i;

function validateExternalUrl(urlStr: string, label: string): void {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new Error(`${label}: invalid URL "${urlStr}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label}: only http/https URLs are allowed`);
  }
  if (PRIVATE_IP_PATTERN.test(parsed.hostname)) {
    throw new Error(`${label}: requests to private/loopback addresses are not allowed`);
  }
}

async function fetchBehavioralScoreFromUrl(
  baseUrl: string,
  features: Record<string, number>,
  timeout: number = BEHAVIORAL_MODEL_TIMEOUT
): Promise<number | null> {
  const url = baseUrl.replace(/\/$/, '') + '/behavioral-score';
  return new Promise((resolve) => {
    try {
      validateExternalUrl(url, 'BEHAVIORAL_MODEL_URL');
    } catch {
      resolve(null);
      return;
    }
    const payload = JSON.stringify({ features, explain: false });
    const u = new URL(url);
    const options = {
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
      timeout,
    };
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(options, (res: http.IncomingMessage) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try {
          const json = JSON.parse(data);
          if (typeof json.score === 'number') resolve(json.score);
          else resolve(null);
        } catch {
          resolve(null);
        }
      });
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => {
      req.destroy();
      resolve(null);
    });
    req.write(payload);
    req.end();
  });
}

export interface PackageInfo {
  name: string;
  version: string;
  creationDate: string | null;
  gitHistory: GitHistory;
  analysis: PackageNameAnalysis;
}

export interface GitHistory {
  commits: Array<{ date: string; message: string; author: string }>;
  totalCommits: number;
  firstCommitDate?: Date;
  recentCommitCount?: number;
  hasGitHistory?: boolean;
  error?: string;
}

export interface PackageNameAnalysis {
  isScoped: boolean;
  scope: string | null;
  unscopedName: string;
  suspiciousPatterns: string[];
  similarityScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH';
  scopeType?: 'PRIVATE' | 'PUBLIC' | 'UNKNOWN';
}

export interface DependencyConfusionOptions {
  checkTimeline?: boolean;
  checkSimilarity?: boolean;
  checkScope?: boolean;
  checkGitActivity?: boolean;
}

export interface PackageToAnalyze {
  name: string;
  path: string;
}

export interface AnalyzeDependencyConfusionOptions {
  /**
   * Emit DEPENDENCY_CONFUSION_ML_ANOMALY and DEPENDENCY_CONFUSION_PREDICTIVE_RISK
   * threats from the ML scorer. Off by default: the dependency model sees only
   * registry publish history (held-out PR-AUC ≈ 0.69) and the behavioral model
   * has ~130 positive manifests, so their scores are weak evidence. Features
   * are still computed, so training export is unaffected.
   */
  emitMlThreats?: boolean;
}

function buildPackageFeaturesFromPackageJson(packageJsonPath: string) {
  if (!fs.existsSync(packageJsonPath)) return null;
  const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8')) as ManifestLike;
  const features = behavioralFeaturesFromManifest(pkg, packageJsonPath);
  return { ...features, hasPostinstall: features.hasPostinstall === 1, rareDependencyCount: 0 };
}

function buildSimilarPackageStatsFromFeatures(
  features: ReturnType<typeof buildPackageFeaturesFromPackageJson> | null
): SimilarPackageStats | null {
  if (!features) return null;
  const entropyProxy =
    Math.min(
      1,
      features.obfuscationMarkerCount * 0.05 +
        features.base64DecodeCount * 0.05 +
        features.evalUsageCount * 0.1
    ) || 0;
  return {
    scriptCount: features.scriptCount,
    scriptTotalLength: features.scriptTotalLength,
    dependencyCount: features.dependencyCount,
    entropyScore: entropyProxy,
  };
}

/**
 * Calculate string similarity using Levenshtein distance
 */
export function calculateSimilarity(str1: string, str2: string): number {
  const longer = str1.length > str2.length ? str1 : str2;
  const shorter = str1.length > str2.length ? str2 : str1;

  if (longer.length === 0) return 1.0;

  const distance = levenshteinDistance(longer, shorter);
  return (longer.length - distance) / longer.length;
}

/**
 * Calculate Levenshtein distance between two strings
 */
export function levenshteinDistance(str1: string, str2: string): number {
  if (str1.length === 0) return str2.length;
  if (str2.length === 0) return str1.length;

  const len1 = str1.length;
  const len2 = str2.length;
  const matrix: number[][] = Array.from({ length: len2 + 1 }, () => Array(len1 + 1).fill(0));

  for (let i = 0; i <= len2; i++) {
    matrix[i]![0] = i;
  }
  for (let j = 0; j <= len1; j++) {
    matrix[0]![j] = j;
  }

  for (let i = 1; i <= len2; i++) {
    for (let j = 1; j <= len1; j++) {
      const cost = str2.charAt(i - 1) === str1.charAt(j - 1) ? 0 : 1;
      matrix[i]![j] = Math.min(
        matrix[i - 1]![j]! + 1,
        matrix[i]![j - 1]! + 1,
        matrix[i - 1]![j - 1]! + cost
      );
    }
  }

  return matrix[len2]![len1]!;
}

/** Registry document fields the ML pipeline uses; one fetch per package per process. */
export interface RegistryPublishInfo {
  created: Date | null;
  time: Record<string, unknown>;
}

const registryPublishCache = new Map<string, Promise<RegistryPublishInfo | null>>();

/**
 * Fetch the npm registry document for a package and return its `time` map.
 * Cached per process so the dependency-confusion pass and the training export
 * share one request.
 */
export function getPackagePublishInfo(packageName: string): Promise<RegistryPublishInfo | null> {
  let pending = registryPublishCache.get(packageName);
  if (!pending) {
    pending = (async () => {
      try {
        const response = await fetch(
          `${DEPENDENCY_CONFUSION_CONFIG.REGISTRY_ENDPOINTS.npm}/${encodeURIComponent(packageName)}`
        );
        if (!response.ok) return null;
        const data = (await response.json()) as Record<string, unknown>;
        const time = (data['time'] as Record<string, unknown> | undefined) ?? {};
        const created = typeof time['created'] === 'string' ? new Date(time['created']) : null;
        return { created, time };
      } catch {
        return null;
      }
    })();
    registryPublishCache.set(packageName, pending);
  }
  return pending;
}

/** Test hook: forget cached registry documents. */
export function clearRegistryPublishCache(): void {
  registryPublishCache.clear();
}

/**
 * Get package creation date from npm registry
 */
export async function getPackageCreationDate(packageName: string): Promise<Date | null> {
  const info = await getPackagePublishInfo(packageName);
  return info?.created ?? null;
}

/**
 * Get git history for a package/directory (sync, uses execSync)
 */
export function getGitHistorySync(packagePath: string): GitHistory {
  try {
    const firstCommit = execSync('git log --reverse -1 --format="%H %ci" -- .', {
      cwd: packagePath,
      env: gitEnv(),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 10000,
    }).trim();

    if (!firstCommit) {
      return {
        commits: [],
        totalCommits: 0,
        hasGitHistory: false,
      };
    }

    const parts = firstCommit.split(/\s+/);
    const dateStr = parts.slice(1).join(' ');
    const firstCommitDate = new Date(dateStr);

    const recentCommitsStr = execSync('git log --format="%ci" --since="1 year ago" -- . | wc -l', {
      cwd: packagePath,
      env: gitEnv(),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
    }).trim();
    const recentCommitCount = parseInt(recentCommitsStr, 10) || 0;

    return {
      commits: [{ date: dateStr, message: '', author: '' }],
      totalCommits: 1,
      firstCommitDate,
      recentCommitCount,
      hasGitHistory: true,
    };
  } catch {
    return {
      commits: [],
      totalCommits: 0,
      hasGitHistory: false,
    };
  }
}

/**
 * Analyze package name for suspicious patterns
 */
export function analyzePackageName(packageName: string): PackageNameAnalysis {
  const isScoped = packageName.startsWith('@');
  const scope = isScoped ? (packageName.split('/')[0] ?? null) : null;
  const unscopedName = isScoped ? (packageName.split('/')[1] ?? packageName) : packageName;

  const suspiciousPatterns: string[] = [];

  DEPENDENCY_CONFUSION_CONFIG.SUSPICIOUS_NAME_PATTERNS.forEach((pattern, index) => {
    if (pattern.test(packageName)) {
      suspiciousPatterns.push(`Pattern ${index + 1}`);
    }
  });

  const popularPackages = DETECTION_PATTERNS.POPULAR_PACKAGES;
  let maxSimilarity = 0;
  popularPackages.forEach((popular) => {
    const similarity = calculateSimilarity(unscopedName, popular);
    if (similarity > maxSimilarity) maxSimilarity = similarity;
  });

  const riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' =
    suspiciousPatterns.length > 0 ? 'HIGH' : maxSimilarity > 0.8 ? 'MEDIUM' : 'LOW';

  let scopeType: 'PRIVATE' | 'PUBLIC' | 'UNKNOWN' = 'UNKNOWN';
  if (isScoped) {
    const isPrivateScope = DEPENDENCY_CONFUSION_CONFIG.SCOPE_PATTERNS.PRIVATE_SCOPES.some((p) =>
      p.test(packageName)
    );
    const isPublicScope = DEPENDENCY_CONFUSION_CONFIG.SCOPE_PATTERNS.PUBLIC_SCOPES.some((p) =>
      p.test(packageName)
    );
    if (isPrivateScope) scopeType = 'PRIVATE';
    else if (isPublicScope) scopeType = 'PUBLIC';
  } else {
    scopeType = 'PUBLIC';
  }

  return {
    isScoped,
    scope,
    unscopedName,
    suspiciousPatterns,
    similarityScore: maxSimilarity,
    riskLevel,
    scopeType,
  };
}

/**
 * Detect dependency confusion threats (with package path for full ML pipeline)
 */
export async function detectDependencyConfusionWithPath(
  packageName: string,
  packagePath: string,
  similarPackages: SimilarPackageStats[] = [],
  options: AnalyzeDependencyConfusionOptions = {}
): Promise<Threat[]> {
  const threats: Threat[] = [];
  const emitMlThreats = options.emitMlThreats === true;
  const mlCfg = (DEPENDENCY_CONFUSION_CONFIG as { ML_DETECTION?: { MULTI_REGISTRY?: boolean } })
    .ML_DETECTION;
  const useMultiRegistry = mlCfg?.MULTI_REGISTRY !== false;

  try {
    let creationDate: Date | null = null;
    let registryName = 'npm';

    if (useMultiRegistry) {
      const multi = await getPackageCreationDateMulti(packageName);
      if (multi?.created) {
        creationDate = multi.created;
        registryName = multi.registryName ?? 'npm';
      }
    }
    if (!creationDate) {
      creationDate = await getPackageCreationDate(packageName);
    }
    if (!creationDate) return threats;

    const gitHistory = getGitHistorySync(packagePath);
    if (!gitHistory.hasGitHistory || !gitHistory.firstCommitDate) {
      return threats;
    }

    const nameAnalysis = analyzePackageName(packageName);
    const timelineResult = analyzeTimeline({
      registryCreated: creationDate,
      firstCommitDate: gitHistory.firstCommitDate,
      recentCommitCount: gitHistory.recentCommitCount ?? 0,
      scopeType: nameAnalysis.scopeType ?? null,
    });
    const daysDifference = timelineResult.daysDifference ?? 0;
    const timelineRisk = timelineResult.riskLevel;

    let nlpResult = null;
    let communityResult = null;
    let crossPackageAnomaly: number | null = null;
    let behavioralAnomaly: number | null = null;

    let pkgFeatures: {
      scriptCount: number;
      scriptTotalLength: number;
      hasPostinstall: boolean;
      postinstallLength: number;
      preinstallLength: number;
      postuninstallLength: number;
      networkScriptCount: number;
      evalUsageCount: number;
      childProcessCount: number;
      fileSystemAccessCount: number;
      base64DecodeCount: number;
      obfuscationMarkerCount: number;
      socketDnsCount: number;
      dependencyCount: number;
      devDependencyCount: number;
      lifecycleThreatScore: number;
      lifecycleThreatCount: number;
      rareDependencyCount: number;
    } | null = null;

    try {
      const pkgPath = path.join(packagePath, 'package.json');
      const parsedFeatures = buildPackageFeaturesFromPackageJson(pkgPath);
      if (parsedFeatures) {
        pkgFeatures = parsedFeatures;
        const mlCfg = (
          DEPENDENCY_CONFUSION_CONFIG as { ML_DETECTION?: { BEHAVIORAL_MODEL_URL?: string | null } }
        ).ML_DETECTION;
        const behavioralModelUrl = mlCfg?.BEHAVIORAL_MODEL_URL;
        if (behavioralModelUrl) {
          try {
            const score = await fetchBehavioralScoreFromUrl(
              behavioralModelUrl,
              {
                scriptCount: pkgFeatures.scriptCount,
                scriptTotalLength: pkgFeatures.scriptTotalLength,
                hasPostinstall: pkgFeatures.hasPostinstall ? 1 : 0,
                postinstallLength: pkgFeatures.postinstallLength,
                preinstallLength: pkgFeatures.preinstallLength,
                postuninstallLength: pkgFeatures.postuninstallLength,
                networkScriptCount: pkgFeatures.networkScriptCount,
                evalUsageCount: pkgFeatures.evalUsageCount,
                childProcessCount: pkgFeatures.childProcessCount,
                fileSystemAccessCount: pkgFeatures.fileSystemAccessCount,
                base64DecodeCount: pkgFeatures.base64DecodeCount,
                obfuscationMarkerCount: pkgFeatures.obfuscationMarkerCount,
                socketDnsCount: pkgFeatures.socketDnsCount,
                dependencyCount: pkgFeatures.dependencyCount,
                devDependencyCount: pkgFeatures.devDependencyCount,
                lifecycleThreatScore: pkgFeatures.lifecycleThreatScore,
                lifecycleThreatCount: pkgFeatures.lifecycleThreatCount,
              },
              5000
            );
            if (score != null) behavioralAnomaly = score;
          } catch {
            behavioralAnomaly = computeBehavioralAnomaly(pkgFeatures);
          }
        } else {
          behavioralAnomaly = computeBehavioralAnomaly(pkgFeatures);
        }
        crossPackageAnomaly = computeCrossPackageAnomaly(pkgFeatures, similarPackages);
      }
    } catch {
      /* ignore */
    }

    let version = 'latest';
    try {
      const pkgPath = path.join(packagePath, 'package.json');
      if (fs.existsSync(pkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as Record<string, unknown>;
        version = (pkg['version'] as string) || 'latest';
      }
    } catch {
      /* ignore */
    }

    if (NLP_CONFIG.ENABLED) {
      try {
        nlpResult = await runNlpAnalysis(packageName, version, NLP_CONFIG);
      } catch {
        /* ignore */
      }
    }
    if (COMMUNITY_CONFIG.ENABLED) {
      try {
        communityResult = await runCommunityAnalysis(packageName, version, COMMUNITY_CONFIG);
      } catch {
        /* ignore */
      }
    }

    let trustScore: number | null = null;
    if (TRUST_CONFIG.ENABLED) {
      try {
        trustScore = await getTrustScore(packageName, version);
      } catch {
        /* ignore */
      }
    }

    const publishInfo = await getPackagePublishInfo(packageName);
    const mlResult = await runMLDetection({
      creationDate,
      publishHistory: publishInfo ? publishHistoryFeatures(packageName, publishInfo.time) : null,
      firstCommitDate: gitHistory.firstCommitDate,
      recentCommitCount: gitHistory.recentCommitCount ?? 0,
      scopeType: nameAnalysis.scopeType ?? null,
      suspiciousPatternsCount: nameAnalysis.suspiciousPatterns?.length ?? 0,
      registryName,
      packagePath,
      nlpResult,
      communityResult,
      trustScore,
      crossPackageAnomaly,
      behavioralAnomaly,
    });

    if (timelineRisk !== 'LOW') {
      const confidence =
        mlResult.enabled && mlResult.aboveThreshold
          ? Math.min(95, 70 + Math.round(mlResult.threatScore * 25))
          : Math.min(95, Math.max(0, 60 + (30 - daysDifference) * 2));
      threats.push(
        createThreat(
          'DEPENDENCY_CONFUSION_TIMELINE',
          `Package creation date suspiciously close to git history (${Math.round(daysDifference)} days)`,
          packagePath,
          'package.json',
          timelineRisk === 'CRITICAL' ? 'CRITICAL' : timelineRisk === 'HIGH' ? 'HIGH' : 'MEDIUM',
          `Package created: ${creationDate.toISOString()}, First git commit: ${gitHistory.firstCommitDate!.toISOString()}${registryName !== 'npm' ? ` (registry: ${registryName})` : ''}`,
          {
            package: packageName,
            confidence: confidence / 100,
            creationDate: creationDate.toISOString(),
            firstCommitDate: gitHistory.firstCommitDate!.toISOString(),
            daysDifference: Math.round(daysDifference),
            timelineRisk,
            registryName,
            ...(mlResult.enabled && {
              mlAnomalyScore: mlResult.anomalyScore,
              mlThreatScore: mlResult.threatScore,
            }),
            ...(mlResult.modelUsed && { mlModelUsed: true }),
            ...(mlResult.features?.commitPatternAnomaly != null && {
              commitPatternAnomaly: mlResult.features.commitPatternAnomaly,
            }),
            ...(mlResult.reasons?.length ? { topFactors: mlResult.reasons.slice(0, 3) } : {}),
          }
        )
      );
    }

    if (emitMlThreats && timelineRisk === 'LOW' && mlResult.enabled && mlResult.aboveThreshold) {
      threats.push(
        createThreat(
          'DEPENDENCY_CONFUSION_ML_ANOMALY',
          'ML anomaly score indicates potential dependency confusion risk',
          packagePath,
          'package.json',
          mlResult.threatScore >= 0.8 ? 'HIGH' : 'MEDIUM',
          `Anomaly score: ${(mlResult.anomalyScore * 100).toFixed(0)}%, Threat score: ${(mlResult.threatScore * 100).toFixed(0)}%`,
          {
            package: packageName,
            confidence: mlResult.threatScore * 0.9,
            mlAnomalyScore: mlResult.anomalyScore,
            mlThreatScore: mlResult.threatScore,
            registryName,
            ...(mlResult.modelUsed && { mlModelUsed: true }),
            ...(mlResult.features?.commitPatternAnomaly != null && {
              commitPatternAnomaly: mlResult.features.commitPatternAnomaly,
            }),
            ...(mlResult.reasons?.length ? { topFactors: mlResult.reasons.slice(0, 3) } : {}),
          }
        )
      );
    }

    if (
      emitMlThreats &&
      timelineRisk === 'LOW' &&
      mlResult.enabled &&
      mlResult.predictiveRisk &&
      !mlResult.aboveThreshold
    ) {
      threats.push(
        createThreat(
          'DEPENDENCY_CONFUSION_PREDICTIVE_RISK',
          'Predictive risk: patterns suggest potential dependency confusion risk',
          packagePath,
          'package.json',
          'LOW',
          `Predictive score: ${(mlResult.predictiveScore * 100).toFixed(0)}% (anomaly: ${(mlResult.anomalyScore * 100).toFixed(0)}%)`,
          {
            package: packageName,
            confidence: mlResult.predictiveScore * 0.6,
            predictiveScore: mlResult.predictiveScore,
            mlAnomalyScore: mlResult.anomalyScore,
            registryName,
            ...(mlResult.features?.commitPatternAnomaly != null && {
              commitPatternAnomaly: mlResult.features.commitPatternAnomaly,
            }),
            ...(mlResult.reasons?.length ? { topFactors: mlResult.reasons.slice(0, 3) } : {}),
          }
        )
      );
    }

    if (nameAnalysis.suspiciousPatterns.length > 0) {
      threats.push(
        createThreat(
          'DEPENDENCY_CONFUSION_PATTERN',
          'Package name follows suspicious naming patterns',
          packagePath,
          'package.json',
          nameAnalysis.scopeType === 'PRIVATE' ? 'HIGH' : 'MEDIUM',
          `Suspicious patterns: ${nameAnalysis.suspiciousPatterns.join(', ')}`,
          {
            package: packageName,
            confidence: 0.75,
            suspiciousPatterns: nameAnalysis.suspiciousPatterns,
            scopeType: nameAnalysis.scopeType,
            isScoped: nameAnalysis.isScoped,
          }
        )
      );
    }

    if (nameAnalysis.scopeType === 'PRIVATE') {
      threats.push(
        createThreat(
          'DEPENDENCY_CONFUSION_SCOPE',
          'Private scope package may be vulnerable to dependency confusion',
          packagePath,
          'package.json',
          'HIGH',
          `Private scope '@${nameAnalysis.scope}' detected. Ensure proper npm registry configuration.`,
          {
            package: packageName,
            confidence: 0.85,
            scope: nameAnalysis.scope,
            scopeType: nameAnalysis.scopeType,
            unscopedName: nameAnalysis.unscopedName,
          }
        )
      );
    }

    if ((gitHistory.recentCommitCount ?? 0) < 5 && daysDifference > 30) {
      threats.push(
        createThreat(
          'DEPENDENCY_CONFUSION_ACTIVITY',
          'Low git activity may indicate typosquatting or abandoned package',
          packagePath,
          'package.json',
          'MEDIUM',
          `Only ${gitHistory.recentCommitCount ?? 0} commits in the last year`,
          {
            package: packageName,
            confidence: 0.6,
            recentCommitCount: gitHistory.recentCommitCount ?? 0,
            daysDifference: Math.round(daysDifference),
          }
        )
      );
    }
  } catch (error) {
    threats.push(
      createThreat(
        'DEPENDENCY_CONFUSION_ERROR',
        `Error analyzing dependency confusion: ${error instanceof Error ? error.message : String(error)}`,
        packagePath,
        'package.json',
        'LOW',
        (error as Error).stack ?? '',
        {
          package: packageName,
          confidence: 0.1,
          error: error instanceof Error ? error.message : String(error),
        }
      )
    );
  }

  return threats;
}

/**
 * Detect dependency confusion (legacy single-package, no path)
 */
export async function detectDependencyConfusion(packageName: string): Promise<Threat[]> {
  return analyzeDependencyConfusion([{ name: packageName, path: process.cwd() }]);
}

/**
 * Analyze dependency confusion for multiple packages
 */
export async function analyzeDependencyConfusion(
  packages: PackageToAnalyze[],
  options: AnalyzeDependencyConfusionOptions = {}
): Promise<Threat[]> {
  const allThreats: Threat[] = [];
  const similarStatsByPath = new Map<string, SimilarPackageStats>();

  for (const pkg of packages) {
    try {
      const stats = buildSimilarPackageStatsFromFeatures(
        buildPackageFeaturesFromPackageJson(path.join(pkg.path, 'package.json'))
      );
      if (stats) {
        similarStatsByPath.set(pkg.path, stats);
      }
    } catch {
      /* ignore */
    }
  }

  for (const pkg of packages) {
    if (pkg.name && pkg.path) {
      try {
        const similarPackages = [...similarStatsByPath.entries()]
          .filter(([pkgPath]) => pkgPath !== pkg.path)
          .map(([, stats]) => stats);
        const threats = await detectDependencyConfusionWithPath(
          pkg.name,
          pkg.path,
          similarPackages,
          options
        );
        allThreats.push(...threats);
      } catch (error) {
        allThreats.push(
          createThreat(
            'DEPENDENCY_CONFUSION_ERROR',
            `Error analyzing dependency confusion: ${error instanceof Error ? error.message : String(error)}`,
            pkg.path,
            'package.json',
            'LOW',
            'Failed to analyze package for dependency confusion',
            {
              package: pkg.name,
              confidence: 0.1,
              error: error instanceof Error ? error.message : String(error),
            }
          )
        );
      }
    }
  }

  return allThreats;
}

/**
 * Get git history (async wrapper for compatibility)
 */
export async function getGitHistory(packagePath?: string): Promise<GitHistory> {
  if (packagePath) {
    return Promise.resolve(getGitHistorySync(packagePath));
  }
  return {
    commits: [],
    totalCommits: 0,
    hasGitHistory: false,
  };
}

/**
 * Dependency Confusion Analyzer class
 */
export class DependencyConfusionAnalyzer {
  async analyze(packageName: string): Promise<Threat[]> {
    return analyzeDependencyConfusion([{ name: packageName, path: process.cwd() }]);
  }

  async analyzeMultiple(packageNames: string[]): Promise<Threat[]> {
    const packages = packageNames.map((name) => ({
      name,
      path: process.cwd(),
    }));
    return analyzeDependencyConfusion(packages);
  }

  async analyzePackages(packages: PackageToAnalyze[]): Promise<Threat[]> {
    return analyzeDependencyConfusion(packages);
  }
}
