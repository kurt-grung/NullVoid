/**
 * NullVoid Code Detection Utility
 * Centralized logic for identifying NullVoid's own code vs external packages
 * Migrated from JavaScript to TypeScript with enhanced type safety
 */

import * as fs from 'fs';
import * as path from 'path';

/**
 * Detection options interface
 */
export interface DetectionOptions {
  includeTestFiles?: boolean;
  strictMode?: boolean;
  customPatterns?: string[];
}

/**
 * Detection result interface
 */
export interface DetectionResult {
  isNullVoidCode: boolean;
  isTestFile: boolean;
  fileName: string;
  matchedPattern?: string;
  confidence: number;
}

/**
 * Folders, relative to a NullVoid root, that hold NullVoid's own code.
 * Test fixtures and the benchmark corpus are deliberately not listed: they are
 * malicious samples that must still be scanned.
 */
const OWN_CODE_DIRS = {
  // An installed nullvoid package (node_modules/nullvoid or a global install)
  package: ['dist', 'src/lib', 'src/bin', 'src/scan.ts', 'src/colors.ts', 'src/types'],
  // The NullVoid monorepo checkout
  monorepo: [
    'ts/dist',
    'ts/src/lib',
    'ts/src/bin',
    'ts/src/scan.ts',
    'ts/src/colors.ts',
    'ts/src/types',
    'packages/api/src',
    'packages/api/server',
    'packages/api/.output',
    'packages/dashboard/src',
    'packages/vscode-extension/src',
    'ml-model',
    'scripts',
    'api',
  ],
};

function readPackageName(dir: string): string | undefined {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')) as {
      name?: unknown;
    };
    return typeof pkg.name === 'string' ? pkg.name : undefined;
  } catch {
    return undefined;
  }
}

function realPath(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

let ownCodeDirs: string[] | undefined;

/**
 * The real folders that hold this running copy of NullVoid. Found from the
 * module's own location, so a scanned package cannot claim to be NullVoid by
 * file name or by a path that merely contains "nullvoid".
 */
function getOwnCodeDirs(): string[] {
  if (ownCodeDirs) return ownCodeDirs;
  ownCodeDirs = [];

  let dir = __dirname;
  let packageRoot: string | undefined;
  for (let i = 0; i < 6; i++) {
    if (readPackageName(dir) === 'nullvoid') {
      packageRoot = realPath(dir);
      break;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  if (!packageRoot) return ownCodeDirs;

  const repoRoot = path.dirname(packageRoot);
  if (readPackageName(repoRoot) === 'nullvoid-monorepo') {
    ownCodeDirs = OWN_CODE_DIRS.monorepo.map((d) => path.join(repoRoot, d));
  } else {
    ownCodeDirs = OWN_CODE_DIRS.package.map((d) => path.join(packageRoot, d));
  }
  return ownCodeDirs;
}

/**
 * Check whether a file belongs to the running NullVoid installation or its
 * repository. Only the file's real location counts: a file in a scanned package
 * is never NullVoid's own code, whatever it is called.
 * @param filePath - File path to check (package names never match)
 * @returns True if this is NullVoid's own code
 */
export function isNullVoidCode(filePath: string): boolean {
  if (!filePath || typeof filePath !== 'string') {
    return false;
  }
  if (!path.isAbsolute(filePath) && !filePath.includes('/') && !filePath.includes('\\')) {
    return false;
  }

  const resolved = realPath(filePath);
  if (resolved.split(path.sep).includes('node_modules')) {
    // Dependencies of the checkout are scanned like any other package, unless the
    // file is inside the installed nullvoid package itself.
    return getOwnCodeDirs().some(
      (dir) => dir.split(path.sep).includes('node_modules') && isInside(resolved, dir)
    );
  }
  return getOwnCodeDirs().some((dir) => isInside(resolved, dir));
}

function isInside(file: string, dir: string): boolean {
  const rel = path.relative(dir, file);
  return rel === '' || (!!rel && !rel.startsWith('..') && !path.isAbsolute(rel));
}

/** For tests: forget the cached NullVoid folders. */
export function resetOwnCodeDirsForTests(): void {
  ownCodeDirs = undefined;
}

/**
 * Check if a given package name or file path is a test file
 * @param packageName - Package name or file path to check
 * @returns True if this is a test file
 */
export function isTestFile(packageName: string): boolean {
  if (!packageName || typeof packageName !== 'string') {
    return false;
  }

  // Allow malicious test fixtures to be scanned for testing purposes
  if (packageName.includes('fixtures/')) {
    return false;
  }

  return (
    packageName.includes('test/') ||
    packageName.includes('.test.js') ||
    packageName.includes('.spec.js') ||
    packageName.includes('.test.ts') ||
    packageName.includes('.spec.ts') ||
    packageName.includes('__tests__/') ||
    packageName.includes('\\test\\') ||
    packageName.includes('\\__tests__\\') ||
    packageName.startsWith('test-') ||
    packageName.startsWith('test_') ||
    packageName.includes('/test/') ||
    packageName.includes('/tests/') ||
    packageName.includes('\\tests\\')
  );
}

/**
 * Comprehensive detection function that returns detailed results
 * @param packageName - Package name or file path to check
 * @param options - Detection options
 * @returns Detailed detection result
 */
export function detectCodeType(
  packageName: string,
  options: DetectionOptions = {}
): DetectionResult {
  const result: DetectionResult = {
    isNullVoidCode: false,
    isTestFile: false,
    fileName: '',
    confidence: 0,
  };

  if (!packageName || typeof packageName !== 'string') {
    return result;
  }

  // Extract filename
  result.fileName = packageName.split('/').pop() || packageName.split('\\').pop() || packageName;

  // Check if it's NullVoid code
  result.isNullVoidCode = isNullVoidCode(packageName);
  if (result.isNullVoidCode) {
    result.confidence = 100;
    result.matchedPattern = 'NullVoid file or directory';
  }

  // Check if it's a test file
  result.isTestFile = isTestFile(packageName);
  if (result.isTestFile) {
    result.confidence = Math.max(result.confidence, 90);
    result.matchedPattern = result.matchedPattern
      ? `${result.matchedPattern} + test file`
      : 'test file';
  }

  // Apply custom patterns if provided
  if (options.customPatterns) {
    for (const pattern of options.customPatterns) {
      if (packageName.includes(pattern)) {
        result.confidence = Math.max(result.confidence, 80);
        result.matchedPattern = result.matchedPattern
          ? `${result.matchedPattern} + custom pattern`
          : 'custom pattern';
        break;
      }
    }
  }

  // Strict mode: require higher confidence
  if (options.strictMode && result.confidence < 95) {
    result.isNullVoidCode = false;
    result.isTestFile = false;
    result.confidence = 0;
    delete result.matchedPattern;
  }

  return result;
}

/**
 * Check if code should be excluded from analysis
 * @param packageName - Package name or file path to check
 * @param options - Detection options
 * @returns True if code should be excluded
 */
export function shouldExcludeFromAnalysis(
  packageName: string,
  options: DetectionOptions = {}
): boolean {
  const detection = detectCodeType(packageName, options);

  // Exclude NullVoid's own code
  if (detection.isNullVoidCode) {
    return true;
  }

  // Exclude test files if not including them
  if (detection.isTestFile && !options.includeTestFiles) {
    return true;
  }

  return false;
}

/**
 * Get list of NullVoid files for reference
 * @returns Array of NullVoid file names
 */
export function getNullVoidFiles(): string[] {
  return [
    'scan.js',
    'scan.ts',
    'rules.js',
    'rules.ts',
    'benchmarks.js',
    'benchmarks.ts',
    'cache.js',
    'cache.ts',
    'config.js',
    'config.ts',
    'logger.js',
    'logger.ts',
    'rateLimiter.js',
    'rateLimiter.ts',
    'pathSecurity.js',
    'pathSecurity.ts',
    'detection.js',
    'detection.ts',
    'dependencyConfusion.js',
    'dependencyConfusion.ts',
    'nullvoidDetection.js',
    'nullvoidDetection.ts',
    'sarif.js',
    'sarif.ts',
    'streaming.js',
    'streaming.ts',
    'validation.js',
    'validation.ts',
    'nullvoid.js',
    'nullvoid.ts',
    'colors.js',
    'colors.ts',
    'generate-badge.js',
    'generate-badge.ts',
    'package.json',
    'README.md',
    'CHANGELOG.md',
    'LICENSE',
    'CONTRIBUTING.md',
    'SECURITY.md',
    'CODE_OF_CONDUCT.md',
  ];
}

/**
 * Get list of test file patterns for reference
 * @returns Array of test file patterns
 */
export function getTestFilePatterns(): string[] {
  return [
    'test/',
    '.test.js',
    '.spec.js',
    '.test.ts',
    '.spec.ts',
    '__tests__/',
    '\\test\\',
    '\\__tests__\\',
    'test-',
    'test_',
    '/test/',
    '/tests/',
    '\\tests\\',
  ];
}

/**
 * NullVoid detection manager class
 */
export class NullVoidDetectionManager {
  private options: DetectionOptions;

  constructor(options: DetectionOptions = {}) {
    this.options = {
      includeTestFiles: false,
      strictMode: false,
      customPatterns: [],
      ...options,
    };
  }

  /**
   * Check if code is NullVoid's own code
   * @param packageName - Package name or file path
   * @returns True if NullVoid code
   */
  isNullVoidCode(packageName: string): boolean {
    return isNullVoidCode(packageName);
  }

  /**
   * Check if code is a test file
   * @param packageName - Package name or file path
   * @returns True if test file
   */
  isTestFile(packageName: string): boolean {
    return isTestFile(packageName);
  }

  /**
   * Get detailed detection result
   * @param packageName - Package name or file path
   * @returns Detailed detection result
   */
  detectCodeType(packageName: string): DetectionResult {
    return detectCodeType(packageName, this.options);
  }

  /**
   * Check if code should be excluded from analysis
   * @param packageName - Package name or file path
   * @returns True if should be excluded
   */
  shouldExcludeFromAnalysis(packageName: string): boolean {
    return shouldExcludeFromAnalysis(packageName, this.options);
  }

  /**
   * Update detection options
   * @param options - New options
   */
  updateOptions(options: Partial<DetectionOptions>): void {
    this.options = { ...this.options, ...options };
  }

  /**
   * Get current options
   * @returns Current options
   */
  getOptions(): DetectionOptions {
    return { ...this.options };
  }

  /**
   * Get NullVoid files list
   * @returns Array of NullVoid file names
   */
  getNullVoidFiles(): string[] {
    return getNullVoidFiles();
  }

  /**
   * Get test file patterns
   * @returns Array of test file patterns
   */
  getTestFilePatterns(): string[] {
    return getTestFilePatterns();
  }
}

/**
 * Create a new NullVoid detection manager
 * @param options - Detection options
 * @returns New detection manager instance
 */
export function createNullVoidDetectionManager(
  options: DetectionOptions = {}
): NullVoidDetectionManager {
  return new NullVoidDetectionManager(options);
}
