/**
 * Canonical ML feature key order for dependency and behavioral XGBoost models.
 * Source of truth: ml-feature-keys.json, which ships in the npm package. The
 * training and scoring code in the nullvoid-ml repository keeps an identical
 * copy (feature-keys.json); change both together.
 */

import manifest from './ml-feature-keys.json';

export const ML_FEATURE_SCHEMA_VERSION = manifest.version as number;

/** Column order for POST /score (dependency model). */
export const ML_DEPENDENCY_MODEL_FEATURE_KEYS = manifest.dependency as readonly string[];

/** Column order for POST /behavioral-score. */
export const ML_BEHAVIORAL_MODEL_FEATURE_KEYS = manifest.behavioral as readonly string[];
