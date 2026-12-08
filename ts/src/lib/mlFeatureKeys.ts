/**
 * Canonical ML feature key order for dependency and behavioral XGBoost models.
 * Source of truth: ml-model/feature-keys.json, which the Python training and
 * serving code reads. ml-feature-keys.json is a copy that ships in the npm
 * package; a unit test keeps the two identical.
 */

import manifest from './ml-feature-keys.json';

export const ML_FEATURE_SCHEMA_VERSION = manifest.version as number;

/** Column order for POST /score (dependency model). */
export const ML_DEPENDENCY_MODEL_FEATURE_KEYS = manifest.dependency as readonly string[];

/** Column order for POST /behavioral-score. */
export const ML_BEHAVIORAL_MODEL_FEATURE_KEYS = manifest.behavioral as readonly string[];
