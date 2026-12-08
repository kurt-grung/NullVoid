/**
 * The ML feature manifest (ml-feature-keys.json) defines the column order the
 * training code and scorer use; nullvoid-ml keeps an identical copy.
 */

import { describe, it, expect } from '@jest/globals';
import {
  ML_BEHAVIORAL_MODEL_FEATURE_KEYS,
  ML_DEPENDENCY_MODEL_FEATURE_KEYS,
  ML_FEATURE_SCHEMA_VERSION,
} from '../../src/lib/mlFeatureKeys';

describe('ML feature schema parity', () => {
  it('has a numeric schema version', () => {
    expect(Number.isInteger(ML_FEATURE_SCHEMA_VERSION)).toBe(true);
  });

  it('has unique ordered keys for each model', () => {
    expect(new Set(ML_DEPENDENCY_MODEL_FEATURE_KEYS).size).toBe(
      ML_DEPENDENCY_MODEL_FEATURE_KEYS.length
    );
    expect(new Set(ML_BEHAVIORAL_MODEL_FEATURE_KEYS).size).toBe(
      ML_BEHAVIORAL_MODEL_FEATURE_KEYS.length
    );
  });
});
