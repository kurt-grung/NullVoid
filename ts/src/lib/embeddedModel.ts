/**
 * Base URL of the ML scoring service, from ML_SERVICE_URL. The models are trained
 * and served from a separate repository; without ML_SERVICE_URL (or ML_MODEL_URL in
 * .nullvoidrc) the scanner uses its rule-based scores.
 */
export function resolveEmbeddedMlServiceUrl(): string | null {
  return process.env['ML_SERVICE_URL']?.replace(/\/$/, '') || null;
}
