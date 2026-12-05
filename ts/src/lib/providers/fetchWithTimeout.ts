/**
 * Fetch with timeout helper
 * Wraps the built-in fetch with timeout support
 */

import type { FetchInit } from '../http';

export type FetchOptions = FetchInit & { timeout?: number };

/**
 * Fetch with timeout
 */
export async function fetchWithTimeout(url: string, options: FetchOptions = {}): Promise<Response> {
  const { timeout, ...fetchOptions } = options;

  if (!timeout) {
    return fetch(url, fetchOptions);
  }

  try {
    return await fetch(url, { ...fetchOptions, signal: AbortSignal.timeout(timeout) });
  } catch (error) {
    const name = (error as Error).name;
    if (name === 'TimeoutError' || name === 'AbortError') {
      throw new Error(`Request timeout after ${timeout}ms`);
    }
    throw error;
  }
}
