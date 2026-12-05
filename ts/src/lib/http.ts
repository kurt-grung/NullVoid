/**
 * Minimal HTTP client on top of the built-in fetch (Node 18+).
 * Replaces axios: timeouts, query params, JSON / text / binary bodies,
 * and errors for unexpected status codes.
 */

export interface HttpOptions {
  /** Abort the request after this many milliseconds. */
  timeout?: number;
  headers?: Record<string, string>;
  /** Query string parameters appended to the URL. */
  params?: Record<string, string | number | boolean | undefined>;
  /** Status codes that count as success. Default: 2xx. */
  validateStatus?: (status: number) => boolean;
}

export interface HttpResponse<T> {
  status: number;
  headers: Headers;
  data: T;
}

export class HttpError extends Error {
  readonly status: number | undefined;
  readonly response: HttpResponse<unknown> | undefined;

  constructor(message: string, response?: HttpResponse<unknown>) {
    super(message);
    this.name = 'HttpError';
    this.status = response?.status;
    this.response = response;
  }
}

type Body = string | Buffer | Uint8Array | object;
/** Options for the built-in fetch (the global RequestInit type). */
export type FetchInit = NonNullable<Parameters<typeof fetch>[1]>;
type FetchBody = NonNullable<FetchInit['body']>;

const defaultValidateStatus = (status: number): boolean => status >= 200 && status < 300;

function buildUrl(url: string, params?: HttpOptions['params']): string {
  if (!params) return url;
  const u = new URL(url);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) u.searchParams.set(key, String(value));
  }
  return u.toString();
}

function encodeBody(body: Body, headers: Record<string, string>): FetchBody {
  if (typeof body === 'string') return body;
  if (body instanceof Uint8Array) return body as unknown as FetchBody;
  if (!Object.keys(headers).some((h) => h.toLowerCase() === 'content-type')) {
    headers['Content-Type'] = 'application/json';
  }
  return JSON.stringify(body);
}

async function request<T>(
  method: string,
  url: string,
  responseType: 'json' | 'text' | 'buffer',
  options: HttpOptions = {},
  body?: Body
): Promise<HttpResponse<T>> {
  const headers: Record<string, string> = { ...options.headers };
  const init: FetchInit = { method, headers };
  if (body !== undefined) init.body = encodeBody(body, headers);
  if (options.timeout) init.signal = AbortSignal.timeout(options.timeout);

  let res: Response;
  try {
    res = await fetch(buildUrl(url, options.params), init);
  } catch (err) {
    const e = err as Error;
    if (e.name === 'TimeoutError' || e.name === 'AbortError') {
      throw new HttpError(`Request timeout after ${options.timeout}ms`);
    }
    throw new HttpError(e.message);
  }

  let data: unknown;
  if (responseType === 'buffer') {
    data = Buffer.from(await res.arrayBuffer());
  } else {
    const text = await res.text();
    if (responseType === 'json' && text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    } else {
      data = text;
    }
  }

  const response: HttpResponse<T> = { status: res.status, headers: res.headers, data: data as T };
  const validate = options.validateStatus ?? defaultValidateStatus;
  if (!validate(res.status)) {
    throw new HttpError(`Request failed with status code ${res.status}`, response);
  }
  return response;
}

/** GET and parse the body as JSON (falls back to text if it is not JSON). */
// Callers read fields straight off `data`, as they did with axios.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function getJson<T = any>(url: string, options?: HttpOptions): Promise<HttpResponse<T>> {
  return request<T>('GET', url, 'json', options);
}

/** GET and return the body as text. */
export function getText(url: string, options?: HttpOptions): Promise<HttpResponse<string>> {
  return request<string>('GET', url, 'text', options);
}

/** GET and return the body as a Buffer. */
export function getBuffer(url: string, options?: HttpOptions): Promise<HttpResponse<Buffer>> {
  return request<Buffer>('GET', url, 'buffer', options);
}

/** POST a string, binary or JSON body and parse the response as JSON. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function postJson<T = any>(
  url: string,
  body: Body,
  options?: HttpOptions
): Promise<HttpResponse<T>> {
  return request<T>('POST', url, 'json', options, body);
}
