import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import * as http from 'http';
import type { AddressInfo } from 'net';
import { getBuffer, getJson, getText, HttpError, postJson } from '../../src/lib/http';

describe('http', () => {
  let server: http.Server;
  let base = '';

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/json') {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ q: url.searchParams.get('q'), ua: req.headers['user-agent'] }));
      } else if (url.pathname === '/text') {
        res.end('not json');
      } else if (url.pathname === '/bin') {
        res.end(Buffer.from([0, 1, 2, 255]));
      } else if (url.pathname === '/echo') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () =>
          res.end(
            JSON.stringify({
              type: req.headers['content-type'],
              body: Buffer.concat(chunks).toString(),
            })
          )
        );
      } else if (url.pathname === '/slow') {
        setTimeout(() => res.end('late'), 500);
      } else {
        res.statusCode = 404;
        res.end('{"error":"nope"}');
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  });

  it('gets JSON with query params and headers', async () => {
    const res = await getJson(`${base}/json`, {
      params: { q: 'a b' },
      headers: { 'User-Agent': 'test' },
    });
    expect(res.status).toBe(200);
    expect(res.data).toEqual({ q: 'a b', ua: 'test' });
  });

  it('falls back to text when the body is not JSON', async () => {
    expect((await getJson(`${base}/text`)).data).toBe('not json');
    expect((await getText(`${base}/text`)).data).toBe('not json');
  });

  it('returns binary bodies as a Buffer', async () => {
    const res = await getBuffer(`${base}/bin`);
    expect(Buffer.isBuffer(res.data)).toBe(true);
    expect([...res.data]).toEqual([0, 1, 2, 255]);
  });

  it('posts JSON and binary bodies', async () => {
    expect((await postJson(`${base}/echo`, { a: 1 })).data).toEqual({
      type: 'application/json',
      body: '{"a":1}',
    });
    const bin = await postJson(`${base}/echo`, Buffer.from('raw'), {
      headers: { 'Content-Type': 'application/octet-stream' },
    });
    expect(bin.data).toEqual({ type: 'application/octet-stream', body: 'raw' });
  });

  it('throws HttpError with the response for unexpected statuses', async () => {
    const err = (await getJson(`${base}/missing`).catch((e: unknown) => e)) as HttpError;
    expect(err).toBeInstanceOf(HttpError);
    expect(err.status).toBe(404);
    expect(err.response?.data).toEqual({ error: 'nope' });
    await expect(getJson(`${base}/missing`, { validateStatus: () => true })).resolves.toMatchObject(
      { status: 404 }
    );
  });

  it('times out', async () => {
    await expect(getText(`${base}/slow`, { timeout: 50 })).rejects.toThrow(/timeout after 50ms/);
  });
});
