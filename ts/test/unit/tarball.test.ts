import { describe, it, expect, afterEach } from '@jest/globals';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { gzipSync } from 'zlib';
import { extractTarball, readPackageJsonFromTarball, readTar } from '../../src/lib/tarball';

/** Build a ustar header + data blocks for one entry. */
function entry(
  name: string,
  data: string | Buffer,
  type = '0',
  extra: { linkname?: string } = {}
): Buffer {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const header = Buffer.alloc(512);
  header.write(name.slice(0, 100), 0);
  header.write('0000644\0', 100);
  header.write('0000000\0', 108);
  header.write('0000000\0', 116);
  header.write(body.length.toString(8).padStart(11, '0') + '\0', 124);
  header.write('00000000000\0', 136);
  header.write('        ', 148);
  header.write(type, 156);
  if (extra.linkname) header.write(extra.linkname, 157);
  header.write('ustar\0', 257);
  header.write('00', 263);
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  const padded = Buffer.alloc(Math.ceil(body.length / 512) * 512);
  body.copy(padded);
  return Buffer.concat([header, padded]);
}

function pax(name: string): Buffer {
  const record = (k: string, v: string): string => {
    const base = ` ${k}=${v}\n`;
    let len = base.length + 1;
    while (`${len}${base}`.length !== len) len++;
    return `${len}${base}`;
  };
  return entry('PaxHeader', record('path', name), 'x');
}

const archive = (...parts: Buffer[]): Buffer =>
  gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]));

describe('tarball', () => {
  const dirs: string[] = [];
  const tmp = (): string => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nullvoid-tarball-'));
    dirs.push(d);
    return d;
  };
  afterEach(() => {
    for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });

  it('reads files and directories from a gzipped tarball', () => {
    const entries = readTar(
      archive(entry('package/', '', '5'), entry('package/index.js', 'module.exports = 1;\n'))
    );
    expect(entries.map((e) => [e.path, e.type])).toEqual([
      ['package', 'directory'],
      ['package/index.js', 'file'],
    ]);
    expect(entries[1]?.data.toString()).toBe('module.exports = 1;\n');
  });

  it('uses pax and GNU long names', () => {
    const long = `package/${'a'.repeat(120)}.js`;
    const entries = readTar(
      archive(
        pax(long),
        entry('ignored.js', 'x'),
        entry('././@LongLink', long + '\0', 'L'),
        entry('short.js', 'y')
      )
    );
    expect(entries.map((e) => e.path)).toEqual([long, long]);
  });

  it('skips symlinks and hard links', () => {
    const entries = readTar(
      archive(
        entry('package/link', '', '2', { linkname: '/etc/passwd' }),
        entry('package/hard', '', '1', { linkname: 'x' })
      )
    );
    expect(entries).toEqual([]);
  });

  it('rejects a corrupt header', () => {
    const bad = Buffer.concat([entry('a.js', 'x'), Buffer.alloc(1024)]);
    bad[0] = 0x41 + 1; // change the name without fixing the checksum
    expect(() => readTar(bad)).toThrow(/checksum/);
  });

  it('extracts with strip and never writes outside the target directory', () => {
    const dir = tmp();
    const file = path.join(dir, 'pkg.tgz');
    fs.writeFileSync(
      file,
      archive(
        entry('package/index.js', 'ok'),
        entry('package/lib/a.js', 'a'),
        entry('package/../../escape.js', 'evil'),
        entry('/abs.js', 'evil')
      )
    );
    const out = path.join(dir, 'out');
    fs.mkdirSync(out);
    extractTarball(file, out, { strip: 1 });
    expect(fs.readFileSync(path.join(out, 'index.js'), 'utf8')).toBe('ok');
    expect(fs.readFileSync(path.join(out, 'lib/a.js'), 'utf8')).toBe('a');
    expect(fs.existsSync(path.join(dir, 'escape.js'))).toBe(false);
    expect(fs.existsSync(path.join(out, 'escape.js'))).toBe(false);
  });

  it('passes stripped paths to the filter', () => {
    const dir = tmp();
    const file = path.join(dir, 'pkg.tgz');
    fs.writeFileSync(file, archive(entry('package/a.js', 'a'), entry('package/b.js', 'b')));
    const seen: string[] = [];
    extractTarball(file, dir, {
      strip: 1,
      filter: (p) => {
        seen.push(p);
        return p !== 'b.js';
      },
    });
    expect(seen).toEqual(['a.js', 'b.js']);
    expect(fs.existsSync(path.join(dir, 'a.js'))).toBe(true);
    expect(fs.existsSync(path.join(dir, 'b.js'))).toBe(false);
  });

  it('reads package.json without extracting', () => {
    const dir = tmp();
    const file = path.join(dir, 'pkg.tgz');
    fs.writeFileSync(
      file,
      archive(
        entry('package/node_modules/dep/package.json', '{"name":"dep"}'),
        entry('package/package.json', '{"name":"demo","version":"1.2.3"}')
      )
    );
    expect(readPackageJsonFromTarball(file)).toEqual({ name: 'demo', version: '1.2.3' });
  });
});
