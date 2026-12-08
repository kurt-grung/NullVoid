/**
 * Minimal reader for npm package tarballs (.tgz), built on node:zlib.
 * Replaces the `tar` package. It only extracts regular files and directories:
 * symlinks, hard links and device entries are skipped, which is what a scanner
 * wants from untrusted packages anyway.
 */

import * as fs from 'fs';
import * as path from 'path';
import { gunzipSync } from 'zlib';

const BLOCK = 512;

export interface TarEntry {
  /** Path inside the archive, with '/' separators. */
  path: string;
  type: 'file' | 'directory';
  /** Unix permission bits. */
  mode: number;
  /** File contents (empty for directories). */
  data: Buffer;
}

function readString(buf: Buffer, offset: number, length: number): string {
  const slice = buf.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8');
}

function readOctal(buf: Buffer, offset: number, length: number): number {
  const field = buf.subarray(offset, offset + length);
  // GNU base-256 encoding for large values: high bit of the first byte set.
  if ((field[0] ?? 0) & 0x80) {
    let value = 0;
    for (let i = 1; i < field.length; i++) value = value * 256 + (field[i] ?? 0);
    return value;
  }
  const text = readString(buf, offset, length).trim();
  return text ? parseInt(text, 8) : 0;
}

function isZeroBlock(buf: Buffer, offset: number): boolean {
  for (let i = offset; i < offset + BLOCK; i++) if (buf[i] !== 0) return false;
  return true;
}

function verifyChecksum(buf: Buffer, offset: number): boolean {
  const expected = readOctal(buf, offset + 148, 8);
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) {
    sum += i >= 148 && i < 156 ? 0x20 : (buf[offset + i] ?? 0);
  }
  return sum === expected;
}

/** Parse pax extended header records ("<len> key=value\n"). */
function parsePax(data: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let pos = 0;
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos);
    if (space === -1) break;
    const len = parseInt(data.subarray(pos, space).toString('utf8'), 10);
    if (!len || len <= 0) break;
    const record = data.subarray(space + 1, pos + len - 1).toString('utf8');
    const eq = record.indexOf('=');
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    pos += len;
  }
  return out;
}

/** Read every file and directory entry from a tar archive (gzipped or not). */
export function readTar(archive: Buffer): TarEntry[] {
  const buf = archive[0] === 0x1f && archive[1] === 0x8b ? gunzipSync(archive) : archive;
  const entries: TarEntry[] = [];
  let offset = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;
  let globalPaxPath: string | undefined;

  while (offset + BLOCK <= buf.length) {
    if (isZeroBlock(buf, offset)) break;
    if (!verifyChecksum(buf, offset)) {
      throw new Error(`Invalid tar header checksum at offset ${offset}`);
    }

    const headerStart = offset;
    const size = readOctal(buf, offset + 124, 12);
    const typeflag = String.fromCharCode(buf[offset + 156] ?? 0);
    const dataStart = offset + BLOCK;
    const dataEnd = dataStart + size;
    if (dataEnd > buf.length) throw new Error('Truncated tar archive');
    const data = buf.subarray(dataStart, dataEnd);
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;

    if (typeflag === 'L') {
      longName = readString(data, 0, data.length);
      continue;
    }
    if (typeflag === 'x') {
      paxPath = parsePax(data)['path'];
      continue;
    }
    if (typeflag === 'g') {
      globalPaxPath = parsePax(data)['path'];
      continue;
    }

    let name = readString(buf, headerStart, 100);
    const magic = readString(buf, headerStart + 257, 6);
    if (magic.startsWith('ustar')) {
      const prefix = readString(buf, headerStart + 345, 155);
      if (prefix) name = `${prefix}/${name}`;
    }
    name = paxPath ?? longName ?? globalPaxPath ?? name;
    longName = undefined;
    paxPath = undefined;

    const mode = readOctal(buf, headerStart + 100, 8) & 0o777;
    if (typeflag === '0' || typeflag === '\0' || typeflag === '7') {
      entries.push({ path: name, type: 'file', mode, data: Buffer.from(data) });
    } else if (typeflag === '5') {
      entries.push({
        path: name.replace(/\/+$/, ''),
        type: 'directory',
        mode,
        data: Buffer.alloc(0),
      });
    }
    // Other types (symlinks, hard links, devices, FIFOs) are skipped.
  }
  return entries;
}

/** Drop the first `count` path segments, like `tar --strip-components`. */
function stripPath(entryPath: string, count: number): string {
  if (!count) return entryPath;
  return entryPath.split('/').filter(Boolean).slice(count).join('/');
}

export interface ExtractOptions {
  /** Leading path segments to drop from every entry. */
  strip?: number;
  /** Return false to skip an entry (called with the path after stripping). */
  filter?: (entryPath: string) => boolean;
}

/** Extract a tarball file into `cwd`. Entries that escape `cwd` are always skipped. */
export function extractTarball(file: string, cwd: string, options: ExtractOptions = {}): void {
  const root = path.resolve(cwd);
  for (const entry of readTar(fs.readFileSync(file))) {
    const relative = stripPath(entry.path, options.strip ?? 0);
    if (!relative) continue;
    if (options.filter && !options.filter(relative)) continue;
    const target = path.resolve(root, relative);
    if (target !== root && !target.startsWith(root + path.sep)) continue;

    if (entry.type === 'directory') {
      fs.mkdirSync(target, { recursive: true });
    } else {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, entry.data, { mode: entry.mode & 0o111 ? 0o755 : 0o644 });
    }
  }
}

/** The package.json fields the CLI reads from a tarball. */
export interface TarballPackageJson {
  name?: string;
  version?: string;
  nullvoid?: { verification?: string | { cid?: string } };
  [key: string]: unknown;
}

/** Read package.json from an npm tarball without writing anything to disk. */
export function readPackageJsonFromTarball(file: string): TarballPackageJson | null {
  const entries = readTar(fs.readFileSync(file)).filter(
    (e) => e.type === 'file' && /^[^/]+\/package\.json$|^package\.json$/.test(e.path)
  );
  const entry = entries.find((e) => e.path.split('/').length === 2) ?? entries[0];
  if (!entry) return null;
  try {
    return JSON.parse(entry.data.toString('utf8')) as TarballPackageJson;
  } catch {
    return null;
  }
}
