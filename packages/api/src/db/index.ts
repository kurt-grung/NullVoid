/**
 * DB layer: SQLite (local) or Turso (Vercel)
 * Uses Turso when TURSO_DATABASE_URL is set.
 * On Vercel, Turso is required—SQLite (better-sqlite3) fails on serverless (read-only fs, native deps).
 */

import type { Organization, Team, ScanRow } from './types';
export type { Organization, Team, ScanRow } from './types';

/** On Vercel, always use Turso—SQLite fails on serverless (read-only fs, native deps). */
const useTurso = !!process.env['TURSO_DATABASE_URL'] || process.env['VERCEL'] === '1';

async function getSqliteDb() {
  const mod = await import('./sqlite');
  return mod;
}

async function getTursoDb() {
  return await import('./turso');
}

async function db() {
  return useTurso ? getTursoDb() : getSqliteDb();
}

/**
 * SQLite's datetime('now') stores UTC as "YYYY-MM-DD HH:MM:SS" with no zone, which
 * browsers read as local time. Return it as ISO-8601 UTC. Values that already carry
 * a zone (completed_at is written with toISOString()) are returned unchanged.
 * The stored format is left alone so ORDER BY created_at keeps sorting correctly.
 */
const SQLITE_UTC = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/;

export function toIsoUtc<T extends string | null | undefined>(value: T): T {
  if (typeof value !== 'string') return value;
  const m = SQLITE_UTC.exec(value);
  return (m ? `${m[1]}T${m[2]}Z` : value) as T;
}

function withIsoDates<T extends { created_at: string; completed_at?: string | null }>(row: T): T {
  const out = { ...row, created_at: toIsoUtc(row.created_at) };
  if ('completed_at' in row) out.completed_at = toIsoUtc(row.completed_at);
  return out;
}

function withIsoDatesOrUndefined<T extends { created_at: string; completed_at?: string | null }>(
  row: T | undefined
): T | undefined {
  return row ? withIsoDates(row) : row;
}

export async function createOrganization(name: string): Promise<Organization> {
  return withIsoDates(await (await db()).createOrganization(name));
}

export async function listOrganizations(): Promise<Organization[]> {
  return (await (await db()).listOrganizations()).map(withIsoDates);
}

export async function getOrganization(id: string): Promise<Organization | undefined> {
  return withIsoDatesOrUndefined(await (await db()).getOrganization(id));
}

export async function createTeam(organizationId: string, name: string): Promise<Team> {
  return withIsoDates(await (await db()).createTeam(organizationId, name));
}

export async function listTeams(organizationId?: string): Promise<Team[]> {
  return (await (await db()).listTeams(organizationId)).map(withIsoDates);
}

export async function getTeam(id: string): Promise<Team | undefined> {
  return withIsoDatesOrUndefined(await (await db()).getTeam(id));
}

export async function insertScan(row: {
  id: string;
  organizationId?: string;
  teamId?: string;
  target: string;
  status: string;
}): Promise<void> {
  return (await db()).insertScan(row);
}

export async function updateScan(
  id: string,
  updates: { status: string; resultJson?: string; error?: string; completedAt?: string }
): Promise<void> {
  return (await db()).updateScan(id, updates);
}

export async function getScan(id: string): Promise<ScanRow | undefined> {
  return withIsoDatesOrUndefined(await (await db()).getScan(id));
}

export async function listScans(options: {
  organizationId?: string;
  teamId?: string;
  limit?: number;
  offset?: number;
}): Promise<ScanRow[]> {
  return (await (await db()).listScans(options)).map(withIsoDates);
}
