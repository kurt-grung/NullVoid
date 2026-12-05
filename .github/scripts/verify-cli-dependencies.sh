#!/usr/bin/env bash
# The published CLI (ts/package.json) ships with no runtime dependencies (#100).
# Fails when:
#   - ts/package.json declares a runtime dependency not listed in
#     .github/cli-runtime-dependencies.json, or one not pinned exactly;
#   - `npm ls --omit=dev` for the CLI shows any installed package.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

node - <<'JS'
const fs = require('fs');
const { execFileSync } = require('child_process');

const pkg = JSON.parse(fs.readFileSync('ts/package.json', 'utf8'));
const allow = JSON.parse(fs.readFileSync('.github/cli-runtime-dependencies.json', 'utf8'));
const problems = [];

const fields = ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies'];
for (const field of fields) {
  const declared = pkg[field] ?? {};
  const names = Array.isArray(declared) ? declared : Object.keys(declared);
  const allowed = new Set(allow[field] ?? []);
  for (const name of names) {
    if (!allowed.has(name)) {
      problems.push(`${field}: "${name}" is not allowed. Use a Node built-in or write the code in the CLI; if it is really needed, add it to .github/cli-runtime-dependencies.json in a reviewed change.`);
    }
  }
  if (!Array.isArray(declared)) {
    for (const [name, range] of Object.entries(declared)) {
      if (!/^\d+\.\d+\.\d+$/.test(range)) {
        problems.push(`${field}: "${name}" must be pinned to an exact version, not "${range}".`);
      }
    }
  }
}

// What a user actually gets: the CLI's production dependency tree.
let tree;
try {
  tree = JSON.parse(execFileSync('npm', ['ls', '--omit=dev', '--all', '--json', '--workspace=nullvoid'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));
} catch (error) {
  tree = JSON.parse(error.stdout || '{}');
}
const installed = [];
const walk = (deps, trail) => {
  for (const [name, info] of Object.entries(deps ?? {})) {
    if (name === 'nullvoid' && trail.length === 0) {
      walk(info.dependencies, [name]);
      continue;
    }
    installed.push([...trail, name].join(' > '));
    walk(info.dependencies, [...trail, name]);
  }
};
walk(tree.dependencies, []);
const allowedInstalled = new Set([...(allow.dependencies ?? []), ...(allow.optionalDependencies ?? [])]);
for (const entry of installed) {
  const top = entry.split(' > ')[1];
  if (!allowedInstalled.has(top)) problems.push(`npm ls --omit=dev: unexpected package ${entry}`);
}

if (problems.length) {
  console.error('cli dependencies:');
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
const deps = Object.keys(pkg.dependencies ?? {});
console.log(`cli dependencies: ok (${deps.length ? deps.join(', ') : 'none'})`);
JS
