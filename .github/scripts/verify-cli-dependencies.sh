#!/usr/bin/env bash
# Fails when the published CLI (ts/package.json) gains a runtime dependency that
# is not in .github/cli-runtime-dependencies.json, or when a required runtime
# dependency is not pinned to an exact version.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

node - <<'JS'
const fs = require('fs');
const pkg = JSON.parse(fs.readFileSync('ts/package.json', 'utf8'));
const allow = JSON.parse(fs.readFileSync('.github/cli-runtime-dependencies.json', 'utf8'));
const problems = [];

for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies']) {
  const declared = pkg[field] ?? {};
  const names = Array.isArray(declared) ? declared : Object.keys(declared);
  const allowed = new Set(allow[field] ?? []);
  for (const name of names) {
    if (!allowed.has(name)) {
      problems.push(`${field}: "${name}" is not allowed. Prefer a Node built-in; if it is really needed, add it to .github/cli-runtime-dependencies.json in a reviewed change.`);
    }
  }
}

for (const [name, range] of Object.entries(pkg.dependencies ?? {})) {
  if (!/^\d+\.\d+\.\d+$/.test(range)) {
    problems.push(`dependencies: "${name}" must be pinned to an exact version, not "${range}".`);
  }
}

if (problems.length) {
  console.error('cli dependencies:');
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log(`cli dependencies: ok (${Object.keys(pkg.dependencies ?? {}).join(', ') || 'none'})`);
JS
