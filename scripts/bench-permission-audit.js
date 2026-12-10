#!/usr/bin/env node
/*
 * Benchmark for the permission audit component.
 *
 * Compares the total cost of auditing the six canonical fixtures for
 * `iterations` rounds against the cost of the EXISTING manifest parse path
 * (addons-linter's ManifestJSONParser, which performs relaxed-JSON parsing
 * and AJV schema validation). The acceptance budget is:
 *
 *   ratio = auditMs / legacyManifestParseMs <= 1.1
 *
 * Usage: node scripts/bench-permission-audit.js [iterations]
 * The package script runs it with `NODE_PATH=src:vendor`.
 */

const { performance } = require('node:perf_hooks');
const fs = require('node:fs');

// The benchmark runs from plain Node and needs Babel to load the ESM src/.
// @babel/register is a devDependency (installed for tests/build).
// eslint-disable-next-line import/no-extraneous-dependencies
const registerBabel = require('@babel/register');

(registerBabel.default || registerBabel)({
  extensions: ['.js'],
  presets: [['@babel/preset-env', { modules: 'commonjs' }]],
  ignore: [/node_modules/],
  cache: false,
});

// The manifest parser imports a blocked-host list as a raw text asset; under
// Jest/webpack a raw loader handles `.txt`, but plain Node needs this shim.
require.extensions['.txt'] = (module, filename) => {
  const content = fs.readFileSync(filename, 'utf8');
  module._compile(`module.exports = ${JSON.stringify(content)};`, filename);
};

const { auditExtensionPermissions } = require('../src/permission-audit');
const ManifestJSONParser = require('../src/parsers/manifestjson').default;
const Collector = require('../src/collector').default;
const {
  FIXTURES,
  auditInput,
  manifestJsonString,
} = require('../tests/unit/helpers/permission-audit-fixtures');

const ITERATIONS = Number.parseInt(
  process.argv[2] || process.env.BENCH_ITERATIONS || '1000',
  10
);
const WARMUP_ROUNDS = 100;
const LIMIT = 1.1;

function round3(value) {
  return Number(value.toFixed(3));
}

function round4(value) {
  return Number(value.toFixed(4));
}

function verifyCorrectness() {
  const failures = [];
  for (const fixture of FIXTURES) {
    const report = auditExtensionPermissions(auditInput(fixture));
    if (!report.ok) {
      failures.push(`${fixture.id}: audit returned ok=false (${report.error})`);
    }
    if (
      fixture.expect &&
      report.classification !== fixture.expect.classification
    ) {
      failures.push(
        `${fixture.id}: classification ${report.classification} !== expected ${fixture.expect.classification}`
      );
    }
    if (fixture.expect && report.decision !== fixture.expect.decision) {
      failures.push(
        `${fixture.id}: decision ${report.decision} !== expected ${fixture.expect.decision}`
      );
    }
  }
  if (failures.length > 0) {
    throw new Error(
      `Benchmark fixture correctness failed:\n${failures.join('\n')}`
    );
  }
}

/** Minimal IO stub so the legacy parser's file-existence checks work. */
function legacyParserOptions(fixture) {
  const files = { 'manifest.json': {} };
  for (const file of fixture.files || []) {
    if (file && file.path) {
      files[file.path] = {};
    }
  }
  return { io: { files } };
}

function parseLegacyManifest(fixture, collector) {
  return new ManifestJSONParser(
    manifestJsonString(fixture),
    collector,
    legacyParserOptions(fixture)
  );
}

function runWarmup() {
  const warmupCollector = new Collector();
  for (let round = 0; round < WARMUP_ROUNDS; round += 1) {
    for (const fixture of FIXTURES) {
      auditExtensionPermissions(auditInput(fixture));
      parseLegacyManifest(fixture, warmupCollector);
    }
  }
}

function measureAudit() {
  const startedAt = performance.now();
  for (let iteration = 0; iteration < ITERATIONS; iteration += 1) {
    for (const fixture of FIXTURES) {
      auditExtensionPermissions(auditInput(fixture));
    }
  }
  return performance.now() - startedAt;
}

function measureLegacyManifestParse() {
  // One collector per measured loop mirrors a real lint run's diagnostics
  // sink; the parser/schema work is the baseline "existing implementation".
  const collector = new Collector();
  const startedAt = performance.now();
  for (let iteration = 0; iteration < ITERATIONS; iteration += 1) {
    for (const fixture of FIXTURES) {
      parseLegacyManifest(fixture, collector);
    }
  }
  return performance.now() - startedAt;
}

function main() {
  verifyCorrectness();
  runWarmup();

  const auditMs = measureAudit();
  const legacyManifestParseMs = measureLegacyManifestParse();
  const ratio = auditMs / legacyManifestParseMs;
  const pass = ratio <= LIMIT;

  const result = {
    iterations: ITERATIONS,
    fixtures: FIXTURES.length,
    auditMs: round3(auditMs),
    legacyManifestParseMs: round3(legacyManifestParseMs),
    ratio: round4(ratio),
    limit: LIMIT,
    pass,
  };
  console.log(JSON.stringify(result, null, 2));
  if (!pass) {
    process.stderr.write(
      `Permission audit overhead ratio ${result.ratio} exceeds limit ${LIMIT}\n`
    );
  }
  process.exitCode = pass ? 0 : 1;
}

main();
