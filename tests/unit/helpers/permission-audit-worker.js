/* Worker-thread entry for the permission audit concurrency test.
 *
 * Jest does not transform files loaded inside a worker_threads context, so we
 * register Babel explicitly (the src modules use ESM syntax) and then run
 * the audit over the shared fixtures. Each worker gets its own module graph
 * and its own bounded state: there is no shared mutable audit state.
 */

const { parentPort, workerData } = require('node:worker_threads');

const registerBabel = require('@babel/register');

(registerBabel.default || registerBabel)({
  extensions: ['.js'],
  presets: [['@babel/preset-env', { modules: 'commonjs' }]],
  ignore: [/node_modules/],
  cache: false,
});

const { auditExtensionPermissions } = require('../../../src/permission-audit');
const { FIXTURES, auditInput } = require('./permission-audit-fixtures');

const rounds = Number(workerData?.rounds || 25);
const fixtureIds = Array.isArray(workerData?.fixtureIds)
  ? workerData.fixtureIds
  : FIXTURES.map((fixture) => fixture.id);

const summary = [];
let error = null;

try {
  for (let round = 0; round < rounds; round += 1) {
    for (const fixture of FIXTURES) {
      if (fixtureIds.includes(fixture.id)) {
        const report = auditExtensionPermissions(auditInput(fixture), {});
        summary.push({
          id: fixture.id,
          round,
          ok: report.ok,
          classification: report.classification,
          decision: report.decision,
          rejectionCodes: report.rejectionCodes,
        });
        if (!report.ok) {
          throw new Error(
            `Audit returned ok=false for fixture ${fixture.id}: ${report.error}`
          );
        }
      }
    }
  }
} catch (caught) {
  error = {
    message: caught?.message || String(caught),
    stack: caught?.stack || '',
  };
}

parentPort.postMessage({ pid: process.pid, rounds, summary, error });
