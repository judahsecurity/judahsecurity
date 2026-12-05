const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

const filename = path.resolve(__dirname, '../src/app/inventory/domain-inventory.ts');
const compiled = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
}).outputText;
const loaded = new Module(filename, module);
loaded._compile(compiled, filename);
const { domainInventoryContext, prepareDomainInventoryCsv } = loaded.exports;

test('analysts are restricted to their assigned organization and viewers cannot write', () => {
  assert.deepEqual(domainInventoryContext({ role: 'analyst', organization_id: 42 }, 1),
    { organizationId: 42, canWrite: true });
  assert.deepEqual(domainInventoryContext({ role: 'viewer', organization_id: 42 }),
    { organizationId: 42, canWrite: false });
  assert.deepEqual(domainInventoryContext({ role: 'analyst' }, 1),
    { organizationId: undefined, canWrite: false });
  assert.deepEqual(domainInventoryContext(null, 1),
    { organizationId: undefined, canWrite: false });
});

test('platform superusers can select an organization without an implicit org 1 fallback', () => {
  const platformUser = { role: 'admin', is_superuser: true };
  assert.deepEqual(domainInventoryContext(platformUser), { organizationId: undefined, canWrite: false });
  assert.deepEqual(domainInventoryContext(platformUser, 42), { organizationId: 42, canWrite: true });
  assert.deepEqual(domainInventoryContext(platformUser, NaN), { organizationId: undefined, canWrite: false });
});

test('domain additions are deduplicated and saved out of scope and unmonitored', () => {
  const result = prepareDomainInventoryCsv('EXAMPLE.TEST, example.test.\n app.example.test');
  assert.deepEqual(result.invalid, []);
  assert.equal(result.csv, 'value,asset_type,in_scope,is_monitored\nexample.test,DOMAIN,false,false\napp.example.test,SUBDOMAIN,false,false\n');
});

test('bad hostnames cannot produce a partial or formula-bearing import', () => {
  for (const input of ['https://example.test', '192.0.2.1', '@example.test', '=bad.test', 'bad..test', '-bad.test']) {
    const result = prepareDomainInventoryCsv(`good.test ${input}`);
    assert.equal(result.csv, '');
    assert.deepEqual(result.invalid, [input]);
  }
});
