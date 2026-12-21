import assert from 'node:assert/strict';
import test from 'node:test';
import { publicCatalog } from './model-catalog.mjs';

const paths = { '/v1/chat/completions': { post: {} }, '/v1/models': { get: {} } };
const row = { alias: 'chat', entry: 'internal/revision', paths: ['/v1/chat/completions'], lifecycle: 'Use chat-next after rollout' };
const selection = { install: 'Example install', release: 'r2', models: [row] };
const entry = { mode: 'chat', max_input_tokens: 800, max_output_tokens: 120, is_deprecated: true, supports_function_calling: true, input_cost_per_token: 123 };
const sheet = { [row.entry]: entry, 'dev-only': entry };

test('only the selected public name, capabilities and lifecycle leave the datasheet', () => {
  assert.deepEqual(publicCatalog(sheet, selection, paths), {
    install: 'Example install', release: 'r2', models: [{
      alias: 'chat', paths: row.paths, mode: 'chat', context: null, input: 800, output: 120,
      features: ['Tool calls'], deprecated: true, lifecycle: row.lifecycle,
    }],
  });
});

test('unknown limits stay unknown, and a verified empty inventory is allowed', () => {
  assert.deepEqual(publicCatalog({}, { ...selection, models: [] }, paths).models, []);
  const [model] = publicCatalog({ [row.entry]: { mode: 'embedding', context_length: 100 } }, selection, paths).models;
  assert.equal(model.context, 100);
  assert.equal(model.input, null);
  assert.equal(model.output, null);
});

test('refuse dangling or ambiguous aliases, undocumented or non-POST paths and malformed caps', () => {
  const generate = (models) => publicCatalog(sheet, { ...selection, models }, paths);
  assert.throws(() => generate([row, row]), /Duplicate alias/);
  assert.throws(() => generate([{ ...row, entry: 'constructor' }]), /No datasheet row/);
  for (const invalid of [[], ['/api/logs'], ['/v1/models']]) {
    assert.throws(() => generate([{ ...row, paths: invalid }]), /POST paths/);
  }
  assert.throws(() => publicCatalog({ [row.entry]: { ...entry, max_input_tokens: '800' } }, selection, paths), /Invalid max_input_tokens/);
});
