import assert from 'node:assert/strict';
import test from 'node:test';

import {
  MODEL_CATALOG, OFFICIAL_BASE_URLS, applyCatalogEntry, applyReportedLimits, baseUrlSuggestions,
  catalogEntry, catalogMatch,
} from './llm-model-catalog.mjs';

const draft = (over = {}) => ({
  name: '', provider_format: 'openai_compatible', base_url: '', model: '', api_key: '',
  context_window: '', max_output_tokens: '', ...over,
});

test('catalog entries are well formed and unique', () => {
  const keys = new Set();
  for (const entry of MODEL_CATALOG) {
    assert.ok(!keys.has(entry.key), entry.key);
    keys.add(entry.key);
    assert.ok(entry.model && entry.label && entry.provider_format);
    assert.ok(entry.context_window > 0);
    if (entry.max_output_tokens !== null) assert.ok(entry.max_output_tokens > 0 && entry.max_output_tokens <= entry.context_window);
    if (entry.vendor) assert.ok(OFFICIAL_BASE_URLS.some((u) => u.vendor === entry.vendor), entry.vendor);
  }
  for (const item of OFFICIAL_BASE_URLS) assert.match(item.url, /^https:\/\//);
});

test('choosing a preset fills model, format, limits and the official URL, not the key', () => {
  const entry = catalogEntry('anthropic-sonnet-4-5');
  const out = applyCatalogEntry(draft({ api_key: 'kept' }), entry);
  assert.equal(out.provider_format, 'anthropic');
  assert.equal(out.model, 'claude-sonnet-4-5');
  assert.equal(out.context_window, '200000');
  assert.equal(out.max_output_tokens, '64000');
  assert.equal(out.base_url, 'https://api.anthropic.com');
  assert.equal(out.api_key, 'kept');
  assert.equal(out.name, entry.label);
});

test('a custom gateway URL and a typed name are kept', () => {
  const out = applyCatalogEntry(draft({ base_url: 'https://gw.corp.example/v1', name: 'mine' }),
    catalogEntry('openai-gpt-4o'));
  assert.equal(out.base_url, 'https://gw.corp.example/v1');
  assert.equal(out.name, 'mine');
  // Switching between official vendors follows the preset.
  const moved = applyCatalogEntry(draft({ base_url: 'https://api.openai.com/v1' }), catalogEntry('deepseek-chat'));
  assert.equal(moved.base_url, 'https://api.deepseek.com/v1');
});

test('presets without a published output limit clear the field', () => {
  const out = applyCatalogEntry(draft({ max_output_tokens: '999' }), catalogEntry('mistral-large'));
  assert.equal(out.max_output_tokens, '');
});

test('reported limits fill only empty fields', () => {
  const out = applyReportedLimits(draft({ max_output_tokens: '1000' }),
    { context_window: 32768, max_output_tokens: 4096 });
  assert.equal(out.context_window, '32768');
  assert.equal(out.max_output_tokens, '1000');
  const same = draft();
  assert.equal(applyReportedLimits(same, null), same);
});

test('matching and base URL suggestions', () => {
  assert.equal(catalogMatch('openai', 'gpt-4o').key, 'openai-gpt-4o');
  assert.equal(catalogMatch('anthropic', 'gpt-4o'), null);
  assert.equal(catalogMatch('openai', ''), null);
  const urls = baseUrlSuggestions('openai_compatible', 'groq');
  assert.equal(urls[0].vendor, 'groq');
  assert.ok(!urls.some((u) => u.vendor === 'anthropic'));
  assert.deepEqual(baseUrlSuggestions('ollama'), []);
});
