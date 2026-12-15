// A small preset catalog for the LLM profile dialog: pick a model before any
// credentials exist, pre-fill its token limits, and offer the vendor's
// official API base URL. Limits are the vendors' published figures at the
// time of writing; a provider's own model list (when it reports limits)
// takes precedence once a key is entered.

/** Official API base URLs, by vendor. */
export const OFFICIAL_BASE_URLS = [
  { vendor: 'anthropic', label: 'Anthropic', url: 'https://api.anthropic.com', formats: ['anthropic'] },
  { vendor: 'openai', label: 'OpenAI', url: 'https://api.openai.com/v1', formats: ['openai', 'openai_compatible'] },
  { vendor: 'openrouter', label: 'OpenRouter', url: 'https://openrouter.ai/api/v1', formats: ['openai_compatible'] },
  { vendor: 'deepseek', label: 'DeepSeek', url: 'https://api.deepseek.com/v1', formats: ['openai_compatible'] },
  { vendor: 'groq', label: 'Groq', url: 'https://api.groq.com/openai/v1', formats: ['openai_compatible'] },
  { vendor: 'mistral', label: 'Mistral', url: 'https://api.mistral.ai/v1', formats: ['openai_compatible'] },
];

/** Preset models. `vendor` links an entry to its official base URL. */
export const MODEL_CATALOG = [
  { key: 'anthropic-sonnet-4-5', label: 'Claude Sonnet 4.5', vendor: 'anthropic', provider_format: 'anthropic',
    model: 'claude-sonnet-4-5', context_window: 200000, max_output_tokens: 64000 },
  { key: 'anthropic-opus-4-1', label: 'Claude Opus 4.1', vendor: 'anthropic', provider_format: 'anthropic',
    model: 'claude-opus-4-1', context_window: 200000, max_output_tokens: 32000 },
  { key: 'anthropic-haiku-4-5', label: 'Claude Haiku 4.5', vendor: 'anthropic', provider_format: 'anthropic',
    model: 'claude-haiku-4-5', context_window: 200000, max_output_tokens: 64000 },
  { key: 'openai-gpt-5', label: 'GPT-5', vendor: 'openai', provider_format: 'openai',
    model: 'gpt-5', context_window: 400000, max_output_tokens: 128000 },
  { key: 'openai-gpt-4-1', label: 'GPT-4.1', vendor: 'openai', provider_format: 'openai',
    model: 'gpt-4.1', context_window: 1047576, max_output_tokens: 32768 },
  { key: 'openai-gpt-4o', label: 'GPT-4o', vendor: 'openai', provider_format: 'openai',
    model: 'gpt-4o', context_window: 128000, max_output_tokens: 16384 },
  { key: 'openai-o4-mini', label: 'o4-mini', vendor: 'openai', provider_format: 'openai',
    model: 'o4-mini', context_window: 200000, max_output_tokens: 100000 },
  { key: 'openrouter-sonnet-4-5', label: 'Claude Sonnet 4.5 (OpenRouter)', vendor: 'openrouter',
    provider_format: 'openai_compatible', model: 'anthropic/claude-sonnet-4.5',
    context_window: 200000, max_output_tokens: 64000 },
  { key: 'deepseek-chat', label: 'DeepSeek Chat', vendor: 'deepseek', provider_format: 'openai_compatible',
    model: 'deepseek-chat', context_window: 128000, max_output_tokens: 8192 },
  { key: 'groq-llama-3-3-70b', label: 'Llama 3.3 70B (Groq)', vendor: 'groq', provider_format: 'openai_compatible',
    model: 'llama-3.3-70b-versatile', context_window: 131072, max_output_tokens: 32768 },
  { key: 'mistral-large', label: 'Mistral Large', vendor: 'mistral', provider_format: 'openai_compatible',
    model: 'mistral-large-latest', context_window: 128000, max_output_tokens: null },
  { key: 'ollama-llama-3-1-8b', label: 'Llama 3.1 8B (Ollama)', vendor: '', provider_format: 'ollama',
    model: 'llama3.1:8b', context_window: 131072, max_output_tokens: null },
];

export function catalogEntry(key) {
  return MODEL_CATALOG.find((entry) => entry.key === key) || null;
}

/** Catalog entry whose model id equals `model` for this format, if any. */
export function catalogMatch(format, model) {
  const id = String(model || '').trim();
  if (!id) return null;
  return MODEL_CATALOG.find((entry) => entry.model === id && entry.provider_format === format) || null;
}

/** Official base URLs that make sense for a provider format (vendor first when given). */
export function baseUrlSuggestions(format, vendor) {
  const list = OFFICIAL_BASE_URLS.filter((item) => item.formats.includes(format));
  if (!vendor) return list;
  return list.slice().sort((a, b) => (a.vendor === vendor ? -1 : b.vendor === vendor ? 1 : 0));
}

const asText = (n) => (n === null || n === undefined ? '' : String(n));

/**
 * Draft fields after choosing a catalog preset. Format, model and limits come
 * from the preset; the base URL is set to the vendor's official one only when
 * the field is empty or still holds another official URL (a custom gateway
 * the user typed is kept). Credentials and every other field are untouched.
 */
export function applyCatalogEntry(draft, entry) {
  const official = OFFICIAL_BASE_URLS.find((item) => item.vendor === entry.vendor);
  const current = String(draft.base_url || '').trim();
  const isOfficial = !current || OFFICIAL_BASE_URLS.some((item) => item.url === current);
  return {
    ...draft,
    provider_format: entry.provider_format,
    model: entry.model,
    name: String(draft.name || '').trim() ? draft.name : entry.label,
    context_window: asText(entry.context_window),
    max_output_tokens: asText(entry.max_output_tokens),
    base_url: isOfficial ? (official ? official.url : '') : draft.base_url,
  };
}

/**
 * Fill context window / max output from limits a provider reported for the
 * chosen model. Only empty fields are filled: a value the user typed wins.
 */
export function applyReportedLimits(draft, limits) {
  if (!limits) return draft;
  const next = { ...draft };
  if (!String(draft.context_window || '').trim() && limits.context_window) next.context_window = String(limits.context_window);
  if (!String(draft.max_output_tokens || '').trim() && limits.max_output_tokens) next.max_output_tokens = String(limits.max_output_tokens);
  return next;
}
