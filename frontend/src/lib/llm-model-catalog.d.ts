import type { LlmProviderFormat } from './api';

export interface OfficialBaseUrl {
  vendor: string;
  label: string;
  url: string;
  formats: LlmProviderFormat[];
}

export interface CatalogModel {
  key: string;
  label: string;
  vendor: string;
  provider_format: LlmProviderFormat;
  model: string;
  context_window: number | null;
  max_output_tokens: number | null;
}

export interface ModelLimits {
  context_window?: number;
  max_output_tokens?: number;
}

interface DraftLike {
  name: string;
  provider_format: LlmProviderFormat;
  base_url: string;
  model: string;
  context_window: string;
  max_output_tokens: string;
}

export const OFFICIAL_BASE_URLS: OfficialBaseUrl[];
export const MODEL_CATALOG: CatalogModel[];
export function catalogEntry(key: string): CatalogModel | null;
export function catalogMatch(format: LlmProviderFormat, model: string): CatalogModel | null;
export function baseUrlSuggestions(format: LlmProviderFormat, vendor?: string): OfficialBaseUrl[];
export function applyCatalogEntry<T extends DraftLike>(draft: T, entry: CatalogModel): T;
export function applyReportedLimits<T extends DraftLike>(draft: T, limits: ModelLimits | null | undefined): T;
