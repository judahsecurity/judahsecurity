'use client';

import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import type { LlmProviderFormat } from '@/lib/api';
import { useT } from '@/i18n';

export type LlmProfileLimitsDraft = {
  rate_per_second: string;
  rate_per_minute: string;
  thinking_budget_tokens: string;
  reasoning_effort: '' | 'minimal' | 'low' | 'medium' | 'high';
};

export const EMPTY_LIMITS: LlmProfileLimitsDraft = {
  rate_per_second: '', rate_per_minute: '', thinking_budget_tokens: '', reasoning_effort: '',
};

const SELECT = 'h-9 w-full rounded-md border bg-background px-2 text-sm';

/** Client-side checks mirroring the backend (llm_profiles.validate_reasoning_fields). */
export function limitsError(format: LlmProviderFormat, d: LlmProfileLimitsDraft, maxOutput: string): string | null {
  const rps = d.rate_per_second.trim();
  if (rps && !(Number(rps) > 0 && Number(rps) <= 1000)) return 'llmLimits.error.rps';
  const rpm = d.rate_per_minute.trim();
  if (rpm && !(Number.isInteger(Number(rpm)) && Number(rpm) >= 1 && Number(rpm) <= 100000)) return 'llmLimits.error.rpm';
  const budget = d.thinking_budget_tokens.trim();
  if (budget) {
    if (format !== 'anthropic') return 'llmLimits.error.thinkingFormat';
    const n = Number(budget);
    if (!Number.isInteger(n) || n < 1024 || n > 128000) return 'llmLimits.error.thinkingRange';
    if (maxOutput.trim() && Number(maxOutput) <= n) return 'llmLimits.error.thinkingMax';
  }
  if (d.reasoning_effort && format !== 'openai' && format !== 'openai_compatible') return 'llmLimits.error.effortFormat';
  return null;
}

/** f6: per-profile shared rate limit and reasoning controls for the LLM profile dialog. */
export function LlmProfileLimitsFields({ format, value, onChange }: {
  format: LlmProviderFormat;
  value: LlmProfileLimitsDraft;
  onChange: <K extends keyof LlmProfileLimitsDraft>(key: K, v: LlmProfileLimitsDraft[K]) => void;
}) {
  const t = useT();
  const anthropic = format === 'anthropic';
  const openai = format === 'openai' || format === 'openai_compatible';
  return (
    <>
      <div className="space-y-2">
        <Label>{t('llmLimits.rps')}</Label>
        <Input type="number" step="0.1" min="0" value={value.rate_per_second}
          onChange={(e) => onChange('rate_per_second', e.target.value)} placeholder={t('llmLimits.unlimited')} />
      </div>
      <div className="space-y-2">
        <Label>{t('llmLimits.rpm')}</Label>
        <Input type="number" min="1" value={value.rate_per_minute}
          onChange={(e) => onChange('rate_per_minute', e.target.value)} placeholder={t('llmLimits.unlimited')} />
      </div>
      <p className="text-xs text-muted-foreground md:col-span-2">{t('llmLimits.rateHint')}</p>
      {anthropic && (
        <div className="space-y-2 md:col-span-2">
          <Label>{t('llmLimits.thinking')}</Label>
          <Input type="number" min="1024" max="128000" value={value.thinking_budget_tokens}
            onChange={(e) => onChange('thinking_budget_tokens', e.target.value)} placeholder={t('llmLimits.off')} />
          <p className="text-xs text-muted-foreground">{t('llmLimits.thinkingHint')}</p>
        </div>
      )}
      {openai && (
        <div className="space-y-2 md:col-span-2">
          <Label>{t('llmLimits.effort')}</Label>
          <select className={SELECT} value={value.reasoning_effort}
            onChange={(e) => onChange('reasoning_effort', e.target.value as LlmProfileLimitsDraft['reasoning_effort'])}>
            <option value="">{t('llmLimits.off')}</option>
            <option value="minimal">{t('llmLimits.effortMinimal')}</option>
            <option value="low">{t('llmLimits.effortLow')}</option>
            <option value="medium">{t('llmLimits.effortMedium')}</option>
            <option value="high">{t('llmLimits.effortHigh')}</option>
          </select>
          <p className="text-xs text-muted-foreground">{t('llmLimits.effortHint')}</p>
        </div>
      )}
    </>
  );
}
