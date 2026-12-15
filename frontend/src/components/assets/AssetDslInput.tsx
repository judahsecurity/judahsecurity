'use client';

import { useEffect, useState } from 'react';
import { HelpCircle, Search, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useI18n, tr } from '@/i18n';

/** Error the server returns for an invalid query (HTTP 400, detail object). */
export interface AssetDslError {
  message: string;
  position: number;
}

/** Pull a DSL error out of an API error, or null when it is something else. */
export function assetDslErrorFrom(error: unknown): AssetDslError | null {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  if (detail && typeof detail === 'object' && (detail as { error?: string }).error === 'invalid_dsl') {
    const d = detail as { message?: string; position?: number };
    return { message: d.message || tr('common.invalidQuery'), position: Number(d.position) || 0 };
  }
  return null;
}

const EXAMPLES: { query: string; meaning: string }[] = [
  { query: 'tech=nginx && port>=8000', get meaning() { return tr('assetDslInput.exNginxPort'); } },
  { query: 'title="log in" || title=signin', get meaning() { return tr('assetDslInput.exTitleEither'); } },
  { query: '(type==subdomain || type==domain) && status_code>=400', get meaning() { return tr('assetDslInput.exHostsError'); } },
  { query: 'tag==prod && risk>70', get meaning() { return tr('assetDslInput.exProdHighRisk'); } },
  { query: 'service=ssh && in_scope=true', get meaning() { return tr('assetDslInput.exInScopeSsh'); } },
  { query: 'host=staging tech!=cloudflare', get meaning() { return tr('assetDslInput.exStagingNotCloudflare'); } },
];

const FIELDS =
  'host, domain, name, root_domain, url, title, ip, port, service, technology (tech), tag (labels too), ' +
  'type, status, status_code, risk, ars, acs, live, in_scope, owned, public, login, country, asn, isp, ' +
  'hosting, os, source, criticality';

/**
 * Query box for the asset query language. The query runs on the server; an
 * invalid one comes back with a position, shown under the box with a caret.
 */
export function AssetDslInput({
  value,
  error,
  onApply,
}: {
  value: string;
  error: AssetDslError | null;
  onApply: (query: string) => void;
}) {
  const { t } = useI18n();
  const [draft, setDraft] = useState(value);
  const [help, setHelp] = useState(false);

  useEffect(() => setDraft(value), [value]);

  const apply = () => onApply(draft.trim());

  return (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') apply();
            }}
            placeholder={t('assetDslInput.queryEGTechNginx')}
            className={`pl-8 font-mono text-xs ${error ? 'border-red-500 focus-visible:ring-red-500' : ''}`}
            maxLength={1000}
            aria-label={t('common.assetQuery')}
            aria-invalid={!!error}
          />
        </div>
        <Button size="sm" variant="secondary" onClick={apply}>
          {t('common.runQuery')}
        </Button>
        {value && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setDraft('');
              onApply('');
            }}
            aria-label={t('common.clearQuery')}
          >
            <X className="h-4 w-4" />
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={() => setHelp((h) => !h)} aria-label={t('common.queryHelp')}>
          <HelpCircle className="h-4 w-4" />
        </Button>
      </div>
      {error && (
        <div className="rounded border border-red-500/40 bg-red-500/5 p-2 text-xs" role="alert">
          <p className="text-red-500">
            {error.message} (position {error.position + 1})
          </p>
          {value && (
            <pre className="mt-1 overflow-x-auto font-mono text-[11px] text-muted-foreground">
              {value}
              {'\n'}
              {' '.repeat(Math.min(error.position, value.length))}^
            </pre>
          )}
        </div>
      )}
      {help && (
        <div className="space-y-2 rounded border bg-muted/30 p-3 text-xs">
          <p>
            <strong>Operators:</strong> <code>=</code> {t('common.contains')} <code>==</code> {t('common.equals')} <code>!=</code> {t('assetDslInput.doesNotContainNotEqual')} <code>&gt; &gt;= &lt; &lt;=</code> {t('assetDslInput.numbersPortStatusCodeRisk')} <code>&amp;&amp;</code>/<code>AND</code>, <code>||</code>/<code>OR</code> {t('assetDslInput.andParenthesesAndBindsTighter')}
            <code> title=&quot;log in&quot;</code> {t('common.escapeWith')} <code>\&quot;</code>).
          </p>
          <p>
            <strong>Fields:</strong> {t('assetDslInput.portsAndServicesCountOnly', { FIELDS })}
          </p>
          <ul className="space-y-1">
            {EXAMPLES.map((ex) => (
              <li key={ex.query}>
                <button
                  type="button"
                  className="font-mono text-primary hover:underline"
                  onClick={() => {
                    setDraft(ex.query);
                    onApply(ex.query);
                  }}
                >
                  {ex.query}
                </button>{' '}
                <span className="text-muted-foreground">: {ex.meaning}</span>
              </li>
            ))}
          </ul>
          <p className="text-muted-foreground">
            {t('assetDslInput.theQueryIsCombinedAnd')}
          </p>
        </div>
      )}
    </div>
  );
}
