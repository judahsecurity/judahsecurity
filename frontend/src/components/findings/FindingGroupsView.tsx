'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ChevronDown, ChevronRight, Loader2 } from 'lucide-react';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { api, getApiErrorMessage, type FindingAssetGroup, type FindingRunGroup } from '@/lib/api';
import { useI18n } from '@/i18n';

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_CLASS: Record<string, string> = {
  critical: 'bg-red-600/15 text-red-500', high: 'bg-orange-500/15 text-orange-500',
  medium: 'bg-yellow-500/15 text-yellow-600', low: 'bg-blue-500/15 text-blue-500', info: 'bg-muted text-muted-foreground',
};

function SeverityCounts({ counts }: { counts: Record<string, number> }) {
  return (
    <span className="flex gap-1">
      {SEV_ORDER.filter((s) => counts[s]).map((s) => (
        <span key={s} className={`rounded px-1.5 text-[11px] tabular-nums ${SEV_CLASS[s]}`}>{counts[s]} {s}</span>
      ))}
    </span>
  );
}

/** Findings grouped as a tree by originating agent run or by root domain / asset. */
export function FindingGroupsView({ by, includeOutOfScope, onOpenFinding }: {
  by: 'run' | 'asset';
  includeOutOfScope?: boolean;
  onOpenFinding: (id: number) => void;
}) {
  const { t } = useI18n();
  const [groups, setGroups] = useState<FindingRunGroup[] | FindingAssetGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set());

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api.getFindingGroups(by, { include_out_of_scope: includeOutOfScope })
      .then((res) => { if (!cancelled) setGroups(res.groups); })
      .catch((err) => { if (!cancelled) setError(getApiErrorMessage(err)); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [by, includeOutOfScope]);

  const toggle = (key: string) => setOpen((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  return (
    <Card className="overflow-hidden border-border/70">
      <div className="border-b border-border/70 bg-muted/20 px-4 py-3 text-sm font-semibold">
        {t('common.groupedBy')} {by === 'run' ? t('common.agentRun') : t('findingGroupsView.rootDomainAndAsset')}
      </div>
      <div className="max-h-[420px] overflow-y-auto p-2 text-sm">
        {loading && <div className="flex justify-center py-6"><Loader2 className="h-5 w-5 animate-spin" /></div>}
        {error && <p className="p-3 text-destructive">{error}</p>}
        {!loading && !error && groups.length === 0 && <p className="p-3 text-muted-foreground">{t('findingGroupsView.noFindingsToGroup')}</p>}
        {!loading && by === 'run' && (groups as FindingRunGroup[]).map((g) => {
          const key = g.session_id || 'none';
          return (
            <div key={key} className="rounded hover:bg-muted/30">
              <button type="button" className="flex w-full items-center gap-2 px-2 py-1.5 text-left" onClick={() => toggle(key)}>
                {open.has(key) ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                <span className="flex-1 truncate">
                  {g.session_id ? (g.title || g.session_id.slice(0, 8)) : t('findingGroupsView.notFromAnAgentRun')}
                  {g.session_id && !g.exists && <span className="ml-2 text-xs text-muted-foreground">{t('common.runDeleted')}</span>}
                </span>
                <SeverityCounts counts={g.by_severity} />
                <Badge variant="outline">{g.total}</Badge>
              </button>
              {open.has(key) && (
                <div className="ml-8 space-y-0.5 pb-2">
                  {g.session_id && g.exists && (
                    <Link href={`/agent?session=${encodeURIComponent(g.session_id)}`} className="text-xs text-primary hover:underline">{t('common.openRun')}</Link>
                  )}
                  {g.items.map((f) => (
                    <button key={f.id} type="button" onClick={() => onOpenFinding(f.id)}
                      className="flex w-full items-center gap-2 rounded px-2 py-1 text-left text-xs hover:bg-muted/50">
                      <span className={`rounded px-1.5 ${SEV_CLASS[f.severity] ?? ''}`}>{f.severity}</span>
                      <span className="flex-1 truncate">{f.title}</span>
                      <span className="truncate text-muted-foreground">{f.asset}</span>
                    </button>
                  ))}
                  {g.items.length < g.total && (
                    <p className="px-2 text-xs text-muted-foreground">{t('findingGroupsView.moreNotShown', { value: g.total - g.items.length })}</p>
                  )}
                </div>
              )}
            </div>
          );
        })}
        {!loading && by === 'asset' && (groups as FindingAssetGroup[]).map((g) => (
          <div key={g.root} className="rounded hover:bg-muted/30">
            <button type="button" className="flex w-full items-center gap-2 px-2 py-1.5 text-left" onClick={() => toggle(g.root)}>
              {open.has(g.root) ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
              <span className="flex-1 truncate font-medium">{g.root}</span>
              <SeverityCounts counts={g.by_severity} />
              <Badge variant="outline">{g.total}</Badge>
            </button>
            {open.has(g.root) && (
              <div className="ml-8 space-y-0.5 pb-2">
                {g.assets.map((a) => (
                  <Link key={a.asset_id} href={`/assets/${a.asset_id}`}
                    className="flex items-center gap-2 rounded px-2 py-1 text-xs hover:bg-muted/50">
                    <span className="flex-1 truncate">{a.value}</span>
                    <span className="text-muted-foreground">{a.asset_type}</span>
                    <SeverityCounts counts={a.by_severity} />
                    <Badge variant="outline">{a.total}</Badge>
                  </Link>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </Card>
  );
}
