'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Cpu, Loader2 } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/hooks/use-toast';
import { api, getApiErrorMessage, type LlmProfile, type LlmSessionResolution } from '@/lib/api';
import { useAuth } from '@/store/auth';
import { useI18n } from '@/i18n';

type Chain = LlmSessionResolution['chain'];

const same = (a: Chain, ids: number[], rotate: boolean, roundRobin: boolean) => {
  const cur = a?.profile_ids ?? [];
  return cur.length === ids.length && cur.every((v, i) => v === ids[i])
    && Boolean(a?.rotate) === (ids.length > 1 && rotate)
    && (a?.rotation === 'round_robin') === (ids.length > 1 && roundRobin);
};

/** P6: change the run's model chain after launch; a running run uses it from its next model call. */
export function RunLlmChainCard({ sessionId, runActive }: { sessionId: string; runActive: boolean }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const { user } = useAuth();
  const readOnly = !!user && !user.is_superuser && user.role !== 'admin' && user.role !== 'analyst';
  const [profiles, setProfiles] = useState<LlmProfile[]>([]);
  const [current, setCurrent] = useState<Chain>(null);
  const [ids, setIds] = useState<number[]>([]);
  const [rotate, setRotate] = useState(false);
  const [roundRobin, setRoundRobin] = useState(false);
  const [saving, setSaving] = useState(false);

  const reset = (chain: Chain) => {
    setCurrent(chain);
    setIds(chain?.profile_ids ?? []);
    setRotate(Boolean(chain?.rotate));
    setRoundRobin(chain?.rotation === 'round_robin');
  };

  const load = useCallback(async () => {
    try {
      const [res, list] = await Promise.all([
        api.getSessionLlmResolution(sessionId), api.getLlmProfiles(),
      ]);
      reset(res.chain);
      setProfiles(list.profiles.filter((p) => p.enabled));
    } catch {
      /* the card stays empty */
    }
  }, [sessionId]);

  useEffect(() => { load(); }, [load]);

  const ordered = useMemo(() => [
    ...ids.map((id) => profiles.find((p) => p.id === id)).filter((p): p is LlmProfile => Boolean(p)),
    ...profiles.filter((p) => !ids.includes(p.id)),
  ], [ids, profiles]);

  const toggle = (id: number, on: boolean) =>
    setIds((prev) => (on ? (prev.includes(id) ? prev : [...prev, id]) : prev.filter((x) => x !== id)));
  const move = (id: number, delta: number) => setIds((prev) => {
    const i = prev.indexOf(id);
    const j = i + delta;
    if (i < 0 || j < 0 || j >= prev.length) return prev;
    const next = prev.slice();
    [next[i], next[j]] = [next[j], next[i]];
    return next;
  });

  const save = async () => {
    setSaving(true);
    try {
      const res = await api.updateSessionLlmChain(sessionId, {
        llm_profile_ids: ids,
        llm_rotate: ids.length > 1 && rotate,
        llm_rotation: ids.length > 1 && roundRobin ? 'round_robin' : 'priority',
      });
      reset(res.chain);
      toast({
        title: t('runLlmChain.saved'),
        description: res.applies === 'next_model_call' ? t('runLlmChain.appliesNextCall') : t('runLlmChain.appliesNextRun'),
      });
    } catch (err) {
      toast({ variant: 'destructive', title: t('runLlmChain.saveFailed'), description: getApiErrorMessage(err) });
    } finally {
      setSaving(false);
    }
  };

  if (!profiles.length && !current) return null;
  const dirty = !same(current, ids, rotate, roundRobin);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Cpu className="h-4 w-4" /> {t('runLlmChain.title')}
        </CardTitle>
        <Badge variant="outline" className="text-[10px]">
          {current?.profile_ids.length ? t('runLlmChain.ownChain', { count: current.profile_ids.length }) : t('runLlmChain.orgRouting')}
        </Badge>
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-xs text-muted-foreground">
          {runActive ? t('runLlmChain.hintRunning') : t('runLlmChain.hintIdle')}
        </p>
        <div className="max-h-44 space-y-1 overflow-y-auto rounded-md border border-border/60 p-2">
          {ordered.map((p) => {
            const pos = ids.indexOf(p.id);
            return (
              <div key={p.id} className="flex items-center gap-2 text-xs">
                <Checkbox id={`run-chain-${p.id}`} checked={pos >= 0} disabled={readOnly}
                  onCheckedChange={(v) => toggle(p.id, v === true)} />
                <label htmlFor={`run-chain-${p.id}`} className="flex-1 truncate">
                  {pos >= 0 && <span className="mr-1 text-muted-foreground">{pos + 1}.</span>}
                  {p.name} <span className="text-muted-foreground">· {p.model}</span>
                </label>
                {pos >= 0 && !readOnly && (
                  <>
                    <Button type="button" variant="ghost" size="icon" className="h-6 w-6" disabled={pos === 0}
                      onClick={() => move(p.id, -1)} aria-label={t('common.moveUp')}>
                      <ArrowUp className="h-3 w-3" />
                    </Button>
                    <Button type="button" variant="ghost" size="icon" className="h-6 w-6" disabled={pos === ids.length - 1}
                      onClick={() => move(p.id, 1)} aria-label={t('common.moveDown')}>
                      <ArrowDown className="h-3 w-3" />
                    </Button>
                  </>
                )}
              </div>
            );
          })}
        </div>
        {ids.length > 1 && (
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <Switch id="run-chain-rotate" checked={rotate} onCheckedChange={setRotate} disabled={readOnly} />
              <Label htmlFor="run-chain-rotate" className="text-xs font-normal">
                {t('launchAssessmentDialog.rotateSuccessiveSpecialistRunsStart')}
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <Switch id="run-chain-rr" checked={roundRobin} onCheckedChange={setRoundRobin} disabled={readOnly} />
              <Label htmlFor="run-chain-rr" className="text-xs font-normal">
                {t('launchAssessmentDialog.roundRobinSpreadCallsOver')}
              </Label>
            </div>
          </div>
        )}
        {!readOnly && (
          <div className="flex justify-end gap-2">
            <Button variant="ghost" size="sm" className="h-7 text-xs" disabled={!dirty || saving} onClick={() => reset(current)}>
              {t('common.reset')}
            </Button>
            <Button size="sm" className="h-7 text-xs" disabled={!dirty || saving} onClick={save}>
              {saving && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}
              {ids.length ? t('runLlmChain.apply') : t('runLlmChain.useOrgRouting')}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
