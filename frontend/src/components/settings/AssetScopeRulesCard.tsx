'use client';

import { useCallback, useEffect, useState } from 'react';
import { Ban, CheckCircle2, Loader2, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import {
  api, getApiErrorMessage, type AssetScopeRule, type AssetScopeRuleTest,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

const SELECT = 'h-9 rounded-md border bg-background px-2 text-sm';
type Kind = AssetScopeRule['kind'];
type Action = AssetScopeRule['action'];

const KIND_KEYS = {
  domain_suffix: 'assetRules.kind.domainSuffix',
  exact_host: 'assetRules.kind.exactHost',
  cidr: 'assetRules.kind.cidr',
  regex: 'assetRules.kind.regex',
} as const;

const PLACEHOLDER_KEYS = {
  domain_suffix: 'assetRules.placeholder.domainSuffix',
  exact_host: 'assetRules.placeholder.exactHost',
  cidr: 'assetRules.placeholder.cidr',
  regex: 'assetRules.placeholder.regex',
} as const;

/**
 * f6: asset block/allow rules applied before any host becomes an asset
 * (agent add_asset, scan ingest, Android ingest, bbot / ScopeSentry imports).
 * Admin only; every change is audited.
 */
export function AssetScopeRulesCard() {
  const t = useT();
  const { toast } = useToast();
  const [rules, setRules] = useState<AssetScopeRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [action, setAction] = useState<Action>('block');
  const [kind, setKind] = useState<Kind>('domain_suffix');
  const [pattern, setPattern] = useState('');
  const [note, setNote] = useState('');
  const [sessionId, setSessionId] = useState('');
  const [testHost, setTestHost] = useState('');
  const [testResult, setTestResult] = useState<AssetScopeRuleTest | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setRules((await api.getAssetScopeRules()).rules);
    } catch (err) {
      toast({ title: t('assetRules.loadFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { void load(); }, [load]);

  const add = async () => {
    setBusy(true);
    try {
      await api.createAssetScopeRule({
        action, kind, pattern: pattern.trim(), note: note.trim(), enabled: true,
        session_id: sessionId.trim() || null,
      });
      setPattern('');
      setNote('');
      toast({ title: t('assetRules.added') });
      await load();
    } catch (err) {
      toast({ title: t('assetRules.refused'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const toggle = async (rule: AssetScopeRule, enabled: boolean) => {
    try {
      await api.updateAssetScopeRule(rule.id, { enabled });
      await load();
    } catch (err) {
      toast({ title: t('assetRules.saveFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const remove = async (rule: AssetScopeRule) => {
    if (!window.confirm(t('assetRules.confirmDelete', { pattern: rule.pattern }))) return;
    try {
      await api.deleteAssetScopeRule(rule.id);
      await load();
    } catch (err) {
      toast({ title: t('assetRules.saveFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const test = async () => {
    try {
      setTestResult(await api.testAssetScopeRules(testHost.trim(), sessionId.trim() || undefined));
    } catch (err) {
      toast({ title: t('assetRules.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2"><Ban className="h-5 w-5" /> {t('assetRules.title')}</CardTitle>
          <CardDescription>{t('assetRules.description')}</CardDescription>
        </div>
        <Button variant="ghost" size="icon" onClick={() => void load()} aria-label={t('common.refresh')}>
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
        </Button>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="space-y-1 md:col-span-2"><Label>{t('assetRules.action')}</Label>
            <select className={SELECT} value={action} onChange={(e) => setAction(e.target.value as Action)}>
              <option value="block">{t('assetRules.action.block')}</option>
              <option value="allow">{t('assetRules.action.allow')}</option>
            </select></div>
          <div className="space-y-1 md:col-span-2"><Label>{t('assetRules.kind')}</Label>
            <select className={SELECT} value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
              {(Object.keys(KIND_KEYS) as Kind[]).map((k) => <option key={k} value={k}>{t(KIND_KEYS[k])}</option>)}
            </select></div>
          <div className="space-y-1 md:col-span-3"><Label>{t('assetRules.pattern')}</Label>
            <Input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder={t(PLACEHOLDER_KEYS[kind])} /></div>
          <div className="space-y-1 md:col-span-2"><Label>{t('assetRules.note')}</Label>
            <Input value={note} onChange={(e) => setNote(e.target.value)} /></div>
          <div className="space-y-1 md:col-span-2"><Label>{t('assetRules.session')}</Label>
            <Input value={sessionId} onChange={(e) => setSessionId(e.target.value)} placeholder={t('assetRules.sessionPlaceholder')} /></div>
          <Button className="md:col-span-1" onClick={() => void add()} disabled={busy || !pattern.trim()}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
          </Button>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('assetRules.action')}</TableHead>
              <TableHead>{t('assetRules.kind')}</TableHead>
              <TableHead>{t('assetRules.pattern')}</TableHead>
              <TableHead>{t('assetRules.scope')}</TableHead>
              <TableHead>{t('common.enabled')}</TableHead>
              <TableHead className="w-10" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {rules.length === 0 ? (
              <TableRow><TableCell colSpan={6} className="text-muted-foreground">{t('assetRules.empty')}</TableCell></TableRow>
            ) : rules.map((rule) => (
              <TableRow key={rule.id}>
                <TableCell>
                  <Badge variant={rule.action === 'block' ? 'destructive' : 'secondary'}>
                    {rule.action === 'block' ? t('assetRules.action.block') : t('assetRules.action.allow')}
                  </Badge>
                </TableCell>
                <TableCell className="text-xs">{t(KIND_KEYS[rule.kind])}</TableCell>
                <TableCell className="font-mono text-xs">
                  {rule.pattern}
                  {rule.note && <span className="block text-muted-foreground font-sans">{rule.note}</span>}
                </TableCell>
                <TableCell className="text-xs">
                  {rule.session_id ? t('assetRules.scopeRun', { session: rule.session_id.slice(0, 12) }) : t('assetRules.scopeOrg')}
                </TableCell>
                <TableCell><Switch checked={rule.enabled} onCheckedChange={(v) => void toggle(rule, v)} /></TableCell>
                <TableCell>
                  <Button variant="ghost" size="icon" onClick={() => void remove(rule)} aria-label={t('assetRules.delete')}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <div className="flex flex-col md:flex-row gap-2 md:items-end">
          <div className="space-y-1 flex-1"><Label>{t('assetRules.testHost')}</Label>
            <Input value={testHost} onChange={(e) => setTestHost(e.target.value)} placeholder="api.example.com" /></div>
          <Button variant="outline" onClick={() => void test()} disabled={!testHost.trim()}>{t('common.test')}</Button>
        </div>
        {testResult && (
          <p className="text-sm flex items-center gap-2">
            {testResult.allowed ? <CheckCircle2 className="h-4 w-4 text-green-600" /> : <Ban className="h-4 w-4 text-destructive" />}
            <span className="font-mono">{testResult.host}</span>
            <span>{testResult.allowed ? t('assetRules.testAllowed') : t('assetRules.testBlocked')}: {testResult.reason}</span>
            {testResult.org_scope && (
              <span className="text-muted-foreground">
                ({testResult.org_scope.in_scope ? t('assetRules.orgInScope') : t('assetRules.orgOutOfScope')}: {testResult.org_scope.reason})
              </span>
            )}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
