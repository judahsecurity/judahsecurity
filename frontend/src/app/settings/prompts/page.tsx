'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowLeft, Eye, Loader2, MessageSquareCode, RotateCcw, Save } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Textarea } from '@/components/ui/textarea';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { api, getApiErrorMessage, type PromptDetail, type PromptRole } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

export default function PromptsPage() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [roles, setRoles] = useState<PromptRole[]>([]);
  const [variables, setVariables] = useState<Record<string, string>>({});
  const [enabled, setEnabled] = useState(true);
  const [role, setRole] = useState('commander');
  const [detail, setDetail] = useState<PromptDetail | null>(null);
  const [mode, setMode] = useState<'replace' | 'append'>('append');
  const [text, setText] = useState('');
  const [preview, setPreview] = useState('');
  const [busy, setBusy] = useState(false);

  const loadRoles = useCallback(async () => {
    try {
      const data = await api.listPrompts();
      setRoles(data.roles);
      setVariables(data.variables);
      setEnabled(data.enabled);
    } catch (error) {
      toast({ title: t('settingsPrompts.couldNotLoadPrompts'), description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    }
  }, [toast, t]);

  const loadRole = useCallback(async (name: string) => {
    try {
      const data = await api.getPrompt(name);
      setDetail(data);
      setMode(data.override?.mode || 'append');
      setText(data.override?.text || '');
      setPreview(data.effective);
    } catch (error) {
      toast({ title: t('settingsPrompts.couldNotLoadPrompt'), description: getApiErrorMessage(error), variant: 'destructive' });
    }
  }, [toast, t]);

  useEffect(() => { loadRoles(); }, [loadRoles]);
  useEffect(() => { loadRole(role); }, [role, loadRole]);

  const runPreview = async () => {
    setBusy(true);
    try {
      setPreview((await api.previewPrompt(role, mode, text, variables)).effective);
    } catch (error) {
      toast({ title: t('common.previewFailed2'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (mode === 'replace' && !window.confirm(
      'Replace mode swaps the built-in instructions for this role. Code-owned safety and proof rules still apply, '
      + 'but the agent may lose its decision format or methodology. Continue?')) return;
    setBusy(true);
    try {
      await api.savePrompt(role, mode, text);
      toast({ title: t('common.overrideSaved'), description: `${role}: ${mode}` });
      await Promise.all([loadRoles(), loadRole(role)]);
    } catch (error) {
      toast({ title: t('settingsMcpServers.couldNotSave'), description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const reset = async () => {
    if (!window.confirm(t('settingsPrompts.resetToTheDefaultPrompt', { role }))) return;
    setBusy(true);
    try {
      await api.resetPrompt(role);
      toast({ title: t('common.reset'), description: t('settingsPrompts.usesTheDefaultPrompt', { role }) });
      await Promise.all([loadRoles(), loadRole(role)]);
    } catch (error) {
      toast({ title: t('settingsPrompts.couldNotReset'), description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <MainLayout>
      <Header title={t('common.agentPrompts')} subtitle={t('settingsPrompts.viewAndOverrideTheCommander')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {t('nav.settings')}
        </Link>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><MessageSquareCode className="h-5 w-5" /> {t('common.rolePrompt')}</CardTitle>
            <CardDescription>
              {t('settingsPrompts.appendAddsOrganizationInstructionsAfter', { value: '{current_phase}', value2: '{target}' })}
              {!enabled && ' ' + t('settingsPrompts.overridesAreDisabledOnThis')}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap gap-4 items-end">
              <div className="space-y-1">
                <Label>{t('common.role')}</Label>
                <Select value={role} onValueChange={setRole}>
                  <SelectTrigger className="w-80"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {roles.map((r) => (
                      <SelectItem key={r.role} value={r.role}>
                        {r.label}{r.override ? ` · ${r.override.mode}` : ''}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label>{t('common.mode')}</Label>
                <Select value={mode} onValueChange={(v) => setMode(v as 'replace' | 'append')}>
                  <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="append">{t('common.append')}</SelectItem>
                    <SelectItem value="replace">{t('common.replace')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              {detail?.override && (
                <Badge variant="outline">
                  {t('common.overridden')}{detail.override.updated_by ? ` by ${detail.override.updated_by}` : ''}
                  {detail.override.updated_at ? ` · ${new Date(detail.override.updated_at).toLocaleString()}` : ''}
                </Badge>
              )}
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-1">
                <Label>{t('common.overrideText')}</Label>
                <Textarea className="font-mono text-xs min-h-[320px]" value={text} onChange={(e) => setText(e.target.value)}
                  placeholder={mode === 'append' ? t('settingsPrompts.extraInstructionsForThisRole') : t('settingsPrompts.fullReplacementInstructions')} />
                <div className="flex gap-2">
                  <Button onClick={save} disabled={busy || !text.trim()}>{busy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}{t('common.saveOverride')}</Button>
                  <Button variant="outline" onClick={runPreview} disabled={busy}><Eye className="h-4 w-4 mr-2" />{t('common.preview')}</Button>
                  <Button variant="outline" onClick={reset} disabled={busy || !detail?.override}><RotateCcw className="h-4 w-4 mr-2" />{t('settingsPrompts.resetToDefault')}</Button>
                </div>
              </div>
              <div className="space-y-1">
                <Label>{t('settingsPrompts.effectivePromptPreviewWithSample')}</Label>
                <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded min-h-[320px] max-h-[480px] overflow-y-auto">{preview}</pre>
              </div>
            </div>
            <div className="space-y-1">
              <Label>{t('common.previewVariables')}</Label>
              <div className="grid gap-2 md:grid-cols-3">
                {Object.entries(variables).map(([key, value]) => (
                  <div key={key} className="flex items-center gap-2">
                    <span className="text-xs font-mono w-32 shrink-0">{`{${key}}`}</span>
                    <Input className="h-8 text-xs" value={value} onChange={(e) => setVariables({ ...variables, [key]: e.target.value })} />
                  </div>
                ))}
              </div>
            </div>
            {detail && (
              <details>
                <summary className="text-sm cursor-pointer text-muted-foreground">{t('settingsPrompts.defaultPromptCharacters', { defaultCount: detail.default.length })}</summary>
                <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded mt-2 max-h-[480px] overflow-y-auto">{detail.default}</pre>
              </details>
            )}
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}
