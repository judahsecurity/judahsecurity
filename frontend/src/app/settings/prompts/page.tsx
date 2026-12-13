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

export default function PromptsPage() {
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
      toast({ title: 'Could not load prompts', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    }
  }, [toast]);

  const loadRole = useCallback(async (name: string) => {
    try {
      const data = await api.getPrompt(name);
      setDetail(data);
      setMode(data.override?.mode || 'append');
      setText(data.override?.text || '');
      setPreview(data.effective);
    } catch (error) {
      toast({ title: 'Could not load prompt', description: getApiErrorMessage(error), variant: 'destructive' });
    }
  }, [toast]);

  useEffect(() => { loadRoles(); }, [loadRoles]);
  useEffect(() => { loadRole(role); }, [role, loadRole]);

  const runPreview = async () => {
    setBusy(true);
    try {
      setPreview((await api.previewPrompt(role, mode, text, variables)).effective);
    } catch (error) {
      toast({ title: 'Preview failed', description: getApiErrorMessage(error), variant: 'destructive' });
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
      toast({ title: 'Override saved', description: `${role}: ${mode}` });
      await Promise.all([loadRoles(), loadRole(role)]);
    } catch (error) {
      toast({ title: 'Could not save', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const reset = async () => {
    if (!window.confirm(`Reset ${role} to the default prompt?`)) return;
    setBusy(true);
    try {
      await api.resetPrompt(role);
      toast({ title: 'Reset', description: `${role} uses the default prompt` });
      await Promise.all([loadRoles(), loadRole(role)]);
    } catch (error) {
      toast({ title: 'Could not reset', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <MainLayout>
      <Header title="Agent prompts" subtitle="View and override the commander and specialist prompts" />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> Settings
        </Link>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><MessageSquareCode className="h-5 w-5" /> Role prompt</CardTitle>
            <CardDescription>
              Append adds organization instructions after the default; replace swaps the role&apos;s instruction block.
              Proof rules, authorization notes, tool docs and the per-step state are always added by code, and the
              bounded pilot is never overridden. Placeholders such as {'{current_phase}'} or {'{target}'} are filled in;
              other braces stay as written. Admin only; every change is audited.
              {!enabled && ' Overrides are disabled on this deployment (AGENT_CUSTOM_PROMPTS_ENABLED).'}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap gap-4 items-end">
              <div className="space-y-1">
                <Label>Role</Label>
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
                <Label>Mode</Label>
                <Select value={mode} onValueChange={(v) => setMode(v as 'replace' | 'append')}>
                  <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="append">append</SelectItem>
                    <SelectItem value="replace">replace</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              {detail?.override && (
                <Badge variant="outline">
                  overridden{detail.override.updated_by ? ` by ${detail.override.updated_by}` : ''}
                  {detail.override.updated_at ? ` · ${new Date(detail.override.updated_at).toLocaleString()}` : ''}
                </Badge>
              )}
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-1">
                <Label>Override text</Label>
                <Textarea className="font-mono text-xs min-h-[320px]" value={text} onChange={(e) => setText(e.target.value)}
                  placeholder={mode === 'append' ? 'Extra instructions for this role' : 'Full replacement instructions'} />
                <div className="flex gap-2">
                  <Button onClick={save} disabled={busy || !text.trim()}>{busy ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Save className="h-4 w-4 mr-2" />}Save override</Button>
                  <Button variant="outline" onClick={runPreview} disabled={busy}><Eye className="h-4 w-4 mr-2" />Preview</Button>
                  <Button variant="outline" onClick={reset} disabled={busy || !detail?.override}><RotateCcw className="h-4 w-4 mr-2" />Reset to default</Button>
                </div>
              </div>
              <div className="space-y-1">
                <Label>Effective prompt (preview with sample variables)</Label>
                <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded min-h-[320px] max-h-[480px] overflow-y-auto">{preview}</pre>
              </div>
            </div>
            <div className="space-y-1">
              <Label>Preview variables</Label>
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
                <summary className="text-sm cursor-pointer text-muted-foreground">Default prompt ({detail.default.length} characters)</summary>
                <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded mt-2 max-h-[480px] overflow-y-auto">{detail.default}</pre>
              </details>
            )}
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}
