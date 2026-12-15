'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowLeft, Loader2, Pencil, Plug, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { api, getApiErrorMessage, type McpServerInput, type McpServerRegistration } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

interface Draft extends McpServerInput {
  id?: number;
  headersText: string;
  specialistsText: string;
}

const emptyDraft = (): Draft => ({
  name: '', url: '', transport: 'http', headers: {}, enabled: true, allowed_specialists: [],
  headersText: '{}', specialistsText: '',
});

const draftFrom = (s: McpServerRegistration): Draft => ({
  id: s.id, name: s.name, url: s.url, transport: s.transport, headers: s.headers, enabled: s.enabled,
  allowed_specialists: s.allowed_specialists, headersText: JSON.stringify(s.headers || {}, null, 2),
  specialistsText: s.allowed_specialists.join(', '),
});

const toInput = (s: McpServerRegistration, patch: Partial<McpServerInput> = {}): McpServerInput => ({
  name: s.name, url: s.url, transport: s.transport, headers: s.headers, enabled: s.enabled,
  allowed_specialists: s.allowed_specialists, ...patch,
});

export default function McpServersPage() {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [servers, setServers] = useState<McpServerRegistration[]>([]);
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState<Draft | null>(null);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setServers(await api.listMcpServers());
    } catch (error) {
      toast({ title: tl('settingsMcpServers.couldNotLoadMcpServers'), description: getApiErrorMessage(error, tl('errors.analystAccessRequired')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast, tl]);

  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!editing) return;
    let headers: Record<string, string>;
    try {
      headers = JSON.parse(editing.headersText || '{}');
    } catch {
      toast({ title: tl('settingsMcpServers.headersAreNotValidJson'), variant: 'destructive' });
      return;
    }
    const body: McpServerInput = {
      name: editing.name, url: editing.url, transport: editing.transport, headers, enabled: editing.enabled,
      allowed_specialists: editing.specialistsText.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean),
    };
    setSaving(true);
    try {
      const saved = editing.id ? await api.updateMcpServer(editing.id, body) : await api.createMcpServer(body);
      setEditing(null);
      toast({ title: tl('common.saved'), description: tl('settingsMcpServers.mcpServerSaved', { name: saved.name }) });
      if (!saved.tools.length) await refresh(saved);
      else load();
    } catch (error) {
      toast({ title: tl('settingsMcpServers.couldNotSave'), description: getApiErrorMessage(error, tl('errors.checkTheFields')), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const refresh = async (server: McpServerRegistration) => {
    setBusyId(server.id);
    try {
      const updated = await api.refreshMcpServer(server.id);
      toast({ title: tl('common.toolsRefreshed'), description: tl('settingsMcpServers.toolSOn', { toolsCount: updated.tools.length, name: updated.name }) });
    } catch (error) {
      toast({ title: tl('settings.delphi.refreshFailed'), description: getApiErrorMessage(error, tl('errors.couldNotReachTheServer')), variant: 'destructive' });
    } finally {
      setBusyId(null);
      load();
    }
  };

  const toggle = async (server: McpServerRegistration, enabled: boolean) => {
    try {
      await api.updateMcpServer(server.id, toInput(server, { enabled }));
      load();
    } catch (error) {
      toast({ title: tl('settingsMcpServers.couldNotUpdate'), description: getApiErrorMessage(error, tl('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const remove = async (server: McpServerRegistration) => {
    if (!window.confirm(tl('settingsMcpServers.removeMcpServer', { name: server.name }))) return;
    try {
      await api.deleteMcpServer(server.id);
      load();
    } catch (error) {
      toast({ title: tl('settingsMcpServers.couldNotRemove'), description: getApiErrorMessage(error, tl('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  return (
    <MainLayout>
      <Header title={tl('common.mcpServers')} subtitle={tl('settingsMcpServers.externalMcpToolsBurpCaido')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {tl('nav.settings')}
        </Link>
        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><Plug className="h-5 w-5" /> {tl('common.registeredServers')}</CardTitle>
              <CardDescription>
                {tl('settingsMcpServers.theAgentListsTheseWith')}
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={load} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              </Button>
              <Button onClick={() => setEditing(emptyDraft())}><Plus className="h-4 w-4 mr-2" />{tl('common.registerServer')}</Button>
            </div>
          </CardHeader>
          <CardContent>
            {servers.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">{tl('settingsMcpServers.noMcpServersRegistered')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{tl('common.name')}</TableHead>
                    <TableHead>URL</TableHead>
                    <TableHead>{tl('common.specialists')}</TableHead>
                    <TableHead>{tl('settings.agent.tools')}</TableHead>
                    <TableHead>{tl('common.enabled')}</TableHead>
                    <TableHead className="text-right">{tl('common.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {servers.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-medium">{s.name} <Badge variant="outline">{s.transport}</Badge></TableCell>
                      <TableCell className="text-xs max-w-xs truncate" title={s.url}>{s.url}</TableCell>
                      <TableCell className="text-xs">{s.allowed_specialists.join(', ') || tl('settingsMcpServers.mainAgentOnly')}</TableCell>
                      <TableCell className="text-xs max-w-sm">
                        <span title={s.tools.map((t) => t.name).join(', ')}>
                          {s.tools.length ? `${s.tools.length}: ${s.tools.slice(0, 6).map((t) => t.name).join(', ')}${s.tools.length > 6 ? '…' : ''}` : tl('common.notCached')}
                        </span>
                        {s.tools_refreshed_at && <span className="block text-muted-foreground">{tl('settingsMcpServers.refreshed', { value: new Date(s.tools_refreshed_at).toLocaleString() })}</span>}
                        {s.last_error && <span className="block text-destructive truncate" title={s.last_error}>{s.last_error}</span>}
                      </TableCell>
                      <TableCell><Switch checked={s.enabled} onCheckedChange={(v) => toggle(s, v)} /></TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" onClick={() => refresh(s)} disabled={busyId === s.id} title={tl('common.refreshTools')}>
                          {busyId === s.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(draftFrom(s))} title={tl('common.edit')}><Pencil className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => remove(s)} title={tl('common.remove')}><Trash2 className="h-4 w-4" /></Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </div>

      {editing && (
        <Dialog open onOpenChange={(o) => { if (!o) setEditing(null); }}>
          <DialogContent className="max-w-xl">
            <DialogHeader>
              <DialogTitle>{editing.id ? tl('settingsMcpServers.editMcpServer') : tl('settingsMcpServers.registerMcpServer')}</DialogTitle>
              <DialogDescription>
                {tl('settingsMcpServers.headersForExampleAnApi')}
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1 col-span-2">
                  <Label>{tl('common.name')}</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} placeholder="burp" />
                </div>
                <div className="space-y-1">
                  <Label>{tl('common.transport')}</Label>
                  <Select value={editing.transport} onValueChange={(v) => setEditing({ ...editing, transport: v as 'http' | 'sse' })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http">{tl('common.streamableHttp')}</SelectItem>
                      <SelectItem value="sse">SSE</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-1">
                <Label>URL</Label>
                <Input value={editing.url} onChange={(e) => setEditing({ ...editing, url: e.target.value })}
                       placeholder="http://127.0.0.1:9876/sse" />
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsMcpServers.headersJsonObject')}</Label>
                <Textarea rows={3} className="font-mono text-xs" value={editing.headersText}
                          onChange={(e) => setEditing({ ...editing, headersText: e.target.value })} />
              </div>
              <div className="space-y-1">
                <Label>{tl('common.allowedSpecialists')}</Label>
                <Input value={editing.specialistsText} onChange={(e) => setEditing({ ...editing, specialistsText: e.target.value })}
                       placeholder={tl('settingsMcpServers.injectionApiAuthzOrEmpty')} />
              </div>
              <div className="flex items-center gap-2">
                <Switch checked={editing.enabled} onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} />
                <span className="text-sm">{tl('common.enabled')}</span>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>{tl('common.cancel')}</Button>
              <Button onClick={save} disabled={saving || !editing.name.trim() || !editing.url.trim()}>
                {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{tl('common.save')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </MainLayout>
  );
}
