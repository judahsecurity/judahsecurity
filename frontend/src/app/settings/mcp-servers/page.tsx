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
      toast({ title: 'Could not load MCP servers', description: getApiErrorMessage(error, 'Analyst access required'), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!editing) return;
    let headers: Record<string, string>;
    try {
      headers = JSON.parse(editing.headersText || '{}');
    } catch {
      toast({ title: 'Headers are not valid JSON', variant: 'destructive' });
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
      toast({ title: 'Saved', description: `MCP server "${saved.name}" saved` });
      if (!saved.tools.length) await refresh(saved);
      else load();
    } catch (error) {
      toast({ title: 'Could not save', description: getApiErrorMessage(error, 'Check the fields'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const refresh = async (server: McpServerRegistration) => {
    setBusyId(server.id);
    try {
      const updated = await api.refreshMcpServer(server.id);
      toast({ title: 'Tools refreshed', description: `${updated.tools.length} tool(s) on ${updated.name}` });
    } catch (error) {
      toast({ title: 'Refresh failed', description: getApiErrorMessage(error, 'Could not reach the server'), variant: 'destructive' });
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
      toast({ title: 'Could not update', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    }
  };

  const remove = async (server: McpServerRegistration) => {
    if (!window.confirm(`Remove MCP server "${server.name}"?`)) return;
    try {
      await api.deleteMcpServer(server.id);
      load();
    } catch (error) {
      toast({ title: 'Could not remove', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    }
  };

  return (
    <MainLayout>
      <Header title="MCP servers" subtitle="External MCP tools (Burp, Caido, internal services) the agent may call" />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> Settings
        </Link>
        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><Plug className="h-5 w-5" /> Registered servers</CardTitle>
              <CardDescription>
                The agent lists these with mcp_registry_list and calls their cached tools with mcp_registry_call, no
                ad-hoc connect needed (mcp_connect stays an action a person approves). Calls still go through the
                organization&apos;s approval policy and are audited. Specialists may use a server only if listed
                (* = all specialists); the main agent may use every enabled server. HTTP and SSE transports only.
              </CardDescription>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={load} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              </Button>
              <Button onClick={() => setEditing(emptyDraft())}><Plus className="h-4 w-4 mr-2" />Register server</Button>
            </div>
          </CardHeader>
          <CardContent>
            {servers.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">No MCP servers registered.</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>URL</TableHead>
                    <TableHead>Specialists</TableHead>
                    <TableHead>Tools</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {servers.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-medium">{s.name} <Badge variant="outline">{s.transport}</Badge></TableCell>
                      <TableCell className="text-xs max-w-xs truncate" title={s.url}>{s.url}</TableCell>
                      <TableCell className="text-xs">{s.allowed_specialists.join(', ') || 'main agent only'}</TableCell>
                      <TableCell className="text-xs max-w-sm">
                        <span title={s.tools.map((t) => t.name).join(', ')}>
                          {s.tools.length ? `${s.tools.length}: ${s.tools.slice(0, 6).map((t) => t.name).join(', ')}${s.tools.length > 6 ? '…' : ''}` : 'not cached'}
                        </span>
                        {s.tools_refreshed_at && <span className="block text-muted-foreground">refreshed {new Date(s.tools_refreshed_at).toLocaleString()}</span>}
                        {s.last_error && <span className="block text-destructive truncate" title={s.last_error}>{s.last_error}</span>}
                      </TableCell>
                      <TableCell><Switch checked={s.enabled} onCheckedChange={(v) => toggle(s, v)} /></TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" onClick={() => refresh(s)} disabled={busyId === s.id} title="Refresh tools">
                          {busyId === s.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(draftFrom(s))} title="Edit"><Pencil className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => remove(s)} title="Remove"><Trash2 className="h-4 w-4" /></Button>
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
              <DialogTitle>{editing.id ? 'Edit MCP server' : 'Register MCP server'}</DialogTitle>
              <DialogDescription>
                Headers (for example an API key) are stored encrypted and shown masked; leave a masked value to keep it.
                Private addresses are allowed (a local Burp or Caido); cloud metadata addresses are not.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1 col-span-2">
                  <Label>Name</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} placeholder="burp" />
                </div>
                <div className="space-y-1">
                  <Label>Transport</Label>
                  <Select value={editing.transport} onValueChange={(v) => setEditing({ ...editing, transport: v as 'http' | 'sse' })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="http">Streamable HTTP</SelectItem>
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
                <Label>Headers (JSON object)</Label>
                <Textarea rows={3} className="font-mono text-xs" value={editing.headersText}
                          onChange={(e) => setEditing({ ...editing, headersText: e.target.value })} />
              </div>
              <div className="space-y-1">
                <Label>Allowed specialists</Label>
                <Input value={editing.specialistsText} onChange={(e) => setEditing({ ...editing, specialistsText: e.target.value })}
                       placeholder="injection, api_authz (or *); empty: main agent only" />
              </div>
              <div className="flex items-center gap-2">
                <Switch checked={editing.enabled} onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} />
                <span className="text-sm">Enabled</span>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>Cancel</Button>
              <Button onClick={save} disabled={saving || !editing.name.trim() || !editing.url.trim()}>
                {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </MainLayout>
  );
}
