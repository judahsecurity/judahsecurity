'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft, BookOpen, Download, Eye, Loader2, Pencil, Plus, RefreshCw, SearchX, Trash2, Upload,
} from 'lucide-react';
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
import {
  api, getApiErrorMessage, type AgentRoleInfo, type OrgSkill, type OrgSkillInput, type SkillLibrary,
  type SkillUsageRow,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';

interface Draft extends OrgSkillInput {
  id?: number;
  fileRows: { path: string; content: string }[];
}

const emptyDraft = (): Draft => ({
  name: '', description: '', body: '', files: {}, enabled: true, override_bundled: false,
  visibility: ['commander'], fileRows: [],
});

const draftFrom = (s: OrgSkill): Draft => ({
  id: s.id, name: s.name, description: s.description, body: s.body || '', files: s.files || {},
  enabled: s.enabled, override_bundled: s.override_bundled, visibility: s.visibility,
  fileRows: Object.entries(s.files || {}).map(([path, content]) => ({ path, content })),
});

function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export default function SkillsPage() {
  const { toast } = useToast();
  const [library, setLibrary] = useState<SkillLibrary | null>(null);
  const [agents, setAgents] = useState<AgentRoleInfo[]>([]);
  const [usage, setUsage] = useState<SkillUsageRow[]>([]);
  const [gaps, setGaps] = useState<SkillUsageRow[]>([]);
  const [days, setDays] = useState('30');
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState<Draft | null>(null);
  const [viewing, setViewing] = useState<{ name: string; description: string; body: string; files: Record<string, string> } | null>(null);
  const [saving, setSaving] = useState(false);
  const [replaceOnImport, setReplaceOnImport] = useState(false);
  const fileInput = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [lib, roleList, used, missing] = await Promise.all([
        api.getSkillLibrary(), api.getSkillAgents(), api.getSkillUsage(Number(days)), api.getSkillGaps(Number(days)),
      ]);
      setLibrary(lib);
      setAgents(roleList);
      setUsage(used.skills);
      setGaps(missing.gaps);
    } catch (error) {
      toast({ title: 'Could not load skills', description: getApiErrorMessage(error, 'Analyst access required'), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [days, toast]);

  useEffect(() => { load(); }, [load]);

  const edit = async (skill: OrgSkill) => {
    try {
      setEditing(draftFrom(await api.getOrgSkill(skill.id)));
    } catch (error) {
      toast({ title: 'Could not open skill', description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const save = async () => {
    if (!editing) return;
    const files: Record<string, string> = {};
    for (const row of editing.fileRows) {
      if (row.path.trim()) files[row.path.trim()] = row.content;
    }
    const body: OrgSkillInput = {
      name: editing.name, description: editing.description, body: editing.body, files,
      enabled: editing.enabled, override_bundled: editing.override_bundled, visibility: editing.visibility,
    };
    setSaving(true);
    try {
      const saved = editing.id ? await api.updateOrgSkill(editing.id, body) : await api.createOrgSkill(body);
      setEditing(null);
      toast({ title: 'Saved', description: `Skill "${saved.name}" saved` });
      load();
    } catch (error) {
      toast({ title: 'Could not save', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const toggle = async (skill: OrgSkill, enabled: boolean) => {
    try {
      const full = await api.getOrgSkill(skill.id);
      await api.updateOrgSkill(skill.id, {
        name: full.name, description: full.description, body: full.body || '', files: full.files || {},
        enabled, override_bundled: full.override_bundled, visibility: full.visibility,
      });
      load();
    } catch (error) {
      toast({ title: 'Could not update', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    }
  };

  const remove = async (skill: OrgSkill) => {
    if (!window.confirm(`Delete skill "${skill.name}"?`)) return;
    try {
      await api.deleteOrgSkill(skill.id);
      load();
    } catch (error) {
      toast({ title: 'Could not delete', description: getApiErrorMessage(error, 'Admin access required'), variant: 'destructive' });
    }
  };

  const importZip = async (file: File | undefined) => {
    if (!file) return;
    try {
      const saved = await api.importOrgSkill(file, replaceOnImport);
      toast({ title: 'Imported', description: `Skill "${saved.name}" with ${saved.file_count} file(s)` });
      load();
    } catch (error) {
      toast({ title: 'Import refused', description: getApiErrorMessage(error, 'Invalid skill zip'), variant: 'destructive' });
    } finally {
      if (fileInput.current) fileInput.current.value = '';
    }
  };

  const exportSkill = async (target: { id?: number; bundled?: string }, name: string) => {
    try {
      saveBlob(await api.exportSkill(target), `${name}.zip`);
    } catch (error) {
      toast({ title: 'Export failed', description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const viewBundled = async (name: string) => {
    try {
      setViewing(await api.getBundledSkill(name));
    } catch (error) {
      toast({ title: 'Could not open skill', description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const toggleVisibility = (name: string) => {
    if (!editing) return;
    const has = editing.visibility.includes(name);
    setEditing({ ...editing, visibility: has ? editing.visibility.filter((v) => v !== name) : [...editing.visibility, name] });
  };

  const limits = library?.limits;

  return (
    <MainLayout>
      <Header title="Agent skills" subtitle="SKILL.md playbooks the agent and its specialists can load" />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> Settings
        </Link>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><BookOpen className="h-5 w-5" /> Organization skills</CardTitle>
              <CardDescription>
                Skills you add are offered to the agents listed in their visibility (commander, a specialist, or * for all).
                The commander loads them with load_skill; specialists listed by name get the body in their prompt.
                A bundled skill of the same name wins unless you mark the org skill as an override.
                {limits && ` Zip import: at most ${Math.round(limits.max_zip_bytes / 1048576)} MB, ${limits.max_files} text files, ${Math.round(limits.max_file_bytes / 1024)} KB each; a SKILL.md with name/description frontmatter is required.`}
              </CardDescription>
            </div>
            <div className="flex gap-2 items-center">
              <label className="flex items-center gap-2 text-xs text-muted-foreground">
                <Switch checked={replaceOnImport} onCheckedChange={setReplaceOnImport} /> replace on import
              </label>
              <input ref={fileInput} type="file" accept=".zip,application/zip" className="hidden"
                onChange={(e) => importZip(e.target.files?.[0])} />
              <Button variant="outline" onClick={() => fileInput.current?.click()}><Upload className="h-4 w-4 mr-2" />Import zip</Button>
              <Button variant="outline" onClick={load} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              </Button>
              <Button onClick={() => setEditing(emptyDraft())}><Plus className="h-4 w-4 mr-2" />New skill</Button>
            </div>
          </CardHeader>
          <CardContent>
            {library && !library.enabled && (
              <p className="text-sm text-destructive mb-3">Org skills are disabled on this deployment (AGENT_ORG_SKILLS_ENABLED).</p>
            )}
            {!library?.org_skills.length ? (
              <p className="text-sm text-muted-foreground py-4">No organization skills yet.</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Description</TableHead>
                    <TableHead>Visible to</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {library.org_skills.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-medium whitespace-nowrap">
                        {s.name}
                        {s.shadows_bundled && (
                          <Badge variant={s.override_bundled ? 'default' : 'outline'} className="ml-2">
                            {s.override_bundled ? 'overrides bundled' : 'bundled wins'}
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs max-w-md">{s.description}</TableCell>
                      <TableCell className="text-xs">{s.visibility.join(', ') || 'nobody'}</TableCell>
                      <TableCell><Switch checked={s.enabled} onCheckedChange={(v) => toggle(s, v)} /></TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" onClick={() => exportSkill({ id: s.id }, s.name)} title="Export zip"><Download className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => edit(s)} title="Edit"><Pencil className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => remove(s)} title="Delete"><Trash2 className="h-4 w-4" /></Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><SearchX className="h-5 w-5" /> Skill gaps and usage</CardTitle>
              <CardDescription>
                Gaps are skills or methodology procedures the agent asked for that do not exist (load_skill and
                lookup_methodology_procedure misses, unknown /skill names in chat). Write the most-requested ones first.
              </CardDescription>
            </div>
            <Select value={days} onValueChange={setDays}>
              <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
              <SelectContent>
                {['7', '30', '90', '365'].map((d) => <SelectItem key={d} value={d}>Last {d} days</SelectItem>)}
              </SelectContent>
            </Select>
          </CardHeader>
          <CardContent className="grid gap-6 lg:grid-cols-2">
            <div>
              <h3 className="text-sm font-medium mb-2">Most-requested missing skills</h3>
              {gaps.length === 0 ? <p className="text-sm text-muted-foreground">No misses recorded.</p> : (
                <Table>
                  <TableHeader>
                    <TableRow><TableHead>Name</TableHead><TableHead>Kind</TableHead><TableHead>Misses</TableHead><TableHead>Agents</TableHead><TableHead /></TableRow>
                  </TableHeader>
                  <TableBody>
                    {gaps.map((g) => (
                      <TableRow key={`${g.skill_name}-${g.category}`}>
                        <TableCell className="font-mono text-xs">{g.skill_name}</TableCell>
                        <TableCell className="text-xs">{g.category}</TableCell>
                        <TableCell>{g.misses} <span className="text-xs text-muted-foreground">({g.sessions} runs)</span></TableCell>
                        <TableCell className="text-xs">{g.agents.join(', ')}</TableCell>
                        <TableCell>
                          {g.category === 'skill' && (
                            <Button size="sm" variant="ghost" title="Write this skill"
                              onClick={() => setEditing({ ...emptyDraft(), name: g.skill_name.replace(/[^a-z0-9_-]/g, '-').slice(0, 64) })}>
                              <Plus className="h-4 w-4" />
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
            <div>
              <h3 className="text-sm font-medium mb-2">Most-loaded skills</h3>
              {usage.length === 0 ? <p className="text-sm text-muted-foreground">No loads recorded.</p> : (
                <Table>
                  <TableHeader>
                    <TableRow><TableHead>Name</TableHead><TableHead>Source</TableHead><TableHead>Loads</TableHead><TableHead>Agents</TableHead></TableRow>
                  </TableHeader>
                  <TableBody>
                    {usage.map((u) => (
                      <TableRow key={`${u.skill_name}-${u.category}-${u.source}`}>
                        <TableCell className="font-mono text-xs">{u.skill_name}</TableCell>
                        <TableCell className="text-xs">{u.category}{u.source ? ` / ${u.source}` : ''}</TableCell>
                        <TableCell>{u.loads} <span className="text-xs text-muted-foreground">({u.sessions} runs)</span></TableCell>
                        <TableCell className="text-xs">{u.agents.join(', ')}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Bundled skills</CardTitle>
            <CardDescription>Shipped with the platform (read-only). Export one as a starting point for your own.</CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader><TableRow><TableHead>Name</TableHead><TableHead>Description</TableHead><TableHead className="text-right">Actions</TableHead></TableRow></TableHeader>
              <TableBody>
                {(library?.bundled || []).map((b) => (
                  <TableRow key={b.name}>
                    <TableCell className="font-medium">{b.name}</TableCell>
                    <TableCell className="text-xs max-w-xl">{b.description}</TableCell>
                    <TableCell className="text-right whitespace-nowrap">
                      <Button size="sm" variant="ghost" onClick={() => viewBundled(b.name)} title="View"><Eye className="h-4 w-4" /></Button>
                      <Button size="sm" variant="ghost" onClick={() => exportSkill({ bundled: b.name }, b.name)} title="Export zip"><Download className="h-4 w-4" /></Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>

      {editing && (
        <Dialog open onOpenChange={(o) => { if (!o) setEditing(null); }}>
          <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{editing.id ? `Edit ${editing.name}` : 'New skill'}</DialogTitle>
              <DialogDescription>The body is the SKILL.md instructions (markdown, no frontmatter). Companion files are text only.</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <Label>Name</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} placeholder="graphql-batching" />
                </div>
                <div className="flex items-end gap-6">
                  <label className="flex items-center gap-2 text-sm"><Switch checked={editing.enabled} onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /> Enabled</label>
                  <label className="flex items-center gap-2 text-sm"><Switch checked={editing.override_bundled} onCheckedChange={(v) => setEditing({ ...editing, override_bundled: v })} /> Override bundled</label>
                </div>
              </div>
              <div className="space-y-1">
                <Label>Description</Label>
                <Input value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} placeholder="When to use this skill" />
              </div>
              <div className="space-y-1">
                <Label>Instructions (SKILL.md body)</Label>
                <Textarea className="font-mono text-xs min-h-[220px]" value={editing.body} onChange={(e) => setEditing({ ...editing, body: e.target.value })} />
              </div>
              <div className="space-y-1">
                <Label>Visible to</Label>
                <div className="flex flex-wrap gap-1">
                  {[{ name: '*', label: 'all agents' }, ...agents].map((a) => (
                    <Badge key={a.name} variant={editing.visibility.includes(a.name) ? 'default' : 'outline'}
                      className="cursor-pointer" title={a.label} onClick={() => toggleVisibility(a.name)}>
                      {a.name}
                    </Badge>
                  ))}
                </div>
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label>Companion files</Label>
                  <Button size="sm" variant="outline" onClick={() => setEditing({ ...editing, fileRows: [...editing.fileRows, { path: 'references/', content: '' }] })}>
                    <Plus className="h-4 w-4 mr-1" />File
                  </Button>
                </div>
                {editing.fileRows.map((row, index) => (
                  <div key={index} className="space-y-1 border rounded p-2">
                    <div className="flex gap-2">
                      <Input className="font-mono text-xs" value={row.path} onChange={(e) => {
                        const rows = [...editing.fileRows];
                        rows[index] = { ...row, path: e.target.value };
                        setEditing({ ...editing, fileRows: rows });
                      }} />
                      <Button size="sm" variant="ghost" onClick={() => setEditing({ ...editing, fileRows: editing.fileRows.filter((_, i) => i !== index) })}>
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                    <Textarea className="font-mono text-xs min-h-[80px]" value={row.content} onChange={(e) => {
                      const rows = [...editing.fileRows];
                      rows[index] = { ...row, content: e.target.value };
                      setEditing({ ...editing, fileRows: rows });
                    }} />
                  </div>
                ))}
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setEditing(null)}>Cancel</Button>
              <Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {viewing && (
        <Dialog open onOpenChange={(o) => { if (!o) setViewing(null); }}>
          <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{viewing.name}</DialogTitle>
              <DialogDescription>{viewing.description}</DialogDescription>
            </DialogHeader>
            <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded">{viewing.body}</pre>
            {Object.entries(viewing.files).map(([path, text]) => (
              <div key={path}>
                <p className="text-xs font-mono font-medium mt-2">{path}</p>
                <pre className="text-xs whitespace-pre-wrap bg-muted p-3 rounded max-h-64 overflow-y-auto">{text}</pre>
              </div>
            ))}
          </DialogContent>
        </Dialog>
      )}
    </MainLayout>
  );
}
