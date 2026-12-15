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
import { useI18n } from '@/i18n';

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
  const { t } = useI18n();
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
      toast({ title: t('settingsSkills.couldNotLoadSkills'), description: getApiErrorMessage(error, t('errors.analystAccessRequired')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [days, toast, t]);

  useEffect(() => { load(); }, [load]);

  const edit = async (skill: OrgSkill) => {
    try {
      setEditing(draftFrom(await api.getOrgSkill(skill.id)));
    } catch (error) {
      toast({ title: t('settingsSkills.couldNotOpenSkill'), description: getApiErrorMessage(error), variant: 'destructive' });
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
      toast({ title: t('common.saved'), description: t('settingsSkills.skillSaved', { name: saved.name }) });
      load();
    } catch (error) {
      toast({ title: t('settingsMcpServers.couldNotSave'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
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
      toast({ title: t('settingsMcpServers.couldNotUpdate'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const remove = async (skill: OrgSkill) => {
    if (!window.confirm(t('settingsSkills.deleteSkill', { name: skill.name }))) return;
    try {
      await api.deleteOrgSkill(skill.id);
      load();
    } catch (error) {
      toast({ title: t('workspacePanel.couldNotDelete'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const importZip = async (file: File | undefined) => {
    if (!file) return;
    try {
      const saved = await api.importOrgSkill(file, replaceOnImport);
      toast({ title: t('common.imported3'), description: t('settingsSkills.skillWithFileS', { name: saved.name, file_count: saved.file_count }) });
      load();
    } catch (error) {
      toast({ title: t('common.importRefused'), description: getApiErrorMessage(error, t('errors.invalidSkillZip')), variant: 'destructive' });
    } finally {
      if (fileInput.current) fileInput.current.value = '';
    }
  };

  const exportSkill = async (target: { id?: number; bundled?: string }, name: string) => {
    try {
      saveBlob(await api.exportSkill(target), `${name}.zip`);
    } catch (error) {
      toast({ title: t('common.exportFailed'), description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const viewBundled = async (name: string) => {
    try {
      setViewing(await api.getBundledSkill(name));
    } catch (error) {
      toast({ title: t('settingsSkills.couldNotOpenSkill'), description: getApiErrorMessage(error), variant: 'destructive' });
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
      <Header title={t('common.agentSkills')} subtitle={t('settingsSkills.skillMdPlaybooksTheAgent')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {t('nav.settings')}
        </Link>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><BookOpen className="h-5 w-5" /> {t('common.organizationSkills')}</CardTitle>
              <CardDescription>
                {t('settingsSkills.skillsYouAddAreOffered')}
                {limits && ' ' + t('settingsSkills.zipImportAtMostMb', { value: Math.round(limits.max_zip_bytes / 1048576), max_files: limits.max_files, value2: Math.round(limits.max_file_bytes / 1024) })}
              </CardDescription>
            </div>
            <div className="flex gap-2 items-center">
              <label className="flex items-center gap-2 text-xs text-muted-foreground">
                <Switch checked={replaceOnImport} onCheckedChange={setReplaceOnImport} /> {t('settingsSkills.replaceOnImport')}
              </label>
              <input ref={fileInput} type="file" accept=".zip,application/zip" className="hidden"
                onChange={(e) => importZip(e.target.files?.[0])} />
              <Button variant="outline" onClick={() => fileInput.current?.click()}><Upload className="h-4 w-4 mr-2" />{t('common.importZip')}</Button>
              <Button variant="outline" onClick={load} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              </Button>
              <Button onClick={() => setEditing(emptyDraft())}><Plus className="h-4 w-4 mr-2" />{t('common.newSkill')}</Button>
            </div>
          </CardHeader>
          <CardContent>
            {library && !library.enabled && (
              <p className="text-sm text-destructive mb-3">{t('settingsSkills.orgSkillsAreDisabledOn')}</p>
            )}
            {!library?.org_skills.length ? (
              <p className="text-sm text-muted-foreground py-4">{t('settingsSkills.noOrganizationSkillsYet')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('common.name')}</TableHead>
                    <TableHead>{t('common.description')}</TableHead>
                    <TableHead>{t('common.visibleTo')}</TableHead>
                    <TableHead>{t('common.enabled')}</TableHead>
                    <TableHead className="text-right">{t('common.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {library.org_skills.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-medium whitespace-nowrap">
                        {s.name}
                        {s.shadows_bundled && (
                          <Badge variant={s.override_bundled ? 'default' : 'outline'} className="ml-2">
                            {s.override_bundled ? t('common.overridesBundled') : t('common.bundledWins')}
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs max-w-md">{s.description}</TableCell>
                      <TableCell className="text-xs">{s.visibility.join(', ') || t('common.nobody')}</TableCell>
                      <TableCell><Switch checked={s.enabled} onCheckedChange={(v) => toggle(s, v)} /></TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" onClick={() => exportSkill({ id: s.id }, s.name)} title={t('common.exportZip')}><Download className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => edit(s)} title={t('common.edit')}><Pencil className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => remove(s)} title={t('common.delete')}><Trash2 className="h-4 w-4" /></Button>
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
              <CardTitle className="flex items-center gap-2"><SearchX className="h-5 w-5" /> {t('settingsSkills.skillGapsAndUsage')}</CardTitle>
              <CardDescription>
                {t('settingsSkills.gapsAreSkillsOrMethodology')}
              </CardDescription>
            </div>
            <Select value={days} onValueChange={setDays}>
              <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
              <SelectContent>
                {['7', '30', '90', '365'].map((d) => <SelectItem key={d} value={d}>{t('settingsSkills.lastDays', { d })}</SelectItem>)}
              </SelectContent>
            </Select>
          </CardHeader>
          <CardContent className="grid gap-6 lg:grid-cols-2">
            <div>
              <h3 className="text-sm font-medium mb-2">{t('settingsSkills.mostRequestedMissingSkills')}</h3>
              {gaps.length === 0 ? <p className="text-sm text-muted-foreground">{t('settingsSkills.noMissesRecorded')}</p> : (
                <Table>
                  <TableHeader>
                    <TableRow><TableHead>{t('common.name')}</TableHead><TableHead>{t('common.kind')}</TableHead><TableHead>{t('common.misses')}</TableHead><TableHead>{t('nav.agents')}</TableHead><TableHead /></TableRow>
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
                            <Button size="sm" variant="ghost" title={t('settingsSkills.writeThisSkill')}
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
              <h3 className="text-sm font-medium mb-2">{t('common.mostLoadedSkills')}</h3>
              {usage.length === 0 ? <p className="text-sm text-muted-foreground">{t('settingsSkills.noLoadsRecorded')}</p> : (
                <Table>
                  <TableHeader>
                    <TableRow><TableHead>{t('common.name')}</TableHead><TableHead>{t('common.source')}</TableHead><TableHead>{t('common.loads')}</TableHead><TableHead>{t('nav.agents')}</TableHead></TableRow>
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
            <CardTitle>{t('common.bundledSkills')}</CardTitle>
            <CardDescription>{t('settingsSkills.shippedWithThePlatformRead')}</CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader><TableRow><TableHead>{t('common.name')}</TableHead><TableHead>{t('common.description')}</TableHead><TableHead className="text-right">{t('common.actions')}</TableHead></TableRow></TableHeader>
              <TableBody>
                {(library?.bundled || []).map((b) => (
                  <TableRow key={b.name}>
                    <TableCell className="font-medium">{b.name}</TableCell>
                    <TableCell className="text-xs max-w-xl">{b.description}</TableCell>
                    <TableCell className="text-right whitespace-nowrap">
                      <Button size="sm" variant="ghost" onClick={() => viewBundled(b.name)} title={t('common.view')}><Eye className="h-4 w-4" /></Button>
                      <Button size="sm" variant="ghost" onClick={() => exportSkill({ bundled: b.name }, b.name)} title={t('common.exportZip')}><Download className="h-4 w-4" /></Button>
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
              <DialogTitle>{editing.id ? t('scanProfiles.edit', { name: editing.name }) : t('common.newSkill')}</DialogTitle>
              <DialogDescription>{t('settingsSkills.theBodyIsTheSkill')}</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <Label>{t('common.name')}</Label>
                  <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} placeholder="graphql-batching" />
                </div>
                <div className="flex items-end gap-6">
                  <label className="flex items-center gap-2 text-sm"><Switch checked={editing.enabled} onCheckedChange={(v) => setEditing({ ...editing, enabled: v })} /> {t('common.enabled')}</label>
                  <label className="flex items-center gap-2 text-sm"><Switch checked={editing.override_bundled} onCheckedChange={(v) => setEditing({ ...editing, override_bundled: v })} /> {t('common.overrideBundled')}</label>
                </div>
              </div>
              <div className="space-y-1">
                <Label>{t('common.description')}</Label>
                <Input value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} placeholder={t('settingsSkills.whenToUseThisSkill')} />
              </div>
              <div className="space-y-1">
                <Label>{t('settingsSkills.instructionsSkillMdBody')}</Label>
                <Textarea className="font-mono text-xs min-h-[220px]" value={editing.body} onChange={(e) => setEditing({ ...editing, body: e.target.value })} />
              </div>
              <div className="space-y-1">
                <Label>{t('common.visibleTo')}</Label>
                <div className="flex flex-wrap gap-1">
                  {[{ name: '*', label: t('common.allAgents') }, ...agents].map((a) => (
                    <Badge key={a.name} variant={editing.visibility.includes(a.name) ? 'default' : 'outline'}
                      className="cursor-pointer" title={a.label} onClick={() => toggleVisibility(a.name)}>
                      {a.name}
                    </Badge>
                  ))}
                </div>
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label>{t('common.companionFiles')}</Label>
                  <Button size="sm" variant="outline" onClick={() => setEditing({ ...editing, fileRows: [...editing.fileRows, { path: 'references/', content: '' }] })}>
                    <Plus className="h-4 w-4 mr-1" />{t('common.file2')}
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
              <Button variant="outline" onClick={() => setEditing(null)}>{t('common.cancel')}</Button>
              <Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{t('common.save')}</Button>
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
