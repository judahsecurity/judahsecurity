'use client';

import { useEffect, useState, type ReactNode } from 'react';
import { CheckCircle2, Loader2, Network, Play, Plus, RefreshCw, Settings2, Trash2 } from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { api, getApiErrorMessage, type NetBrainIntegration } from '@/lib/api';
import { useI18n, tr } from '@/i18n';

interface FormState {
  name: string;
  base_url: string;
  username: string;
  password: string;
  authentication_id: string;
  tenant_id: string;
  domain_id: string;
  verify_ssl: boolean;
  continuous_sync_enabled: boolean;
  sync_interval_minutes: number;
  max_config_age_hours: number;
  auto_mitigate_enabled: boolean;
}

const defaults: FormState = {
  name: '', base_url: '', username: '', password: '', authentication_id: '', tenant_id: '', domain_id: '',
  verify_ssl: true, continuous_sync_enabled: false, sync_interval_minutes: 360,
  max_config_age_hours: 24, auto_mitigate_enabled: false,
};

const intervals = [
  { value: 60, get label() { return tr('common.everyHour'); } },
  { value: 360, get label() { return tr('integrations.every6Hours'); } },
  { value: 720, get label() { return tr('integrations.every12Hours'); } },
  { value: 1440, get label() { return tr('integrations.every24Hours'); } },
];

export function NetBrainSection() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [connections, setConnections] = useState<NetBrainIntegration[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<NetBrainIntegration | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<NetBrainIntegration | null>(null);
  const [form, setForm] = useState<FormState>(defaults);

  async function load() {
    setLoading(true);
    try { setConnections(await api.getNetBrainIntegrations()); }
    catch { setConnections([]); }
    finally { setLoading(false); }
  }

  useEffect(() => { load(); }, []);

  function openCreate() {
    setEditing(null);
    setForm(defaults);
    setDialogOpen(true);
  }

  function openEdit(connection: NetBrainIntegration) {
    setEditing(connection);
    setForm({
      name: connection.name, base_url: connection.base_url, username: '', password: '',
      authentication_id: connection.authentication_id || '', tenant_id: connection.tenant_id,
      domain_id: connection.domain_id, verify_ssl: connection.verify_ssl,
      continuous_sync_enabled: connection.continuous_sync_enabled,
      sync_interval_minutes: connection.sync_interval_minutes,
      max_config_age_hours: connection.max_config_age_hours,
      auto_mitigate_enabled: connection.auto_mitigate_enabled,
    });
    setDialogOpen(true);
  }

  async function save() {
    if (!form.name.trim() || !form.base_url.trim() || !form.tenant_id.trim() || !form.domain_id.trim()) {
      toast({ title: t('netBrainSection.nameUrlTenantIdAnd'), variant: 'destructive' });
      return;
    }
    if (!editing && (!form.username.trim() || !form.password)) {
      toast({ title: t('netBrainSection.serviceAccountCredentialsAreRequired'), variant: 'destructive' });
      return;
    }
    setSaving(true);
    try {
      const common = {
        name: form.name.trim(), base_url: form.base_url.trim(),
        authentication_id: form.authentication_id.trim() || null,
        tenant_id: form.tenant_id.trim(), domain_id: form.domain_id.trim(), verify_ssl: form.verify_ssl,
        continuous_sync_enabled: form.continuous_sync_enabled,
        sync_interval_minutes: form.sync_interval_minutes, max_config_age_hours: form.max_config_age_hours,
        auto_mitigate_enabled: form.auto_mitigate_enabled,
      };
      if (editing) {
        await api.updateNetBrainIntegration(editing.id, {
          ...common,
          ...(form.username.trim() ? { username: form.username.trim() } : {}),
          ...(form.password ? { password: form.password } : {}),
        });
        toast({ title: t('netBrainSection.netbrainConnectionUpdated') });
      } else {
        await api.createNetBrainIntegration({ ...common, username: form.username.trim(), password: form.password });
        toast({ title: t('netBrainSection.netbrainConnectionAdded') });
      }
      setDialogOpen(false);
      await load();
    } catch (error) {
      toast({ title: t('netBrainSection.unableToSaveNetbrainConnection'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally { setSaving(false); }
  }

  async function test(connection: NetBrainIntegration) {
    setBusyId(connection.id);
    try {
      const result = await api.testNetBrainConnection(connection.id);
      toast({ title: result.ok ? t('common.connectionOk') : t('settings.apiKeys.testFailed'), description: result.message,
        variant: result.ok ? 'default' : 'destructive' });
      await load();
    } catch (error) {
      toast({ title: t('netBrainSection.connectionTestFailed'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally { setBusyId(null); }
  }

  async function assess(connection: NetBrainIntegration) {
    setBusyId(connection.id);
    try {
      const result = await api.assessNetBrainFindings(connection.id);
      toast({
        title: result.ok ? t('common.assessmentComplete') : t('common.assessmentFailed'),
        description: t('netBrainSection.assessedMitigatedReopenedUnknown', { findings_assessed: result.findings_assessed, findings_mitigated: result.findings_mitigated, findings_reopened: result.findings_reopened, unknown: result.unknown }),
        variant: result.ok ? 'default' : 'destructive',
      });
      await load();
    } catch (error) {
      toast({ title: t('common.assessmentFailed'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally { setBusyId(null); }
  }

  async function remove() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteNetBrainIntegration(deleteTarget.id);
      setDeleteTarget(null);
      toast({ title: t('netBrainSection.netbrainConnectionRemoved') });
      await load();
    } catch (error) {
      toast({ title: t('netBrainSection.unableToRemoveConnection'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally { setBusyId(null); }
  }

  return (
    <Card className="border border-border">
      <CardHeader className="flex flex-row items-center gap-4 space-y-0 pb-3">
        <div className="w-10 h-10 rounded-lg bg-blue-600 flex items-center justify-center shrink-0">
          <Network className="w-5 h-5 text-white" />
        </div>
        <div className="flex-1 min-w-0">
          <CardTitle className="text-base">{t('common.netbrain')}</CardTitle>
          <CardDescription className="text-sm">
            {t('netBrainSection.validateNetworkDeviceExploitPrerequisites')}
          </CardDescription>
        </div>
        {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : connections.length ? (
          <Badge variant="outline" className="bg-green-500/10 text-green-400 border-green-500/30">
            <CheckCircle2 className="h-3 w-3 mr-1" />{t('crowdStrikeSection.connected', { connectionsCount: connections.length })}
          </Badge>
        ) : <Badge variant="outline" className="text-muted-foreground">{t('common.notConfigured')}</Badge>}
      </CardHeader>
      <CardContent className="space-y-4">
        {connections.length ? connections.map(connection => (
          <div key={connection.id} className="rounded-lg border border-border p-3 space-y-3">
            <div className="flex justify-between gap-3">
              <div className="min-w-0">
                <p className="font-medium text-sm">{connection.name}</p>
                <p className="font-mono text-xs text-muted-foreground truncate">{connection.base_url}</p>
                <p className="text-xs text-muted-foreground mt-1">
                  {t('netBrainSection.evidenceH', { max_config_age_hours: connection.max_config_age_hours })} {connection.auto_mitigate_enabled ? t('netBrainSection.automaticMitigationEnabled') : t('common.evidenceOnly')}
                </p>
                {connection.last_sync_at && <p className="text-xs text-muted-foreground">
                  {t('netBrainSection.lastAssessment', { value: new Date(connection.last_sync_at).toLocaleString() })} {connection.last_sync_ok ? t('common.ok2') : t('common.failed3')}
                </p>}
                {connection.last_error && <p className="text-xs text-red-400 truncate">{connection.last_error}</p>}
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => assess(connection)} disabled={busyId === connection.id}>
                {busyId === connection.id ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Play className="h-4 w-4 mr-2" />}{t('common.assessFindings')}
              </Button>
              <Button size="sm" variant="outline" onClick={() => test(connection)} disabled={busyId === connection.id}>
                <RefreshCw className="h-4 w-4 mr-2" />{t('common.test')}
              </Button>
              <Button size="sm" variant="outline" onClick={() => openEdit(connection)}><Settings2 className="h-4 w-4 mr-2" />{t('common.edit')}</Button>
              <Button size="sm" variant="outline" className="text-red-400 border-red-600/30" onClick={() => setDeleteTarget(connection)}>
                <Trash2 className="h-4 w-4 mr-2" />{t('common.remove')}
              </Button>
            </div>
          </div>
        )) : !loading && (
          <div className="flex flex-col sm:flex-row gap-4 sm:items-center">
            <p className="text-sm text-muted-foreground flex-1">
              {t('netBrainSection.connectALeastPrivilegeNetbrain')}
            </p>
            <Button onClick={openCreate}><Plus className="h-4 w-4 mr-2" />{t('common.connectNetbrain')}</Button>
          </div>
        )}
        {connections.length > 0 && <Button size="sm" variant="outline" onClick={openCreate}><Plus className="h-4 w-4 mr-2" />{t('common.addConnection')}</Button>}
      </CardContent>

      <Dialog open={dialogOpen} onOpenChange={value => { if (!saving) setDialogOpen(value); }}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{editing ? t('netBrainSection.editNetbrainConnection') : t('common.connectNetbrain')}</DialogTitle>
            <DialogDescription>
              {t('netBrainSection.judahUsesThisAccountOnly')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2 max-h-[65vh] overflow-y-auto pr-1">
            <div className="grid sm:grid-cols-2 gap-3">
              <Field label={t('common.connectionName')}><Input value={form.name} onChange={event => setForm({ ...form, name: event.target.value })} placeholder={t('common.productionNetbrain')} /></Field>
              <Field label={t('common.netbrainUrl')}><Input value={form.base_url} onChange={event => setForm({ ...form, base_url: event.target.value })} placeholder="https://netbrain.example.com" /></Field>
              <Field label={editing ? t('netBrainSection.usernameOptional') : t('netBrainSection.username')}><Input value={form.username} onChange={event => setForm({ ...form, username: event.target.value })} autoComplete="username" /></Field>
              <Field label={editing ? t('netBrainSection.passwordOptional') : t('netBrainSection.password')}><Input type="password" value={form.password} onChange={event => setForm({ ...form, password: event.target.value })} autoComplete="current-password" /></Field>
              <Field label={t('common.tenantId')}><Input value={form.tenant_id} onChange={event => setForm({ ...form, tenant_id: event.target.value })} /></Field>
              <Field label={t('common.domainId')}><Input value={form.domain_id} onChange={event => setForm({ ...form, domain_id: event.target.value })} /></Field>
              <Field label={t('netBrainSection.externalAuthenticationIdOptional')}><Input value={form.authentication_id} onChange={event => setForm({ ...form, authentication_id: event.target.value })} placeholder={t('netBrainSection.ldapAdProviderName')} /></Field>
              <Field label={t('netBrainSection.maximumConfigurationAge')}><Input type="number" min={1} max={720} value={form.max_config_age_hours} onChange={event => setForm({ ...form, max_config_age_hours: Number(event.target.value) })} /></Field>
            </div>
            <Check label={t('netBrainSection.verifyTlsCertificates')} checked={form.verify_ssl} onChange={value => setForm({ ...form, verify_ssl: value })} />
            <Check label={t('netBrainSection.automaticallyMarkSupportedFindingsMitigated')} checked={form.auto_mitigate_enabled} onChange={value => setForm({ ...form, auto_mitigate_enabled: value })} />
            <Check label={t('netBrainSection.continuouslyReassessAndReopenFindings')} checked={form.continuous_sync_enabled} onChange={value => setForm({ ...form, continuous_sync_enabled: value })} />
            {form.continuous_sync_enabled && <Field label={t('common.assessmentFrequency')}>
              <Select value={String(form.sync_interval_minutes)} onValueChange={value => setForm({ ...form, sync_interval_minutes: Number(value) })}>
                <SelectTrigger><SelectValue /></SelectTrigger><SelectContent>{intervals.map(item => <SelectItem key={item.value} value={String(item.value)}>{item.label}</SelectItem>)}</SelectContent>
              </Select>
            </Field>}
          </div>
          <DialogFooter><Button variant="outline" onClick={() => setDialogOpen(false)}>{t('common.cancel')}</Button><Button onClick={save} disabled={saving}>{saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{editing ? t('common.saveChanges2') : t('common.connect')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleteTarget} onOpenChange={value => { if (!value) setDeleteTarget(null); }}>
        <DialogContent className="max-w-sm"><DialogHeader><DialogTitle>{t('netBrainSection.removeNetbrainConnection')}</DialogTitle><DialogDescription>{t('netBrainSection.storedCredentialsWillBeDeleted')}</DialogDescription></DialogHeader>
          <DialogFooter><Button variant="outline" onClick={() => setDeleteTarget(null)}>{t('common.cancel')}</Button><Button variant="destructive" onClick={remove}>{t('common.remove')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <div className="space-y-1.5"><label className="text-sm font-medium">{label}</label>{children}</div>;
}

function Check({ label, checked, onChange }: { label: string; checked: boolean; onChange: (value: boolean) => void }) {
  const id = `netbrain-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  return <div className="flex items-start gap-3 rounded-lg border border-border p-3"><Checkbox id={id} checked={checked} onCheckedChange={value => onChange(!!value)} className="mt-0.5" /><label htmlFor={id} className="text-sm cursor-pointer">{label}</label></div>;
}
