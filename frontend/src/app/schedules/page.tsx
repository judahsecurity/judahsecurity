'use client';

import { useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  CalendarClock,
  Play,
  Pause,
  Plus,
  RefreshCw,
  Loader2,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Shield,
  Trash2,
  History,
  Pencil,
} from 'lucide-react';
import { api, RunTemplate } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { ScanNavTabs } from '@/components/scanning/ScanNavTabs';
import { useI18n, tr } from '@/i18n';

interface ScanSchedule {
  id: number;
  name: string;
  description?: string;
  organization_id: number;
  scan_type: string;
  targets: string[];
  label_ids: number[];
  config: Record<string, any>;
  frequency: string;
  run_at_hour: number;
  run_on_day?: number;
  is_enabled: boolean;
  last_run_at?: string;
  next_run_at?: string;
  run_count: number;
  consecutive_failures: number;
  last_error?: string;
  created_at: string;
}

interface ScanType {
  name: string;
  description: string;
  default_config: Record<string, any>;
}

interface AutonomyWork {
  id: string;
  target: string;
  status: string;
  turns: number;
  spent_usd: number;
  recon_leads: number;
  verified_candidates: number;
  stop_reason: string;
}

interface TimelineEvent {
  kind: string;
  at: string;
  id?: string;
  observation_id?: string;
  observation_kind?: string;
  title?: string;
  target?: string;
  value?: string;
  source?: string;
  specialist?: string;
  tool?: string;
  status?: string;
  verdict?: string;
  evidence_ref?: string;
  evidence_ids?: string[];
  stop_reason?: string;
  cost_usd?: number;
}

const FREQUENCY_OPTIONS = [
  { value: 'every_15_minutes', get label() { return tr('schedules.every15Minutes'); } },
  { value: 'every_30_minutes', get label() { return tr('schedules.every30Minutes'); } },
  { value: 'hourly', get label() { return tr('common.hourly'); } },
  { value: 'every_2_hours', get label() { return tr('schedules.every2Hours'); } },
  { value: 'every_4_hours', get label() { return tr('schedules.every4Hours'); } },
  { value: 'every_6_hours', get label() { return tr('schedules.every6Hours'); } },
  { value: 'every_12_hours', get label() { return tr('schedules.every12Hours'); } },
  { value: 'daily', get label() { return tr('common.daily'); } },
  { value: 'weekly', get label() { return tr('common.weekly'); } },
  { value: 'monthly', get label() { return tr('common.monthly'); } },
];

const DAY_OPTIONS = [
  { value: '0', get label() { return tr('common.monday'); } },
  { value: '1', get label() { return tr('common.tuesday'); } },
  { value: '2', get label() { return tr('common.wednesday'); } },
  { value: '3', get label() { return tr('common.thursday'); } },
  { value: '4', get label() { return tr('common.friday'); } },
  { value: '5', get label() { return tr('common.saturday'); } },
  { value: '6', get label() { return tr('common.sunday'); } },
];

export default function SchedulesPage() {
  const { t: tl } = useI18n();
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [scanTypes, setScanTypes] = useState<Record<string, ScanType>>({});
  const [organizations, setOrganizations] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editDialogOpen, setEditDialogOpen] = useState(false);
  const [editingSchedule, setEditingSchedule] = useState<ScanSchedule | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [autonomyDialogOpen, setAutonomyDialogOpen] = useState(false);
  const [autonomySchedule, setAutonomySchedule] = useState<ScanSchedule | null>(null);
  const [autonomyRuns, setAutonomyRuns] = useState<AutonomyWork[]>([]);
  const [timelineEvents, setTimelineEvents] = useState<TimelineEvent[]>([]);
  const [selectedWorkId, setSelectedWorkId] = useState('');
  const [autonomyLoading, setAutonomyLoading] = useState(false);

  const loadTimeline = async (scheduleId: number, workId: string) => {
    setSelectedWorkId(workId);
    setAutonomyLoading(true);
    try {
      const data = await api.request(`/scan-schedules/${scheduleId}/autonomy-work/${workId}/timeline`);
      setTimelineEvents(data.events || []);
    } catch (error) {
      setTimelineEvents([]);
      toast({ title: tl('common.timelineUnavailable'), description: tl('schedules.couldNotLoadThisAssessment'), variant: 'destructive' });
    } finally {
      setAutonomyLoading(false);
    }
  };

  // E65: queue blocked work again. A block that needs ledger reconciliation
  // asks the operator to confirm they checked it first.
  const needsReconciliation = (run: AutonomyWork) =>
    /reconcil|snapshot|could not be measured/i.test(run.stop_reason || '');

  const rerunWork = async (run: AutonomyWork | null) => {
    if (!autonomySchedule) return;
    const blocked = run ? [run] : autonomyRuns.filter((r) => r.status === 'blocked');
    const reconcile = blocked.some(needsReconciliation);
    if (reconcile && !window.confirm(
      'Some of this work was blocked because a turn died mid-flight or its spend/snapshot is unknown. '
      + 'Confirm you reconciled its action ledger and spend before running it again.')) {
      return;
    }
    const body = JSON.stringify({ acknowledge_reconciliation: reconcile, extra_turns: 1 });
    try {
      if (run) {
        await api.request(`/scan-schedules/${autonomySchedule.id}/autonomy-work/${run.id}/rerun`, { method: 'POST', body });
        toast({ title: tl('common.queuedAgain'), description: tl('schedules.willRunOnTheNext', { target: run.target }) });
      } else {
        const data = await api.request(`/scan-schedules/${autonomySchedule.id}/autonomy-work/rerun-blocked`, { method: 'POST', body });
        toast({
          title: tl('schedules.queuedAgain', { value: data.rerun?.length || 0 }),
          description: data.skipped?.length ? `${data.skipped.length} skipped: ${data.skipped[0].reason}` : undefined,
        });
      }
      await showAutonomyRuns(autonomySchedule);
    } catch (error: any) {
      toast({ title: tl('common.rerunRefused'), description: error?.response?.data?.detail || tl('schedules.couldNotQueueThisWork'), variant: 'destructive' });
    }
  };

  const showAutonomyRuns = async (schedule: ScanSchedule) => {
    setAutonomySchedule(schedule);
    setAutonomyRuns([]);
    setTimelineEvents([]);
    setSelectedWorkId('');
    setAutonomyDialogOpen(true);
    setAutonomyLoading(true);
    try {
      const data = await api.request(`/scan-schedules/${schedule.id}/autonomy-work`);
      const runs: AutonomyWork[] = data.work || [];
      setAutonomyRuns(runs);
      if (runs[0]) await loadTimeline(schedule.id, runs[0].id);
    } catch (error) {
      toast({ title: tl('schedules.autonomyRunsUnavailable'), description: tl('schedules.couldNotLoadScheduledAssessment'), variant: 'destructive' });
    } finally {
      setAutonomyLoading(false);
    }
  };
  const [formData, setFormData] = useState({
    name: '',
    description: '',
    organization_id: '',
    scan_type: 'critical_ports',
    frequency: 'daily',
    run_at_hour: '2',
    run_on_day: '0',
    targets: '',
    is_enabled: true,
    autonomous_followup: true,
    run_template_id: '',
    max_targets: '1',
  });
  const [runTemplates, setRunTemplates] = useState<RunTemplate[]>([]);
  const [editFormData, setEditFormData] = useState({
    name: '',
    description: '',
    scan_type: '',
    frequency: '',
    run_at_hour: '2',
    run_on_day: '0',
    targets: '',
    is_enabled: true,
    autonomous_followup: false,
    run_template_id: '',
    max_targets: '1',
  });
  const { toast } = useToast();

  const agentRunConfig = (form: { run_template_id: string; max_targets: string }) => ({
    run_template_id: form.run_template_id ? parseInt(form.run_template_id) : null,
    max_targets: Math.max(1, Math.min(10, parseInt(form.max_targets) || 1)),
  });

  const renderAgentRunFields = (
    form: { run_template_id: string; max_targets: string },
    update: (patch: { run_template_id?: string; max_targets?: string }) => void,
  ) => (
    <div className="space-y-2">
      <Label>{tl('schedules.runTemplate')}</Label>
      <Select value={form.run_template_id} onValueChange={(value) => update({ run_template_id: value })}>
        <SelectTrigger>
          <SelectValue placeholder={runTemplates.length ? tl('schedules.chooseARunTemplate') : tl('schedules.noRunTemplatesYet')} />
        </SelectTrigger>
        <SelectContent>
          {runTemplates.map((t) => (
            <SelectItem key={t.id} value={t.id.toString()}>{t.name}</SelectItem>
          ))}
        </SelectContent>
      </Select>
      <div className="flex items-center gap-2">
        <Label className="whitespace-nowrap">{tl('schedules.maxTargetsPerRun')}</Label>
        <Input type="number" min={1} max={10} className="w-24" value={form.max_targets}
          onChange={(e) => update({ max_targets: e.target.value })} />
      </div>
      <p className="text-xs text-muted-foreground">
        {tl('schedules.oneAgentRunPerTarget')}
      </p>
    </div>
  );

  const fetchData = async () => {
    setLoading(true);
    try {
      const [schedulesData, typesData, orgsData] = await Promise.all([
        api.request('/scan-schedules/'),
        api.request('/scan-schedules/scan-types'),
        api.getOrganizations(),
      ]);

      setSchedules(schedulesData || []);
      setScanTypes(typesData || {});
      api.getRunTemplates().then(setRunTemplates).catch(() => setRunTemplates([]));
      setOrganizations(orgsData || []);
      
      if (orgsData.length > 0 && !formData.organization_id) {
        setFormData(prev => ({ ...prev, organization_id: orgsData[0].id.toString() }));
      }
    } catch (error) {
      console.error('Failed to fetch data:', error);
      toast({
        title: tl('common.error'),
        description: tl('schedules.failedToFetchSchedules'),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleCreateSchedule = async () => {
    if (!formData.organization_id || !formData.name) {
      toast({
        title: tl('common.error'),
        description: tl('schedules.pleaseFillInAllRequired'),
        variant: 'destructive',
      });
      return;
    }

    setSubmitting(true);
    try {
      const targets = formData.targets
        .split('\n')
        .map((t) => t.trim())
        .filter((t) => t);

      await api.request('/scan-schedules/', {
        method: 'POST',
        body: JSON.stringify({
          name: formData.name,
          description: formData.description,
          organization_id: parseInt(formData.organization_id),
          scan_type: formData.scan_type,
          frequency: formData.frequency,
          run_at_hour: parseInt(formData.run_at_hour),
          run_on_day: formData.frequency === 'weekly' ? parseInt(formData.run_on_day) : undefined,
          targets: targets.length > 0 ? targets : undefined,
          is_enabled: formData.is_enabled,
          config: formData.scan_type === 'tester_process' ? {
            ...(scanTypes.tester_process?.default_config || {}),
            autonomous_followup: formData.autonomous_followup,
          } : formData.scan_type === 'agent_run' ? agentRunConfig(formData) : undefined,
        }),
      });

      toast({
        title: tl('common.scheduleCreated'),
        description: tl('schedules.theScanScheduleHasBeen'),
      });

      setCreateDialogOpen(false);
      setFormData({
        name: '',
        description: '',
        organization_id: formData.organization_id,
        scan_type: 'critical_ports',
        frequency: 'daily',
        run_at_hour: '2',
        run_on_day: '0',
        targets: '',
        is_enabled: true,
        autonomous_followup: true,
        run_template_id: '',
        max_targets: '1',
      });
      fetchData();
    } catch (error: any) {
      toast({
        title: tl('common.error'),
        description: error.response?.data?.detail || tl('schedules.failedToCreateSchedule'),
        variant: 'destructive',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggle = async (scheduleId: number) => {
    try {
      await api.request(`/scan-schedules/${scheduleId}/toggle`, {
        method: 'POST',
      });
      fetchData();
    } catch (error: any) {
      toast({
        title: tl('common.error'),
        description: error.response?.data?.detail || tl('schedules.failedToToggleSchedule'),
        variant: 'destructive',
      });
    }
  };

  const handleTrigger = async (scheduleId: number) => {
    try {
      const result = await api.triggerScanSchedule(scheduleId);
      toast({
        title: tl('common.scanTriggered'),
        description: result.total_ips 
          ? tl('schedules.scanQueuedWithIpsFrom', { total_ips: result.total_ips.toLocaleString(), targets_count: result.targets_count })
          : tl('schedules.scanQueuedWithTargets', { targets_count: result.targets_count }),
      });
      fetchData();
    } catch (error: any) {
      console.error('Trigger error:', error);
      toast({
        title: tl('common.error'),
        description: error.response?.data?.detail || error.message || tl('schedules.failedToTriggerScan'),
        variant: 'destructive',
      });
    }
  };

  const handleDelete = async (scheduleId: number) => {
    if (!confirm(tl('schedules.areYouSureYouWant'))) return;
    
    try {
      await api.request(`/scan-schedules/${scheduleId}`, {
        method: 'DELETE',
      });
      toast({
        title: tl('common.scheduleDeleted'),
        description: tl('schedules.theScheduleHasBeenDeleted'),
      });
      fetchData();
    } catch (error: any) {
      toast({
        title: tl('common.error'),
        description: error.response?.data?.detail || tl('schedules.failedToDeleteSchedule'),
        variant: 'destructive',
      });
    }
  };

  const handleEditSchedule = (schedule: ScanSchedule) => {
    setEditingSchedule(schedule);
    setEditFormData({
      name: schedule.name,
      description: schedule.description || '',
      scan_type: schedule.scan_type,
      frequency: schedule.frequency,
      run_at_hour: schedule.run_at_hour.toString(),
      run_on_day: schedule.run_on_day?.toString() || '0',
      targets: schedule.targets?.join('\n') || '',
      is_enabled: schedule.is_enabled,
      autonomous_followup: schedule.config?.autonomous_followup === true,
      run_template_id: schedule.config?.run_template_id ? String(schedule.config.run_template_id) : '',
      max_targets: schedule.config?.max_targets ? String(schedule.config.max_targets) : '1',
    });
    setEditDialogOpen(true);
  };

  const handleUpdateSchedule = async () => {
    if (!editingSchedule) return;

    setSubmitting(true);
    try {
      const targets = editFormData.targets
        .split('\n')
        .map((t) => t.trim())
        .filter((t) => t);

      await api.request(`/scan-schedules/${editingSchedule.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: editFormData.name,
          description: editFormData.description || undefined,
          scan_type: editFormData.scan_type,
          frequency: editFormData.frequency,
          run_at_hour: parseInt(editFormData.run_at_hour),
          run_on_day: editFormData.frequency === 'weekly' ? parseInt(editFormData.run_on_day) : undefined,
          targets: targets.length > 0 ? targets : [],
          is_enabled: editFormData.is_enabled,
          config: editFormData.scan_type === 'tester_process' ? {
            ...(editingSchedule.config || scanTypes.tester_process?.default_config || {}),
            autonomous_followup: editFormData.autonomous_followup,
          } : editFormData.scan_type === 'agent_run' ? agentRunConfig(editFormData) : undefined,
        }),
      });

      toast({
        title: tl('common.scheduleUpdated'),
        description: tl('schedules.theScanScheduleHasBeen2'),
      });

      setEditDialogOpen(false);
      setEditingSchedule(null);
      fetchData();
    } catch (error: any) {
      toast({
        title: tl('common.error'),
        description: error.response?.data?.detail || tl('schedules.failedToUpdateSchedule'),
        variant: 'destructive',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const getFrequencyLabel = (freq: string) => {
    return FREQUENCY_OPTIONS.find(f => f.value === freq)?.label || freq;
  };

  const getScanTypeLabel = (type: string) => {
    return scanTypes[type]?.name || type;
  };

  return (
    <MainLayout>
      <Header title={tl('common.scanning')} subtitle={tl('scans.manageScansAndSchedules')} />
      <ScanNavTabs />

      <div className="p-6 space-y-6">
        {/* Header Actions */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <Button variant="outline" size="sm" onClick={fetchData}>
              <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
              {tl('common.refresh')}
            </Button>
          </div>

          <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
            <DialogTrigger asChild>
              <Button>
                <Plus className="h-4 w-4 mr-2" />
                {tl('common.newSchedule')}
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-lg">
              <DialogHeader>
                <DialogTitle>{tl('schedules.createScanSchedule')}</DialogTitle>
                <DialogDescription>
                  {tl('schedules.setUpARecurringScan')}
                </DialogDescription>
              </DialogHeader>

              <div className="space-y-4 py-4">
                <div className="space-y-2">
                  <Label>{tl('schedules.scheduleName')}</Label>
                  <Input
                    placeholder={tl('schedules.eGDailyCriticalPort')}
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  />
                </div>

                <div className="space-y-2">
                  <Label>{tl('common.description')}</Label>
                  <Input
                    placeholder={tl('common.optionalDescription')}
                    value={formData.description}
                    onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  />
                </div>

                <div className="space-y-2">
                  <Label>{tl('common.organization')}</Label>
                  <Select
                    value={formData.organization_id}
                    onValueChange={(value) => setFormData({ ...formData, organization_id: value })}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder={tl('settings.org.select')} />
                    </SelectTrigger>
                    <SelectContent>
                      {organizations.map((org) => (
                        <SelectItem key={org.id} value={org.id.toString()}>
                          {org.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>{tl('schedules.scanType')}</Label>
                  <Select
                    value={formData.scan_type}
                    onValueChange={(value) => setFormData({ ...formData, scan_type: value })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(scanTypes).map(([key, type]) => (
                        <SelectItem key={key} value={key}>
                          <div className="flex flex-col">
                            <span>{type.name}</span>
                            <span className="text-xs text-muted-foreground">{type.description}</span>
                          </div>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {formData.scan_type === 'critical_ports' && (
                    <p className="text-xs text-muted-foreground flex items-center gap-1">
                      <Shield className="h-3 w-3" />
                      {tl('schedules.monitorsDatabasesRemoteAccessFile')}
                    </p>
                  )}
                </div>

                {formData.scan_type === 'agent_run' &&
                  renderAgentRunFields(formData, (patch) => setFormData({ ...formData, ...patch }))}

                {formData.scan_type === 'tester_process' && (
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={formData.autonomous_followup}
                        onCheckedChange={(checked) => setFormData({ ...formData, autonomous_followup: checked })}
                      />
                      <Label>{tl('schedules.continuePartialHuntsAutomatically')}</Label>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {tl('schedules.upTo3TurnsPer')}
                    </p>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>{tl('common.frequency')}</Label>
                    <Select
                      value={formData.frequency}
                      onValueChange={(value) => setFormData({ ...formData, frequency: value })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {FREQUENCY_OPTIONS.map((opt) => (
                          <SelectItem key={opt.value} value={opt.value}>
                            {opt.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>{tl('schedules.runAtHourUtc')}</Label>
                    <Select
                      value={formData.run_at_hour}
                      onValueChange={(value) => setFormData({ ...formData, run_at_hour: value })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {Array.from({ length: 24 }, (_, i) => (
                          <SelectItem key={i} value={i.toString()}>
                            {i.toString().padStart(2, '0')}:00
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                {formData.frequency === 'weekly' && (
                  <div className="space-y-2">
                    <Label>{tl('schedules.dayOfWeek')}</Label>
                    <Select
                      value={formData.run_on_day}
                      onValueChange={(value) => setFormData({ ...formData, run_on_day: value })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {DAY_OPTIONS.map((opt) => (
                          <SelectItem key={opt.value} value={opt.value}>
                            {opt.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )}

                <div className="space-y-2">
                  <Label>{tl('scans.targetsOptionalOnePerLine')}</Label>
                  <textarea
                    className="flex min-h-[80px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    placeholder="192.168.1.0/24&#10;10.0.0.1&#10;example.com"
                    value={formData.targets}
                    onChange={(e) => setFormData({ ...formData, targets: e.target.value })}
                  />
                  <p className="text-xs text-muted-foreground">
                    {tl('schedules.leaveEmptyToAutomaticallyScan')} <span className="font-medium text-primary">{tl('schedules.allDiscoveredAssets')}</span> including:
                  </p>
                  <ul className="text-xs text-muted-foreground list-disc list-inside pl-2 space-y-0.5">
                    <li>{tl('schedules.domainsAndSubdomainsFromDiscovery')}</li>
                    <li>{tl('schedules.ipAddressesAndRanges')}</li>
                    <li>{tl('schedules.cidrBlocksFromWhoisxmlNetblocks')}</li>
                  </ul>
                </div>

                <div className="flex items-center gap-2">
                  <Switch
                    checked={formData.is_enabled}
                    onCheckedChange={(checked) => setFormData({ ...formData, is_enabled: checked })}
                  />
                  <Label>{tl('schedules.enableScheduleImmediately')}</Label>
                </div>
              </div>

              <DialogFooter>
                <Button variant="outline" onClick={() => setCreateDialogOpen(false)}>
                  {tl('common.cancel')}
                </Button>
                <Button onClick={handleCreateSchedule} disabled={submitting}>
                  {submitting ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Plus className="h-4 w-4 mr-2" />
                  )}
                  {tl('common.createSchedule')}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>

        {/* Critical Port Monitoring Card */}
        <Card className="border-blue-500/30 bg-blue-500/5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-blue-400" />
              {tl('schedules.criticalPortMonitoring')}
            </CardTitle>
            <CardDescription>
              {tl('schedules.automaticallyMonitorForExposedCritical')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
              <div>
                <p className="font-medium text-red-400">{tl('common.remoteAccess')}</p>
                <p className="text-muted-foreground">{tl('schedules.sshRdpVncTelnet')}</p>
              </div>
              <div>
                <p className="font-medium text-orange-400">{tl('common.databases')}</p>
                <p className="text-muted-foreground">{tl('schedules.mysqlPostgresqlMongodbRedis')}</p>
              </div>
              <div>
                <p className="font-medium text-yellow-400">{tl('common.fileSharing')}</p>
                <p className="text-muted-foreground">{tl('schedules.smbFtpNfs')}</p>
              </div>
              <div>
                <p className="font-medium text-purple-400">{tl('common.containers')}</p>
                <p className="text-muted-foreground">{tl('schedules.dockerKubernetesApis')}</p>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Schedules Table */}
        <Card>
          <CardHeader>
            <CardTitle>{tl('common.scheduledScans')}</CardTitle>
            <CardDescription>
              {tl('schedules.scheduleConfigured', { schedulesCount: schedules.length })}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{tl('common.name')}</TableHead>
                  <TableHead>{tl('common.type')}</TableHead>
                  <TableHead>{tl('common.frequency2')}</TableHead>
                  <TableHead>{tl('common.status')}</TableHead>
                  <TableHead>{tl('common.nextRun')}</TableHead>
                  <TableHead>{tl('common.lastRun')}</TableHead>
                  <TableHead>{tl('common.runs')}</TableHead>
                  <TableHead className="text-right">{tl('common.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading ? (
                  <TableRow>
                    <TableCell colSpan={8} className="text-center py-8">
                      <Loader2 className="h-6 w-6 animate-spin mx-auto" />
                    </TableCell>
                  </TableRow>
                ) : schedules.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={8} className="text-center py-8 text-muted-foreground">
                      {tl('schedules.noSchedulesConfiguredCreateOne')}
                    </TableCell>
                  </TableRow>
                ) : (
                  schedules.map((schedule) => (
                    <TableRow key={schedule.id}>
                      <TableCell>
                        <div>
                          <p className="font-medium">{schedule.name}</p>
                          {schedule.description && (
                            <p className="text-xs text-muted-foreground">{schedule.description}</p>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={schedule.scan_type === 'critical_ports' ? 'default' : 'secondary'}>
                          {getScanTypeLabel(schedule.scan_type)}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          {getFrequencyLabel(schedule.frequency)}
                          <span className="text-muted-foreground text-xs">
                            @ {schedule.run_at_hour.toString().padStart(2, '0')}:00
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        {schedule.is_enabled ? (
                          schedule.consecutive_failures > 0 ? (
                            <div className="space-y-1">
                              <Badge variant="destructive">
                                <AlertTriangle className="h-3 w-3 mr-1" />
                                {tl('schedules.failures', { consecutive_failures: schedule.consecutive_failures })}
                              </Badge>
                              {schedule.last_error && (
                                <p className="text-xs text-red-400 max-w-[200px] truncate" title={schedule.last_error}>
                                  {schedule.last_error}
                                </p>
                              )}
                            </div>
                          ) : (
                            <Badge className="bg-green-500/20 text-green-400">
                              <CheckCircle className="h-3 w-3 mr-1" />
                              {tl('common.active')}
                            </Badge>
                          )
                        ) : (
                          <Badge variant="secondary">
                            <Pause className="h-3 w-3 mr-1" />
                            {tl('common.paused')}
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-sm">
                        {schedule.next_run_at ? formatDate(schedule.next_run_at) : '—'}
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {schedule.last_run_at ? formatDate(schedule.last_run_at) : tl('common.never')}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{schedule.run_count}</Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          {schedule.scan_type === 'tester_process' && schedule.config?.autonomous_followup === true && (
                            <Button variant="ghost" size="sm" onClick={() => showAutonomyRuns(schedule)} title={tl('schedules.autonomyRunTimeline')}>
                              <History className="h-4 w-4" />
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleTrigger(schedule.id)}
                            title={tl('common.runNow')}
                          >
                            <Play className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleEditSchedule(schedule)}
                            title={tl('common.editSchedule')}
                          >
                            <Pencil className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleToggle(schedule.id)}
                            title={schedule.is_enabled ? tl('common.pause') : tl('common.resume')}
                          >
                            {schedule.is_enabled ? (
                              <Pause className="h-4 w-4" />
                            ) : (
                              <Play className="h-4 w-4 text-green-400" />
                            )}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleDelete(schedule.id)}
                            className="text-red-400 hover:text-red-500"
                            title={tl('common.delete')}
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Dialog open={autonomyDialogOpen} onOpenChange={setAutonomyDialogOpen}>
          <DialogContent className="max-w-4xl max-h-[85vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{tl('schedules.autonomyRunTimeline')}</DialogTitle>
              <DialogDescription>{tl('schedules.observationsAndLeadsAreSeparate', { name: autonomySchedule?.name })}</DialogDescription>
            </DialogHeader>
            {autonomyLoading && <Loader2 className="h-5 w-5 animate-spin" />}
            {!autonomyLoading && autonomyRuns.length === 0 && <p className="text-sm text-muted-foreground">{tl('schedules.noAutonomyRunsYet')}</p>}
            {autonomyRuns.some((run) => run.status === 'blocked') && (
              <div className="flex justify-end">
                <Button size="sm" variant="outline" onClick={() => rerunWork(null)}>
                  <RefreshCw className="h-4 w-4 mr-2" />{tl('runWorkSection.rerunAllBlocked')}
                </Button>
              </div>
            )}
            {autonomyRuns.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {autonomyRuns.map((run) => (
                  <Button key={run.id} size="sm" variant={selectedWorkId === run.id ? 'default' : 'outline'}
                    onClick={() => autonomySchedule && loadTimeline(autonomySchedule.id, run.id)}>
                    {run.target} · {run.status}
                  </Button>
                ))}
              </div>
            )}
            {autonomyRuns.filter((run) => run.id === selectedWorkId).map((run) => (
              <div key={run.id} className="text-sm space-y-1">
                <p>{tl('schedules.turnsLeadsVerifiedReportedSpend', { turns: run.turns, recon_leads: run.recon_leads, verified_candidates: run.verified_candidates, value: run.spent_usd.toFixed(2) })}</p>
                {run.stop_reason && <p className="text-muted-foreground">Stopped: {run.stop_reason}</p>}
                {run.status === 'blocked' && (
                  <Button size="sm" variant="secondary" onClick={() => rerunWork(run)}>
                    <RefreshCw className="h-4 w-4 mr-2" />{tl('common.rerun')}{needsReconciliation(run) ? ' ' + tl('common.afterReconciling') : ''}
                  </Button>
                )}
              </div>
            ))}
            <div className="space-y-2">
              {timelineEvents.map((event, index) => (
                <div key={`${event.kind}-${event.id || index}`} className="rounded border p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={event.verdict === 'verified' ? 'default' : 'secondary'}>{event.kind}</Badge>
                    <span className="text-muted-foreground">{event.at ? formatDate(event.at) : tl('common.timeUnavailable')}</span>
                    {event.status && <span>{event.status}</span>}
                    {event.verdict && <strong>{event.verdict}</strong>}
                  </div>
                  <p className="mt-1">{event.title || event.tool || event.observation_kind || event.target || event.kind}</p>
                  {event.specialist && <p>Specialist: {event.specialist}</p>}
                  {event.target && <p className="text-muted-foreground break-all">{event.target}</p>}
                  {event.value && <p>Observed: {event.value}</p>}
                  {event.observation_id && <p>Observation: {event.observation_id}</p>}
                  {(event.evidence_ref || event.evidence_ids?.length) && <p>Evidence: {[event.evidence_ref, ...(event.evidence_ids || [])].filter(Boolean).join(', ')}</p>}
                  {event.stop_reason && <p>Reason: {event.stop_reason}</p>}
                  {typeof event.cost_usd === 'number' && <p>{tl('schedules.reportedCost', { value: event.cost_usd.toFixed(2) })}</p>}
                </div>
              ))}
            </div>
          </DialogContent>
        </Dialog>

        {/* Edit Schedule Dialog */}
        <Dialog open={editDialogOpen} onOpenChange={setEditDialogOpen}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle>{tl('schedules.editScanSchedule')}</DialogTitle>
              <DialogDescription>
                {tl('schedules.updateTheScheduleConfiguration')}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <Label>{tl('schedules.scheduleName')}</Label>
                <Input
                  placeholder={tl('schedules.eGDailyCriticalPort')}
                  value={editFormData.name}
                  onChange={(e) => setEditFormData({ ...editFormData, name: e.target.value })}
                />
              </div>

              <div className="space-y-2">
                <Label>{tl('common.description')}</Label>
                <Input
                  placeholder={tl('common.optionalDescription')}
                  value={editFormData.description}
                  onChange={(e) => setEditFormData({ ...editFormData, description: e.target.value })}
                />
              </div>

              <div className="space-y-2">
                <Label>{tl('schedules.scanType')}</Label>
                <Select
                  value={editFormData.scan_type}
                  onValueChange={(value) => setEditFormData({
                    ...editFormData,
                    scan_type: value,
                    autonomous_followup: value === 'tester_process' && editFormData.scan_type !== 'tester_process'
                      ? true : editFormData.autonomous_followup,
                  })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(scanTypes).map(([key, type]) => (
                      <SelectItem key={key} value={key}>
                        <div className="flex flex-col">
                          <span>{type.name}</span>
                          <span className="text-xs text-muted-foreground">{type.description}</span>
                        </div>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              {editFormData.scan_type === 'agent_run' &&
                renderAgentRunFields(editFormData, (patch) => setEditFormData({ ...editFormData, ...patch }))}

              {editFormData.scan_type === 'tester_process' && (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Switch
                      checked={editFormData.autonomous_followup}
                      onCheckedChange={(checked) => setEditFormData({ ...editFormData, autonomous_followup: checked })}
                    />
                    <Label>{tl('schedules.continuePartialHuntsAutomatically')}</Label>
                  </div>
                  <p className="text-xs text-muted-foreground">
                      {tl('schedules.enabledForEachApprovedTarget')}
                  </p>
                </div>
              )}

              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>{tl('common.frequency')}</Label>
                  <Select
                    value={editFormData.frequency}
                    onValueChange={(value) => setEditFormData({ ...editFormData, frequency: value })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {FREQUENCY_OPTIONS.map((opt) => (
                        <SelectItem key={opt.value} value={opt.value}>
                          {opt.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>{tl('schedules.runAtHourUtc')}</Label>
                  <Select
                    value={editFormData.run_at_hour}
                    onValueChange={(value) => setEditFormData({ ...editFormData, run_at_hour: value })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Array.from({ length: 24 }, (_, i) => (
                        <SelectItem key={i} value={i.toString()}>
                          {i.toString().padStart(2, '0')}:00
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              {editFormData.frequency === 'weekly' && (
                <div className="space-y-2">
                  <Label>{tl('schedules.dayOfWeek')}</Label>
                  <Select
                    value={editFormData.run_on_day}
                    onValueChange={(value) => setEditFormData({ ...editFormData, run_on_day: value })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {DAY_OPTIONS.map((opt) => (
                        <SelectItem key={opt.value} value={opt.value}>
                          {opt.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}

              <div className="space-y-2">
                <Label>{tl('scans.targetsOptionalOnePerLine')}</Label>
                <textarea
                  className="flex min-h-[80px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  placeholder="192.168.1.0/24&#10;10.0.0.1&#10;example.com"
                  value={editFormData.targets}
                  onChange={(e) => setEditFormData({ ...editFormData, targets: e.target.value })}
                />
                <p className="text-xs text-muted-foreground">
                  {tl('schedules.leaveEmptyToAutomaticallyScan')} <span className="font-medium text-primary">{tl('schedules.allInScopeAssets')}</span>
                </p>
              </div>

              <div className="flex items-center gap-2">
                <Switch
                  checked={editFormData.is_enabled}
                  onCheckedChange={(checked) => setEditFormData({ ...editFormData, is_enabled: checked })}
                />
                <Label>{tl('common.scheduleEnabled')}</Label>
              </div>
            </div>

            <DialogFooter>
              <Button variant="outline" onClick={() => setEditDialogOpen(false)}>
                {tl('common.cancel')}
              </Button>
              <Button onClick={handleUpdateSchedule} disabled={submitting}>
                {submitting ? (
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                ) : (
                  <Pencil className="h-4 w-4 mr-2" />
                )}
                {tl('common.saveChanges')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </MainLayout>
  );
}

