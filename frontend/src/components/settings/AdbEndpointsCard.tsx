'use client';

import { useCallback, useEffect, useState } from 'react';
import { Loader2, Plus, RefreshCw, Smartphone, Trash2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { api, getApiErrorMessage, type AdbEndpoint, type AdbEndpointInput } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

const EMPTY = { name: '', host: '', port: '', mode: 'server' as const, serials: '', allowInstall: false, lab: false, reason: '' };

/**
 * n7 (T57): Android device endpoints the agent's `adb` tool may use (admin,
 * audited). Every device command still goes through the interception gate,
 * and the sandbox reaches the device only through the ADB broker.
 */
export function AdbEndpointsCard() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [rows, setRows] = useState<AdbEndpoint[]>([]);
  const [enabled, setEnabled] = useState(false);
  const [draft, setDraft] = useState<{ name: string; host: string; port: string; mode: 'server' | 'device'; serials: string; allowInstall: boolean; lab: boolean; reason: string }>(EMPTY);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.getAdbEndpoints();
      setRows(data.endpoints);
      setEnabled(data.enabled);
    } catch (err) {
      toast({ title: t('adbEndpointsCard.couldNotLoadAdbEndpoints'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { load(); }, [load]);

  const add = async () => {
    setBusy(true);
    const body: AdbEndpointInput = {
      name: draft.name.trim(),
      host: draft.host.trim(),
      port: draft.port ? Number(draft.port) : null,
      mode: draft.mode,
      serials: draft.serials.split(/[\s,]+/).filter(Boolean),
      allow_install: draft.allowInstall,
      lab_loopback: draft.lab,
      reason: draft.reason.trim(),
    };
    try {
      await api.createAdbEndpoint(body);
      setDraft(EMPTY);
      await load();
    } catch (err) {
      toast({ title: t('common.endpointRefused'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const toggle = async (row: AdbEndpoint, patch: Partial<AdbEndpointInput>) => {
    try {
      await api.updateAdbEndpoint(row.id, {
        name: row.name, host: row.host, port: row.port, mode: row.mode, serials: row.serials,
        allow_install: row.allow_install, lab_loopback: row.lab_loopback, reason: row.reason,
        enabled: row.enabled, ...patch,
      });
      await load();
    } catch (err) {
      toast({ title: t('adbEndpointsCard.couldNotUpdateTheEndpoint'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  const remove = async (row: AdbEndpoint) => {
    try {
      await api.deleteAdbEndpoint(row.id);
      await load();
    } catch (err) {
      toast({ title: t('adbEndpointsCard.couldNotRemoveTheEndpoint'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2"><Smartphone className="h-5 w-5" /> {t('adbEndpointsCard.androidDeviceEndpoints')}</CardTitle>
            <CardDescription>
              {t('adbEndpointsCard.adbServersOrDevicesAdb')}
            </CardDescription>
          </div>
          <Button variant="ghost" size="icon" onClick={load} disabled={loading} aria-label={t('common.refresh')}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
        </div>
        {!enabled && (
          <Badge variant="outline" className="w-fit">{t('adbEndpointsCard.agentAdbAccessIsOff')}</Badge>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {rows.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('common.name')}</TableHead>
                <TableHead>{t('common.endpoint2')}</TableHead>
                <TableHead>{t('common.serials')}</TableHead>
                <TableHead>{t('common.installs')}</TableHead>
                <TableHead>{t('common.enabled')}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((row) => (
                <TableRow key={row.id}>
                  <TableCell className="font-medium">
                    {row.name} {row.lab_loopback && <Badge variant="outline" title={row.reason}>{t('common.lab')}</Badge>}
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {row.mode} {row.host}:{row.port}
                    {row.resolved.length > 0 && <span className="text-muted-foreground"> ({row.resolved.join(', ')})</span>}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{row.serials.join(', ') || '-'}</TableCell>
                  <TableCell>
                    <Switch checked={row.allow_install} onCheckedChange={(v) => toggle(row, { allow_install: v })} aria-label={t('common.allowInstalls')} />
                  </TableCell>
                  <TableCell>
                    <Switch checked={row.enabled} onCheckedChange={(v) => toggle(row, { enabled: v })} aria-label={t('common.enabled')} />
                  </TableCell>
                  <TableCell>
                    <Button variant="ghost" size="icon" onClick={() => remove(row)} aria-label={t('common.remove')}>
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <div className="grid gap-3 md:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="adb-name">{t('common.name')}</Label>
            <Input id="adb-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="lab-pixel" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="adb-host">{t('common.host')}</Label>
            <Input id="adb-host" value={draft.host} onChange={(e) => setDraft({ ...draft, host: e.target.value })} placeholder="10.0.0.8" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="adb-port">{t('common.port')}</Label>
            <Input id="adb-port" value={draft.port} onChange={(e) => setDraft({ ...draft, port: e.target.value.replace(/\D/g, '') })} placeholder={draft.mode === 'server' ? '5037' : '5555'} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="adb-serials">{t('common.serials')}</Label>
            <Input id="adb-serials" value={draft.serials} onChange={(e) => setDraft({ ...draft, serials: e.target.value })} placeholder="emulator-5554" />
          </div>
          <div className="flex items-center gap-2 pt-6">
            <Switch id="adb-device" checked={draft.mode === 'device'} onCheckedChange={(v) => setDraft({ ...draft, mode: v ? 'device' : 'server' })} />
            <Label htmlFor="adb-device">{t('adbEndpointsCard.deviceAdbOverTcpNot')}</Label>
          </div>
          <div className="flex items-center gap-2 pt-6">
            <Switch id="adb-install" checked={draft.allowInstall} onCheckedChange={(v) => setDraft({ ...draft, allowInstall: v })} />
            <Label htmlFor="adb-install">{t('adbEndpointsCard.allowAppInstalls')}</Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch id="adb-lab" checked={draft.lab} onCheckedChange={(v) => setDraft({ ...draft, lab: v })} />
            <Label htmlFor="adb-lab">{t('adbEndpointsCard.labEndpointOnLoopback')}</Label>
          </div>
          {draft.lab && (
            <div className="space-y-1 md:col-span-2">
              <Label htmlFor="adb-reason">{t('common.reasonAudited')}</Label>
              <Input id="adb-reason" value={draft.reason} onChange={(e) => setDraft({ ...draft, reason: e.target.value })} />
            </div>
          )}
        </div>
        <Button variant="outline" onClick={add} disabled={busy || !draft.name || !draft.host}>
          {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Plus className="mr-2 h-4 w-4" />} {t('common.registerEndpoint')}
        </Button>
      </CardContent>
    </Card>
  );
}
