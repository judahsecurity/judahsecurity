'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft, Bot, Loader2, Pencil, Plus, Radio, RefreshCw, RotateCcw, Send, Trash2,
} from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Checkbox } from '@/components/ui/checkbox';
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
  api, getApiErrorMessage,
  type ChatBridgeSettings, type NotificationChannel, type NotificationChannelInput,
  type NotificationDelivery, type NotificationsMeta,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n, tr } from '@/i18n';

const TYPE_LABEL: Record<string, string> = {
  get slack() { return tr('common.slack'); }, get teams() { return tr('common.microsoftTeams'); }, get discord() { return tr('common.discord'); }, get webhook() { return tr('common.webhook'); }, get email() { return tr('common.eMail'); }, get telegram() { return tr('common.telegram'); },
  get dingtalk() { return tr('common.dingtalk'); }, get feishu() { return tr('settingsNotifications.feishuLark'); }, get wecom() { return tr('common.wecom'); },
};
const EVENT_LABEL: Record<string, string> = {
  get 'finding.created'() { return tr('common.newFinding'); },
  get 'run.finished'() { return tr('common.runFinished'); },
  get 'run.failed'() { return tr('common.runFailed'); },
  get 'approval.pending'() { return tr('common.approvalNeeded'); },
  get 'retest.verdict'() { return tr('common.retestVerdict'); },
  get 'scope.request'() { return tr('settingsNotifications.networkAccessRequest'); },
  get 'finding.status_changed'() { return tr('settingsNotifications.findingStatusChanged'); },
};
const DIGEST_LABEL: Record<string, string> = {
  get off() { return tr('settingsNotifications.sendEachEvent'); }, get hourly() { return tr('common.hourlyDigest'); }, get daily() { return tr('settingsNotifications.dailyDigestUtc'); },
};
const DEFAULT_META: NotificationsMeta = {
  channel_types: ['slack', 'teams', 'discord', 'webhook', 'email', 'telegram', 'dingtalk', 'feishu', 'wecom'],
  event_kinds: Object.keys(EVENT_LABEL),
  severities: ['critical', 'high', 'medium', 'low', 'info'],
  severity_filtered_kinds: ['finding.created', 'retest.verdict', 'finding.status_changed'],
  secret_fields: {},
  webhook_methods: ['POST', 'PUT', 'PATCH'],
  template_fields: ['kind', 'title', 'severity', 'text', 'url', 'organization_id', 'occurred_at', 'event'],
};

const statusVariant = (status: string) =>
  status === 'sent' || status === 'digested' ? 'secondary' : status === 'failed' ? 'destructive' : 'outline';

const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '-');

const splitList = (value: string) => value.split(/[\s,;]+/).map((v) => v.trim()).filter(Boolean);

// ---------------------------------------------------------------------------
// Channel editor
// ---------------------------------------------------------------------------

interface Draft extends NotificationChannelInput {
  id?: number;
  headersText: string;
  toText: string;
  // Scope filters as comma-separated text.
  sessionsText: string;
  assetsText: string;
  labelsText: string;
  includeText: string;
  excludeText: string;
  rateCount: number;
  rateWindowMinutes: number;
  digest: NotificationChannel['digest_mode'];
}

const emptyDraft = (): Draft => ({
  type: 'slack', name: '', enabled: true, min_severity: 'high',
  event_kinds: ['finding.created', 'run.failed', 'approval.pending'],
  config: {}, headersText: '{}', toText: '',
  sessionsText: '', assetsText: '', labelsText: '', includeText: '', excludeText: '',
  rateCount: 0, rateWindowMinutes: 60, digest: 'off',
});

function draftFrom(channel: NotificationChannel): Draft {
  const config = { ...channel.config };
  const f = channel.filters || { session_ids: [], asset_ids: [], label_ids: [], vuln_include: [], vuln_exclude: [] };
  return {
    id: channel.id, type: channel.type, name: channel.name, enabled: channel.enabled,
    min_severity: channel.min_severity, event_kinds: [...channel.event_kinds], config,
    headersText: JSON.stringify(config.headers || {}, null, 2),
    toText: Array.isArray(config.to) ? (config.to as string[]).join(', ') : '',
    sessionsText: f.session_ids.join(', '),
    assetsText: f.asset_ids.join(', '),
    labelsText: f.label_ids.join(', '),
    includeText: f.vuln_include.join(', '),
    excludeText: f.vuln_exclude.join(', '),
    rateCount: channel.rate_limit_count || 0,
    rateWindowMinutes: Math.round((channel.rate_limit_window_seconds || 3600) / 60),
    digest: channel.digest_mode || 'off',
  };
}

const splitIds = (value: string) => splitList(value).map((v) => parseInt(v, 10)).filter((n) => Number.isFinite(n) && n > 0);
// Class terms may contain spaces ("information disclosure"): split on commas only.
const splitTerms = (value: string) => value.split(/[,;]+/).map((v) => v.trim()).filter(Boolean);

function ChannelDialog({
  draft, meta, open, onClose, onSaved,
}: {
  draft: Draft; meta: NotificationsMeta; open: boolean; onClose: () => void; onSaved: () => void;
}) {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [d, setD] = useState<Draft>(draft);
  const [saving, setSaving] = useState(false);
  useEffect(() => setD(draft), [draft]);

  const cfg = (key: string) => (d.config[key] as string | number | boolean | undefined) ?? '';
  const setCfg = (key: string, value: unknown) => setD((prev) => ({ ...prev, config: { ...prev.config, [key]: value } }));

  const save = async () => {
    const config: Record<string, unknown> = { ...d.config };
    if (d.type === 'webhook') {
      try {
        config.headers = JSON.parse(d.headersText || '{}');
      } catch {
        toast({ title: tl('settingsMcpServers.headersAreNotValidJson'), variant: 'destructive' });
        return;
      }
    }
    if (d.type === 'email') config.to = splitList(d.toText);
    const body: NotificationChannelInput = {
      type: d.type, name: d.name, enabled: d.enabled, min_severity: d.min_severity,
      event_kinds: d.event_kinds, config,
      filters: {
        session_ids: splitList(d.sessionsText),
        asset_ids: splitIds(d.assetsText),
        label_ids: splitIds(d.labelsText),
        vuln_include: splitTerms(d.includeText),
        vuln_exclude: splitTerms(d.excludeText),
      },
      rate_limit_count: Math.max(0, Math.floor(d.rateCount || 0)),
      rate_limit_window_seconds: Math.max(1, Math.floor(d.rateWindowMinutes || 60)) * 60,
      digest_mode: d.digest,
    };
    setSaving(true);
    try {
      if (d.id) await api.updateNotificationChannel(d.id, body);
      else await api.createNotificationChannel(body);
      toast({ title: tl('common.saved'), description: tl('settingsNotifications.channelSaved', { name: d.name }) });
      onSaved();
    } catch (error) {
      toast({ title: tl('settingsNotifications.couldNotSaveChannel'), description: getApiErrorMessage(error, tl('errors.checkTheFields')), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const toggleKind = (kind: string, on: boolean) =>
    setD((prev) => ({ ...prev, event_kinds: on ? [...prev.event_kinds, kind] : prev.event_kinds.filter((k) => k !== kind) }));

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) onClose(); }}>
      <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{d.id ? tl('common.editChannel') : tl('common.addChannel')}</DialogTitle>
          <DialogDescription>
            {tl('settingsNotifications.secretsWebhookUrlsHeadersPasswords')}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label>{tl('common.type')}</Label>
              <Select value={d.type} disabled={Boolean(d.id)}
                      onValueChange={(v) => setD({ ...d, type: v as Draft['type'], config: {} })}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  {meta.channel_types.map((t) => <SelectItem key={t} value={t}>{TYPE_LABEL[t] || t}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label>{tl('common.name')}</Label>
              <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder={tl('common.secopsAlerts')} />
            </div>
          </div>

          {['slack', 'teams', 'discord'].includes(d.type) && (
            <div className="space-y-1">
              <Label>{tl('settingsNotifications.incomingWebhookUrl')}</Label>
              <Input value={String(cfg('webhook_url'))} onChange={(e) => setCfg('webhook_url', e.target.value)}
                     placeholder="https://hooks.slack.com/services/..." />
            </div>
          )}

          {d.type === 'webhook' && (
            <>
              <div className="grid grid-cols-4 gap-3">
                <div className="space-y-1">
                  <Label>{tl('common.method')}</Label>
                  <Select value={String(cfg('method') || 'POST')} onValueChange={(v) => setCfg('method', v)}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {meta.webhook_methods.map((m) => <SelectItem key={m} value={m}>{m}</SelectItem>)}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1 col-span-3">
                  <Label>URL</Label>
                  <Input value={String(cfg('url'))} onChange={(e) => setCfg('url', e.target.value)}
                         placeholder="https://siem.example.com/hooks/prowl" />
                </div>
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsMcpServers.headersJsonObject')}</Label>
                <Textarea rows={3} className="font-mono text-xs" value={d.headersText}
                          onChange={(e) => setD({ ...d, headersText: e.target.value })} />
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsNotifications.bodyTemplateJsonOptional')}</Label>
                <Textarea rows={4} className="font-mono text-xs" value={String(cfg('template'))}
                          onChange={(e) => setCfg('template', e.target.value)}
                          placeholder={'{"summary": "{{title}}", "severity": "{{severity}}", "event": {{event}}}'} />
                <p className="text-xs text-muted-foreground">
                  {tl('settingsNotifications.placeholdersPutStringFieldsIn', { value: meta.template_fields.map((f) => `{{${f}}}`).join(' '), value2: ' {{event}}' })}
                </p>
              </div>
            </>
          )}

          {d.type === 'email' && (
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1 col-span-2">
                <Label>{tl('common.recipients')}</Label>
                <Input value={d.toText} onChange={(e) => setD({ ...d, toText: e.target.value })}
                       placeholder={tl('settingsNotifications.secopsExampleComOncallExample')} />
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsNotifications.smtpHostEmptyServerDefault')}</Label>
                <Input value={String(cfg('smtp_host'))} onChange={(e) => setCfg('smtp_host', e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>{tl('common.smtpPort')}</Label>
                <Input type="number" value={String(cfg('smtp_port') || 587)}
                       onChange={(e) => setCfg('smtp_port', parseInt(e.target.value || '587', 10))} />
              </div>
              <div className="space-y-1">
                <Label>{tl('login.username')}</Label>
                <Input value={String(cfg('smtp_username'))} onChange={(e) => setCfg('smtp_username', e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>{tl('login.password')}</Label>
                <Input type="password" value={String(cfg('smtp_password'))} onChange={(e) => setCfg('smtp_password', e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>{tl('common.fromAddress')}</Label>
                <Input value={String(cfg('from_address'))} onChange={(e) => setCfg('from_address', e.target.value)} />
              </div>
              <div className="flex items-center gap-2 pt-6">
                <Switch checked={cfg('starttls') !== false} onCheckedChange={(v) => setCfg('starttls', v)} />
                <span className="text-sm">STARTTLS</span>
              </div>
            </div>
          )}

          {d.type === 'telegram' && (
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label>{tl('common.chatId')}</Label>
                <Input value={String(cfg('chat_id'))} onChange={(e) => setCfg('chat_id', e.target.value)} placeholder="-1001234567890" />
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsNotifications.botTokenOptional')}</Label>
                <Input value={String(cfg('bot_token'))} onChange={(e) => setCfg('bot_token', e.target.value)}
                       placeholder={tl('settingsNotifications.emptyTheChatBotS')} />
              </div>
            </div>
          )}

          {(d.type === 'dingtalk' || d.type === 'feishu') && (
            <div className="space-y-3">
              <div className="space-y-1">
                <Label>{tl('common.webhookUrl')}</Label>
                <Input value={String(cfg('webhook'))} onChange={(e) => setCfg('webhook', e.target.value)}
                       placeholder={d.type === 'dingtalk'
                         ? 'https://oapi.dingtalk.com/robot/send?access_token=...'
                         : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'} />
              </div>
              <div className="space-y-1">
                <Label>{tl('settingsNotifications.signingSecretOptional')}</Label>
                <Input value={String(cfg('secret'))} onChange={(e) => setCfg('secret', e.target.value)}
                       placeholder={d.type === 'dingtalk'
                         ? tl('settingsNotifications.hmacSha256SecretIfSigning')
                         : tl('settingsNotifications.signedTimestampSecretIfSigning')} />
              </div>
            </div>
          )}

          {d.type === 'wecom' && (
            <div className="space-y-1">
              <Label>{tl('common.webhookUrl')}</Label>
              <Input value={String(cfg('webhook'))} onChange={(e) => setCfg('webhook', e.target.value)}
                     placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." />
            </div>
          )}

          <div className="space-y-2">
            <Label>{tl('common.events')}</Label>
            <div className="grid grid-cols-2 gap-2">
              {meta.event_kinds.map((kind) => (
                <label key={kind} className="flex items-center gap-2 text-sm">
                  <Checkbox checked={d.event_kinds.includes(kind)}
                            onCheckedChange={(v) => toggleKind(kind, v === true)} />
                  {EVENT_LABEL[kind] || kind}
                </label>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3 items-end">
            <div className="space-y-1">
              <Label>{tl('common.minimumSeverity')}</Label>
              <Select value={d.min_severity} onValueChange={(v) => setD({ ...d, min_severity: v })}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  {meta.severities.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">{tl('settingsNotifications.appliesToFindingsStatusChanges')}</p>
            </div>
            <div className="flex items-center gap-2 pb-6">
              <Switch checked={d.enabled} onCheckedChange={(v) => setD({ ...d, enabled: v })} />
              <span className="text-sm">{tl('common.enabled')}</span>
            </div>
          </div>

          <div className="space-y-2 rounded-md border p-3">
            <Label>{tl('settingsNotifications.scopeFiltersOptional')}</Label>
            <p className="text-xs text-muted-foreground">
              {tl('settingsNotifications.emptyMeansEverythingTheRun')}
            </p>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-xs">{tl('settingsNotifications.runsSessionIdsOrPrefixes')}</Label>
                <Input value={d.sessionsText} onChange={(e) => setD({ ...d, sessionsText: e.target.value })}
                       placeholder="3f2a9c1e, ..." />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">{tl('common.assetIds')}</Label>
                <Input value={d.assetsText} onChange={(e) => setD({ ...d, assetsText: e.target.value })}
                       placeholder="12, 40" />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">{tl('settingsNotifications.assetGroupsLabelIds')}</Label>
                <Input value={d.labelsText} onChange={(e) => setD({ ...d, labelsText: e.target.value })}
                       placeholder="3" />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">{tl('settingsNotifications.vulnerabilityClassInclude')}</Label>
                <Input value={d.includeText} onChange={(e) => setD({ ...d, includeText: e.target.value })}
                       placeholder={tl('common.cwe89Injection')} />
              </div>
              <div className="space-y-1 col-span-2">
                <Label className="text-xs">{tl('settingsNotifications.vulnerabilityClassExcludeWinsOver')}</Label>
                <Input value={d.excludeText} onChange={(e) => setD({ ...d, excludeText: e.target.value })}
                       placeholder={tl('settingsNotifications.cwe200InformationDisclosure')} />
              </div>
            </div>
          </div>

          <div className="space-y-2 rounded-md border p-3">
            <Label>{tl('common.volume')}</Label>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1">
                <Label className="text-xs">{tl('common.delivery')}</Label>
                <Select value={d.digest} onValueChange={(v) => setD({ ...d, digest: v as Draft['digest'] })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {(meta.digest_modes || ['off', 'hourly', 'daily']).map((m) => (
                      <SelectItem key={m} value={m}>{DIGEST_LABEL[m] || m}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">{tl('settingsNotifications.rateLimitMessages0Off')}</Label>
                <Input type="number" min={0} max={1000} value={d.rateCount} disabled={d.digest !== 'off'}
                       onChange={(e) => setD({ ...d, rateCount: parseInt(e.target.value || '0', 10) })} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">{tl('common.perMinutes')}</Label>
                <Input type="number" min={1} max={1440} value={d.rateWindowMinutes} disabled={d.digest !== 'off'}
                       onChange={(e) => setD({ ...d, rateWindowMinutes: parseInt(e.target.value || '60', 10) })} />
              </div>
            </div>
            <p className="text-xs text-muted-foreground">
              {tl('settingsNotifications.eventsOverTheLimitAre')}
            </p>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{tl('common.cancel')}</Button>
          <Button onClick={save} disabled={saving || !d.name.trim() || d.event_kinds.length === 0}>
            {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{tl('common.save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Chat bot
// ---------------------------------------------------------------------------

function ChatBridgeCard() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [data, setData] = useState<ChatBridgeSettings | null>(null);
  const [token, setToken] = useState('');
  const [chats, setChats] = useState('');
  const [users, setUsers] = useState('');
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);

  const apply = (next: ChatBridgeSettings) => {
    setData(next);
    setToken(next.bot_token);
    setChats(next.allowed_chat_ids.join(', '));
    setUsers(next.allowed_user_ids.join(', '));
  };

  useEffect(() => {
    api.getChatBridge().then(apply).catch(() => undefined);
  }, []);

  const save = async (patch: Partial<ChatBridgeSettings> = {}) => {
    setBusy('save');
    try {
      apply(await api.updateChatBridge({
        bot_token: token, allowed_chat_ids: splitList(chats), allowed_user_ids: splitList(users), ...patch,
      }));
      toast({ title: t('common.saved'), description: t('settingsNotifications.chatBotSettingsUpdated') });
    } catch (error) {
      toast({ title: t('settingsMcpServers.couldNotSave'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const test = async () => {
    setBusy('test');
    try {
      const result = await api.testChatBridge();
      toast(result.ok
        ? { title: t('common.tokenWorks'), description: t('settingsNotifications.bot', { bot_username: result.bot_username }) }
        : { title: t('settingsNotifications.tokenCheckFailed'), description: result.error, variant: 'destructive' });
    } catch (error) {
      toast({ title: t('settingsNotifications.tokenCheckFailed'), description: getApiErrorMessage(error, t('errors.noToken')), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  if (!data) {
    return (
      <Card><CardContent className="py-6 text-sm text-muted-foreground flex items-center gap-2">
        <Loader2 className="h-4 w-4 animate-spin" /> {t('settingsNotifications.loadingChatBot')}
      </CardContent></Card>
    );
  }
  const state = data.enabled ? data.status.state : 'off';
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bot className="h-5 w-5" /> {t('settingsNotifications.chatBotTelegram')}
          <Badge variant={state === 'online' ? 'secondary' : state === 'error' ? 'destructive' : 'outline'}>
            {state}{data.status.bot_username ? ` @${data.status.bot_username}` : ''}
          </Badge>
        </CardTitle>
        <CardDescription>
          {t('settingsNotifications.runProwlFromTelegramRuns')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!data.worker_enabled && (
          <p className="text-sm text-amber-500">
            {t('settingsNotifications.theBotWorkerIsOff')}
          </p>
        )}
        {data.status.last_error && <p className="text-sm text-destructive">{data.status.last_error}</p>}
        <div className="flex items-center justify-between">
          <div>
            <p className="font-medium">{t('settingsNotifications.enableTheChatBot')}</p>
            <p className="text-sm text-muted-foreground">{t('settingsNotifications.usesLongPollingOverOutbound')}</p>
          </div>
          <Switch checked={data.enabled} disabled={busy !== null} onCheckedChange={(v) => save({ enabled: v })} />
        </div>
        <div className="space-y-1">
          <Label>{t('common.botToken')}</Label>
          <Input value={token} onChange={(e) => setToken(e.target.value)}
                 placeholder={data.platform_token_configured ? t('settingsNotifications.emptyUseThePlatformBot') : '123456:ABC...'} />
          <p className="text-xs text-muted-foreground">
            {t('settingsNotifications.giveProwlABotOf')}
          </p>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label>{t('settingsNotifications.allowedChatIds')}</Label>
            <Input value={chats} onChange={(e) => setChats(e.target.value)} placeholder="123456789, -1001234567890" />
          </div>
          <div className="space-y-1">
            <Label>{t('settingsNotifications.allowedUserIdsGroups')}</Label>
            <Input value={users} onChange={(e) => setUsers(e.target.value)} placeholder="123456789" />
          </div>
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="font-medium">{t('settingsNotifications.sendTextExcerpts')}</p>
            <p className="text-sm text-muted-foreground">
              {t('settingsNotifications.offFixedWordingStatusesAnd')}
            </p>
          </div>
          <Switch checked={data.share_text} disabled={busy !== null} onCheckedChange={(v) => save({ share_text: v })} />
        </div>
        <div className="flex gap-2 pt-2 border-t">
          <Button onClick={() => save()} disabled={busy !== null}>
            {busy === 'save' && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{t('settingsNotifications.saveChatBot')}
          </Button>
          <Button variant="outline" onClick={test} disabled={busy !== null}>
            {busy === 'test' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Send className="h-4 w-4 mr-2" />}
            {t('common.testToken')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

export default function NotificationsPage() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [meta, setMeta] = useState<NotificationsMeta>(DEFAULT_META);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([]);
  const [statusFilter, setStatusFilter] = useState('all');
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState<Draft | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, log] = await Promise.all([
        api.listNotificationChannels(),
        api.listNotificationDeliveries({ status: statusFilter === 'all' ? undefined : statusFilter, limit: 200 }),
      ]);
      setChannels(list);
      setDeliveries(log);
    } catch (error) {
      toast({ title: t('settingsNotifications.couldNotLoadNotifications'), description: getApiErrorMessage(error, t('errors.analystAccessRequired')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [statusFilter, toast, t]);

  useEffect(() => { api.getNotificationsMeta().then(setMeta).catch(() => undefined); }, []);
  useEffect(() => { load(); }, [load]);

  const test = async (channel: NotificationChannel) => {
    setBusyId(channel.id);
    try {
      const result = await api.testNotificationChannel(channel.id);
      toast(result.ok
        ? { title: t('common.testSent'), description: t('settingsNotifications.deliveredTo', { name: channel.name }) }
        : { title: t('common.testFailed'), description: result.error, variant: 'destructive' });
      load();
    } catch (error) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    } finally {
      setBusyId(null);
    }
  };

  const toggle = async (channel: NotificationChannel, enabled: boolean) => {
    try {
      await api.updateNotificationChannel(channel.id, {
        type: channel.type, name: channel.name, enabled, min_severity: channel.min_severity,
        event_kinds: channel.event_kinds, config: channel.config,
      });
      load();
    } catch (error) {
      toast({ title: t('settingsNotifications.couldNotUpdateChannel'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const remove = async (channel: NotificationChannel) => {
    if (!window.confirm(t('settingsNotifications.deleteChannelAndItsDelivery', { name: channel.name }))) return;
    try {
      await api.deleteNotificationChannel(channel.id);
      load();
    } catch (error) {
      toast({ title: t('settingsNotifications.couldNotDeleteChannel'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  const retry = async (delivery: NotificationDelivery) => {
    try {
      await api.retryNotificationDelivery(delivery.id);
      toast({ title: t('common.queued'), description: t('settingsNotifications.theDeliveryWillBeSent') });
      load();
    } catch (error) {
      toast({ title: t('settingsNotifications.couldNotRetry'), description: getApiErrorMessage(error, t('errors.adminAccessRequired')), variant: 'destructive' });
    }
  };

  return (
    <MainLayout>
      <Header title={t('shell.notifications')} subtitle={t('settingsNotifications.whereProwlSendsFindingsRun')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {t('settingsNotifications.settingsOrganizationWideEventSwitches')}
        </Link>

        <Card>
          <CardHeader className="flex flex-row items-start justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2"><Radio className="h-5 w-5" /> {t('common.channels')}</CardTitle>
              <CardDescription>
                {t('settingsNotifications.eachChannelPicksItsEvents')}
              </CardDescription>
            </div>
            <Button onClick={() => setEditing(emptyDraft())}><Plus className="h-4 w-4 mr-2" />{t('common.addChannel')}</Button>
          </CardHeader>
          <CardContent>
            {channels.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">{t('settingsNotifications.noChannelsYet')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('common.name')}</TableHead>
                    <TableHead>{t('common.type')}</TableHead>
                    <TableHead>{t('common.events')}</TableHead>
                    <TableHead>{t('common.minSeverity')}</TableHead>
                    <TableHead>{t('common.lastDelivery')}</TableHead>
                    <TableHead>{t('common.enabled')}</TableHead>
                    <TableHead className="text-right">{t('common.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {channels.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell className="font-medium">{c.name}</TableCell>
                      <TableCell>{TYPE_LABEL[c.type] || c.type}</TableCell>
                      <TableCell className="text-xs">
                        {c.event_kinds.map((k) => EVENT_LABEL[k] || k).join(', ')}
                        {(c.digest_mode !== 'off' || c.rate_limit_count > 0) && (
                          <p className="text-muted-foreground mt-1">
                            {c.digest_mode !== 'off' ? DIGEST_LABEL[c.digest_mode] : t('settingsNotifications.maxPerMin', { rate_limit_count: c.rate_limit_count, value: Math.round(c.rate_limit_window_seconds / 60) })}
                            {c.held_count > 0 ? ' ' + t('settingsNotifications.held', { held_count: c.held_count }) : ''}
                          </p>
                        )}
                      </TableCell>
                      <TableCell>{c.min_severity}</TableCell>
                      <TableCell>
                        {c.last_status ? <Badge variant={statusVariant(c.last_status)}>{c.last_status}</Badge> : '-'}
                        {c.last_error && <p className="text-xs text-destructive mt-1 max-w-xs truncate" title={c.last_error}>{c.last_error}</p>}
                      </TableCell>
                      <TableCell><Switch checked={c.enabled} onCheckedChange={(v) => toggle(c, v)} /></TableCell>
                      <TableCell className="text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" onClick={() => test(c)} disabled={busyId === c.id} title={t('settingsNotifications.sendATestMessage')}>
                          {busyId === c.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(draftFrom(c))} title={t('common.edit')}><Pencil className="h-4 w-4" /></Button>
                        <Button size="sm" variant="ghost" onClick={() => remove(c)} title={t('common.delete')}><Trash2 className="h-4 w-4" /></Button>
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
              <CardTitle>{t('common.deliveryLog')}</CardTitle>
              <CardDescription>{t('settingsNotifications.everyMessageSentOrAttempted')}</CardDescription>
            </div>
            <div className="flex gap-2">
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {['all', 'pending', 'sending', 'sent', 'failed', 'held', 'digested'].map((s) => (
                    <SelectItem key={s} value={s}>{s === 'all' ? t('common.allStatuses') : s}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button variant="outline" onClick={load} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {deliveries.length === 0 ? (
              <p className="text-sm text-muted-foreground py-4">{t('settingsNotifications.nothingDeliveredYet')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('common.when')}</TableHead>
                    <TableHead>{t('common.channel')}</TableHead>
                    <TableHead>{t('common.event')}</TableHead>
                    <TableHead>{t('common.title')}</TableHead>
                    <TableHead>{t('common.status')}</TableHead>
                    <TableHead>{t('common.attempts')}</TableHead>
                    <TableHead>{t('settingsNotifications.lastErrorNextTry')}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {deliveries.map((d) => (
                    <TableRow key={d.id}>
                      <TableCell className="text-xs whitespace-nowrap">{when(d.created_at)}</TableCell>
                      <TableCell>{d.channel_name || `#${d.channel_id}`}</TableCell>
                      <TableCell className="text-xs">{EVENT_LABEL[d.event_kind] || d.event_kind}</TableCell>
                      <TableCell className="max-w-xs truncate" title={d.title}>{d.title}</TableCell>
                      <TableCell><Badge variant={statusVariant(d.status)}>{d.status}</Badge></TableCell>
                      <TableCell>{d.attempts}/{d.max_attempts}</TableCell>
                      <TableCell className="text-xs">
                        {d.last_error && <span className="text-destructive">{d.last_error}</span>}
                        {d.status === 'pending' && d.next_attempt_at && <span className="block text-muted-foreground">{t('settingsNotifications.next', { next_attempt_at: when(d.next_attempt_at) })}</span>}
                      </TableCell>
                      <TableCell>
                        {d.status === 'failed' && d.event_kind !== 'test' && (
                          <Button size="sm" variant="ghost" onClick={() => retry(d)} title={t('common.retry')}><RotateCcw className="h-4 w-4" /></Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <ChatBridgeCard />
      </div>
      {editing && (
        <ChannelDialog draft={editing} meta={meta} open={Boolean(editing)}
                       onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />
      )}
    </MainLayout>
  );
}
