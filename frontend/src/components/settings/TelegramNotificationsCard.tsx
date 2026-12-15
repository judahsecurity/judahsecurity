'use client';

import { useEffect, useState } from 'react';
import { Bell, Loader2, Send } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { api, getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function TelegramNotificationsCard({ orgId }: { orgId: number | null }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [loaded, setLoaded] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [chatIds, setChatIds] = useState('');
  const [notifyFindings, setNotifyFindings] = useState(true);
  const [notifyRuns, setNotifyRuns] = useState(true);
  const [minSeverity, setMinSeverity] = useState('high');
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);

  useEffect(() => {
    if (!orgId) return;
    setLoaded(false);
    api.getProjectSettings(orgId, 'notifications')
      .then((data) => {
        setEnabled(Boolean(data.telegram_enabled));
        setChatIds((data.telegram_chat_ids || []).join(', '));
        setNotifyFindings(data.notify_findings ?? true);
        setNotifyRuns(data.notify_run_finished ?? true);
        setMinSeverity(data.min_severity || 'high');
      })
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [orgId]);

  const save = async () => {
    if (!orgId) return;
    setBusy('save');
    try {
      const data = await api.updateProjectSettingsModule(orgId, 'notifications', {
        telegram_enabled: enabled,
        telegram_chat_ids: chatIds,
        notify_findings: notifyFindings,
        notify_run_finished: notifyRuns,
        min_severity: minSeverity,
      });
      setChatIds((data.telegram_chat_ids || []).join(', '));
      toast({ title: t('common.saved'), description: t('telegramNotificationsCard.notificationSettingsUpdated') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error, t('errors.failedToSaveNotificationSettings')), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  const sendTest = async () => {
    if (!orgId) return;
    setBusy('test');
    try {
      const { results } = await api.sendTestNotification(orgId);
      const failed = Object.entries(results).filter(([, status]) => status !== 'sent');
      toast(failed.length
        ? { title: t('telegramNotificationsCard.someChatsFailed'), description: failed.map(([id, why]) => `${id}: ${why}`).join('; '), variant: 'destructive' }
        : { title: t('common.testSent'), description: t('telegramNotificationsCard.deliveredToChatS', { resultsCount: Object.keys(results).length }) });
    } catch (error) {
      toast({ title: t('common.testFailed'), description: getApiErrorMessage(error, t('errors.couldNotSendATestMessage')), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bell className="h-5 w-5" />
          {t('common.telegramNotifications')}
        </CardTitle>
        <CardDescription>
          {t('telegramNotificationsCard.sendAShortSummaryTo')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {!loaded ? (
          <div className="flex items-center gap-2 text-muted-foreground text-sm py-4">
            <Loader2 className="h-4 w-4 animate-spin" /> {t('settings.commonCrawl.loading')}
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between">
              <div>
                <p className="font-medium">{t('common.enableTelegram')}</p>
                <p className="text-sm text-muted-foreground">{t('telegramNotificationsCard.requiresTelegramBotTokenOn')}</p>
              </div>
              <Switch checked={enabled} onCheckedChange={setEnabled} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="tg-chats">{t('common.chatIds')}</Label>
              <Input id="tg-chats" value={chatIds} onChange={(e) => setChatIds(e.target.value)}
                     placeholder={t('telegramNotificationsCard.n1001234567890YourChannel')} />
              <p className="text-xs text-muted-foreground">
                {t('telegramNotificationsCard.addTheBotToA')}
              </p>
            </div>
            <div className="flex items-center justify-between">
              <p className="font-medium">{t('common.newFindings')}</p>
              <Switch checked={notifyFindings} onCheckedChange={setNotifyFindings} />
            </div>
            <div className="space-y-2">
              <Label>{t('telegramNotificationsCard.minimumFindingSeverity')}</Label>
              <Select value={minSeverity} onValueChange={setMinSeverity}>
                <SelectTrigger className="w-48"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between">
              <p className="font-medium">{t('telegramNotificationsCard.agentRunFinished')}</p>
              <Switch checked={notifyRuns} onCheckedChange={setNotifyRuns} />
            </div>
            <div className="flex gap-2 pt-4 border-t">
              <Button onClick={save} disabled={busy !== null || !orgId}>
                {busy === 'save' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
                {t('telegramNotificationsCard.saveNotificationSettings')}
              </Button>
              <Button variant="outline" onClick={sendTest} disabled={busy !== null || !orgId}>
                {busy === 'test' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Send className="h-4 w-4 mr-2" />}
                {t('telegramNotificationsCard.sendTestMessage')}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
