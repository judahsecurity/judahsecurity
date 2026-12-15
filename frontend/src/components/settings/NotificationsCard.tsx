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

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

/** A write-only secret: the server only says whether one is stored. */
type Secret = { configured: boolean; value: string; clear: boolean };
const emptySecret: Secret = { configured: false, value: '', clear: false };

function secretPatch(key: string, s: Secret): Record<string, string> {
  if (s.value.trim()) return { [key]: s.value.trim() };
  if (s.clear) return { [key]: '' };
  return {};
}

function SecretField({ id, label, placeholder, secret, onChange, help }: {
  id: string; label: string; placeholder: string; secret: Secret;
  onChange: (s: Secret) => void; help?: string;
}) {
  const stored = secret.configured && !secret.clear;
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <div className="flex gap-2">
        <Input id={id} type="password" autoComplete="off" value={secret.value}
               onChange={(e) => onChange({ ...secret, value: e.target.value, clear: false })}
               placeholder={stored ? 'Stored (hidden). Type to replace' : placeholder} />
        {stored ? (
          <Button type="button" variant="outline" onClick={() => onChange({ ...secret, value: '', clear: true })}>
            Remove
          </Button>
        ) : null}
      </div>
      {secret.clear ? <p className="text-xs text-muted-foreground">Will be removed when you save.</p> : null}
      {help ? <p className="text-xs text-muted-foreground">{help}</p> : null}
    </div>
  );
}

export function NotificationsCard({ orgId }: { orgId: number | null }) {
  const { toast } = useToast();
  const [loaded, setLoaded] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [chatIds, setChatIds] = useState('');
  const [slackEnabled, setSlackEnabled] = useState(false);
  const [slack, setSlack] = useState<Secret>(emptySecret);
  const [emailEnabled, setEmailEnabled] = useState(false);
  const [emails, setEmails] = useState('');
  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState<Secret>(emptySecret);
  const [webhookSecret, setWebhookSecret] = useState<Secret>(emptySecret);
  const [notifyFindings, setNotifyFindings] = useState(true);
  const [notifyRuns, setNotifyRuns] = useState(true);
  const [notifyInput, setNotifyInput] = useState(true);
  const [minSeverity, setMinSeverity] = useState('high');
  const [bridgeEnabled, setBridgeEnabled] = useState(false);
  const [bridgeChats, setBridgeChats] = useState('');
  const [bridgeUsers, setBridgeUsers] = useState('');
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);

  const apply = (data: Record<string, any>) => {
    setEnabled(Boolean(data.telegram_enabled));
    setChatIds((data.telegram_chat_ids || []).join(', '));
    setSlackEnabled(Boolean(data.slack_enabled));
    setSlack({ ...emptySecret, configured: Boolean(data.slack_configured) });
    setEmailEnabled(Boolean(data.email_enabled));
    setEmails((data.email_addresses || []).join(', '));
    setWebhookEnabled(Boolean(data.webhook_enabled));
    setWebhookUrl({ ...emptySecret, configured: Boolean(data.webhook_configured) });
    setWebhookSecret({ ...emptySecret, configured: Boolean(data.webhook_secret_configured) });
    setNotifyFindings(data.notify_findings ?? true);
    setNotifyRuns(data.notify_run_finished ?? true);
    setNotifyInput(data.notify_needs_input ?? true);
    setMinSeverity(data.min_severity || 'high');
    setBridgeEnabled(Boolean(data.bridge_enabled));
    setBridgeChats((data.bridge_chats || []).join(', '));
    setBridgeUsers((data.bridge_users || [])
      .map((u: { chat_user: string; email: string }) => `${u.chat_user} ${u.email}`).join('\n'));
  };

  useEffect(() => {
    if (!orgId) return;
    setLoaded(false);
    api.getProjectSettings(orgId, 'notifications')
      .then(apply)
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
        slack_enabled: slackEnabled,
        ...secretPatch('slack_webhook_url', slack),
        email_enabled: emailEnabled,
        email_addresses: emails,
        webhook_enabled: webhookEnabled,
        ...secretPatch('webhook_url', webhookUrl),
        ...secretPatch('webhook_secret', webhookSecret),
        notify_findings: notifyFindings,
        notify_run_finished: notifyRuns,
        notify_needs_input: notifyInput,
        min_severity: minSeverity,
        bridge_enabled: bridgeEnabled,
        bridge_chats: bridgeChats,
        bridge_users: bridgeUsers,
      });
      apply(data);
      toast({ title: 'Saved', description: 'Notification settings updated' });
    } catch (error) {
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Failed to save notification settings'), variant: 'destructive' });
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
        ? { title: 'Some channels failed', description: failed.map(([id, why]) => `${id}: ${why}`).join('; '), variant: 'destructive' }
        : { title: 'Test sent', description: `Delivered to ${Object.keys(results).join(', ')}` });
    } catch (error) {
      toast({ title: 'Test failed', description: getApiErrorMessage(error, 'Could not send a test message'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bell className="h-5 w-5" />
          Notifications
        </CardTitle>
        <CardDescription>
          Send a short summary to Telegram, Slack, email or your own webhook when an agent run ends,
          the agent files a finding, or an agent is waiting on you. Messages contain the title,
          severity and asset only, never evidence. Webhook and Slack URLs are stored encrypted and
          are never shown again. Admins only.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {!loaded ? (
          <div className="flex items-center gap-2 text-muted-foreground text-sm py-4">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading settings…
          </div>
        ) : (
          <>
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Telegram</p>
                  <p className="text-sm text-muted-foreground">Requires TELEGRAM_BOT_TOKEN on the server.</p>
                </div>
                <Switch checked={enabled} onCheckedChange={setEnabled} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="tg-chats">Chat IDs</Label>
                <Input id="tg-chats" value={chatIds} onChange={(e) => setChatIds(e.target.value)}
                       placeholder="-1001234567890, @your_channel" />
                <p className="text-xs text-muted-foreground">
                  Add the bot to a group or channel, send it a message, then use that chat&apos;s numeric ID
                  (groups start with -100). Up to 10, comma separated.
                </p>
              </div>
            </section>

            <section className="space-y-3 pt-4 border-t">
              <div className="flex items-center justify-between">
                <p className="font-medium">Slack</p>
                <Switch checked={slackEnabled} onCheckedChange={setSlackEnabled} />
              </div>
              <SecretField id="slack-hook" label="Incoming webhook URL" secret={slack} onChange={setSlack}
                           placeholder="https://hooks.slack.com/services/..." />
            </section>

            <section className="space-y-3 pt-4 border-t">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Email</p>
                  <p className="text-sm text-muted-foreground">Requires SMTP_HOST on the server.</p>
                </div>
                <Switch checked={emailEnabled} onCheckedChange={setEmailEnabled} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="email-to">Recipients</Label>
                <Input id="email-to" value={emails} onChange={(e) => setEmails(e.target.value)}
                       placeholder="security@example.com, oncall@example.com" />
                <p className="text-xs text-muted-foreground">Up to 10, comma separated.</p>
              </div>
            </section>

            <section className="space-y-3 pt-4 border-t">
              <div className="flex items-center justify-between">
                <p className="font-medium">Webhook</p>
                <Switch checked={webhookEnabled} onCheckedChange={setWebhookEnabled} />
              </div>
              <SecretField id="webhook-url" label="URL (https, public address)" secret={webhookUrl}
                           onChange={setWebhookUrl} placeholder="https://hooks.example.com/judah" />
              <SecretField id="webhook-secret" label="Signing secret (optional)" secret={webhookSecret}
                           onChange={setWebhookSecret} placeholder="16 characters or more"
                           help="Each POST carries X-Judah-Signature: sha256=HMAC of the body with this secret." />
            </section>

            <section className="space-y-3 pt-4 border-t">
              <div className="flex items-center justify-between">
                <p className="font-medium">New findings</p>
                <Switch checked={notifyFindings} onCheckedChange={setNotifyFindings} />
              </div>
              <div className="space-y-2">
                <Label>Minimum finding severity</Label>
                <Select value={minSeverity} onValueChange={setMinSeverity}>
                  <SelectTrigger className="w-48"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-center justify-between">
                <p className="font-medium">Agent run finished</p>
                <Switch checked={notifyRuns} onCheckedChange={setNotifyRuns} />
              </div>
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Agent needs input</p>
                  <p className="text-sm text-muted-foreground">
                    A question, a live-browser handoff (CAPTCHA, one-time code) or an approval is waiting.
                  </p>
                </div>
                <Switch checked={notifyInput} onCheckedChange={setNotifyInput} />
              </div>
            </section>

            <section className="space-y-3 pt-4 border-t">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-medium">Chat bridge (two-way)</p>
                  <p className="text-sm text-muted-foreground">
                    Linked people can check David runs, answer its questions, decide approvals, and pause or
                    stop runs from these chats. Replies never include evidence or tool arguments. Needs
                    TELEGRAM_WEBHOOK_SECRET and/or SLACK_SIGNING_SECRET on the server.
                  </p>
                </div>
                <Switch checked={bridgeEnabled} onCheckedChange={setBridgeEnabled} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="bridge-chats">Chats</Label>
                <Input id="bridge-chats" value={bridgeChats} onChange={(e) => setBridgeChats(e.target.value)}
                       placeholder="telegram:-1001234567890, slack:C0123456789" />
                <p className="text-xs text-muted-foreground">
                  Message the bot from a chat that isn&apos;t listed and it replies with the ID to add here.
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="bridge-users">Linked people</Label>
                <textarea id="bridge-users" value={bridgeUsers} onChange={(e) => setBridgeUsers(e.target.value)}
                          rows={3} placeholder={'telegram:123456789 analyst@example.com\nslack:U0123ABCD admin@example.com'}
                          className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm font-mono" />
                <p className="text-xs text-muted-foreground">
                  One per line: chat account, then the Judah user it acts as. Viewers can only read;
                  analysts act on their own runs; admins on every run.
                </p>
              </div>
            </section>

            <div className="flex gap-2 pt-4 border-t">
              <Button onClick={save} disabled={busy !== null || !orgId}>
                {busy === 'save' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : null}
                Save Notification Settings
              </Button>
              <Button variant="outline" onClick={sendTest} disabled={busy !== null || !orgId}>
                {busy === 'test' ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Send className="h-4 w-4 mr-2" />}
                Send test message
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
