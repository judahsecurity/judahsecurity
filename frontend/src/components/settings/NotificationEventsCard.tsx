'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { Bell, Loader2, Plug, Radio } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import { api, getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';

/** Organization-wide event switches (notifications settings module). They gate
 *  every notification channel and the Telegram notifications above. */
const EVENTS: { key: string; title: string; description: string }[] = [
  { key: 'notify_findings', title: 'New findings', description: 'A finding is filed by the agent (each channel applies its own minimum severity).' },
  { key: 'notify_run_finished', title: 'Run finished or failed', description: 'An agent run completes, is stopped, times out or fails.' },
  { key: 'notify_approvals', title: 'Approval needed', description: 'The agent is waiting for a person to allow or deny an action.' },
  { key: 'notify_retests', title: 'Retest verdicts', description: 'A retest records reproduced, fixed or inconclusive for a finding.' },
];

export function NotificationEventsCard({ orgId }: { orgId: number | null }) {
  const { toast } = useToast();
  const [values, setValues] = useState<Record<string, boolean>>({});
  const [loaded, setLoaded] = useState(false);
  const [saving, setSaving] = useState<string | null>(null);

  useEffect(() => {
    if (!orgId) return;
    setLoaded(false);
    api.getProjectSettings(orgId, 'notifications')
      .then((data) => {
        const next: Record<string, boolean> = {};
        EVENTS.forEach(({ key }) => { next[key] = data[key] ?? true; });
        setValues(next);
      })
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [orgId]);

  const toggle = async (key: string, checked: boolean) => {
    if (!orgId) return;
    const previous = values[key];
    setValues((v) => ({ ...v, [key]: checked }));
    setSaving(key);
    try {
      await api.updateProjectSettingsModule(orgId, 'notifications', { [key]: checked });
    } catch (error) {
      setValues((v) => ({ ...v, [key]: previous }));
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Failed to save notification setting'), variant: 'destructive' });
    } finally {
      setSaving(null);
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
          Which events notify anyone at all. Destinations (Slack, Teams, Discord, webhook, e-mail,
          Telegram), per-channel filters and the delivery log are on the Notifications page. Admins only.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!loaded ? (
          <div className="flex items-center gap-2 text-muted-foreground text-sm py-4">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading settings…
          </div>
        ) : EVENTS.map(({ key, title, description }) => (
          <div key={key} className="flex items-center justify-between">
            <div>
              <p className="font-medium">{title}</p>
              <p className="text-sm text-muted-foreground">{description}</p>
            </div>
            <Switch checked={values[key] ?? true} disabled={saving !== null || !orgId}
                    onCheckedChange={(checked) => toggle(key, checked)} />
          </div>
        ))}
        <div className="flex flex-wrap gap-2 pt-4 border-t">
          <Button asChild variant="outline">
            <Link href="/settings/notifications"><Radio className="h-4 w-4 mr-2" />Channels, chat bot and delivery log</Link>
          </Button>
          <Button asChild variant="outline">
            <Link href="/settings/mcp-servers"><Plug className="h-4 w-4 mr-2" />MCP servers</Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
