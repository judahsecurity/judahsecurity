'use client';

import { useCallback, useEffect, useState } from 'react';
import { Loader2, Radio } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { api, getApiErrorMessage, type AgentIntegrationSettings } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';

/**
 * f6 (T47, P41): the organization's pinned OOB (Interactsh) server and token,
 * an optional fixed SSRF verification URL, and enrichment of agent-inserted
 * assets. Admin only; saved changes are audited.
 */
export function OobIntegrationCard() {
  const t = useT();
  const { toast } = useToast();
  const [settings, setSettings] = useState<AgentIntegrationSettings | null>(null);
  const [server, setServer] = useState('');
  const [token, setToken] = useState('');
  const [ssrfUrl, setSsrfUrl] = useState('');
  const [enrich, setEnrich] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const apply = (value: AgentIntegrationSettings) => {
    setSettings(value);
    setServer(value.oob_server);
    setToken(value.oob_token);
    setSsrfUrl(value.ssrf_verification_url);
    setEnrich(value.asset_enrichment === 'on');
  };

  const load = useCallback(async () => {
    try {
      apply(await api.getAgentIntegrationSettings());
    } catch (err) {
      toast({ title: t('oobSettings.loadFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    }
  }, [toast, t]);

  useEffect(() => { void load(); }, [load]);

  const save = async () => {
    setSaving(true);
    try {
      apply(await api.updateAgentIntegrationSettings({
        oob_server: server.trim(), oob_token: token, ssrf_verification_url: ssrfUrl.trim(),
        asset_enrichment: enrich ? 'on' : 'off',
      }));
      toast({ title: t('common.saved') });
    } catch (err) {
      toast({ title: t('oobSettings.saveFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const test = async () => {
    setTesting(true);
    try {
      const result = await api.testOobServer();
      toast({
        title: result.ok ? t('oobSettings.testOk', { server: result.server }) : t('oobSettings.testFailed'),
        description: result.ok
          ? t('oobSettings.testDetail', { domain: result.payload_domain || '', count: result.interactions ?? 0 })
          : result.error,
        variant: result.ok ? undefined : 'destructive',
      });
    } catch (err) {
      toast({ title: t('oobSettings.testFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Radio className="h-5 w-5" /> {t('oobSettings.title')}</CardTitle>
        <CardDescription>{t('oobSettings.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {!settings ? (
          <div className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> {t('common.loading')}</div>
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="space-y-1"><Label>{t('oobSettings.server')}</Label>
                <Input value={server} onChange={(e) => setServer(e.target.value)} placeholder="oast.example.com" /></div>
              <div className="space-y-1"><Label>{t('oobSettings.token')}</Label>
                <Input type="password" value={token} onChange={(e) => setToken(e.target.value)} /></div>
            </div>
            <p className="text-xs text-muted-foreground">
              {settings.oob_pinned ? t('oobSettings.pinnedNote', { server: settings.oob_server }) : t('oobSettings.unpinnedNote')}
            </p>
            <div className="space-y-1"><Label>{t('oobSettings.ssrfUrl')}</Label>
              <Input value={ssrfUrl} onChange={(e) => setSsrfUrl(e.target.value)} placeholder="https://ssrf-check.example.com/hit" />
              <p className="text-xs text-muted-foreground">{t('oobSettings.ssrfHint')}</p></div>
            <div className="flex items-center gap-2">
              <Switch checked={enrich} onCheckedChange={setEnrich} />
              <Label>{t('oobSettings.enrichment')}</Label>
            </div>
            {!settings.asset_enrichment_available && (
              <p className="text-xs text-amber-600">{t('oobSettings.enrichmentUnavailable')}</p>
            )}
            <div className="flex gap-2">
              <Button onClick={() => void save()} disabled={saving}>
                {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{t('common.save')}
              </Button>
              <Button variant="outline" onClick={() => void test()} disabled={testing}>
                {testing && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}{t('oobSettings.test')}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
