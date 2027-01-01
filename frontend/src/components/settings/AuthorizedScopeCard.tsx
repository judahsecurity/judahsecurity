'use client';

import { useEffect, useState } from 'react';
import { Loader2, ShieldCheck } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { api, getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';

const toList = (text: string) => text.split(/[\s,;]+/).filter(Boolean);

export function AuthorizedScopeCard({ orgId }: { orgId: number | null }) {
  const { toast } = useToast();
  const [loadedOrg, setLoadedOrg] = useState<number | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [scopeIn, setScopeIn] = useState('');
  const [scopeOut, setScopeOut] = useState('');
  const [hasDocument, setHasDocument] = useState(false);
  const [accepted, setAccepted] = useState('');
  const [saving, setSaving] = useState(false);

  const show = (data: any) => {
    setEnabled(Boolean(data.enabled));
    setScopeIn((data.scope_in || []).join('\n'));
    setScopeOut((data.scope_out || []).join('\n'));
    setHasDocument(Boolean(data.document_text));
    setAccepted(
      data.accepted_by && data.accepted_at
        ? `Last confirmed by ${data.accepted_by} on ${new Date(`${data.accepted_at}Z`).toLocaleDateString()}`
        : ''
    );
  };

  useEffect(() => {
    if (!orgId) return;
    let current = true;
    setLoadedOrg(null);
    setLoadError(null);
    api.getRulesOfEngagement(orgId)
      .then((data) => {
        if (!current) return;
        show(data);
        setLoadedOrg(orgId);
      })
      .catch((error) => {
        if (current) setLoadError(getApiErrorMessage(error, 'Could not load the authorized scope'));
      });
    return () => {
      current = false;
    };
  }, [orgId]);

  // An empty list means "no limit" to the scanner, so never save one as a limit.
  const emptyScope = enabled && toList(scopeIn).length === 0;

  const save = async () => {
    if (!orgId) return;
    setSaving(true);
    try {
      const data = await api.updateRulesOfEngagement(orgId, {
        enabled,
        scope_in: toList(scopeIn),
        scope_out: toList(scopeOut),
        ...(hasDocument
          ? {}
          : {
              document_name: 'Authorized scope',
              document_text: 'Scope confirmed by an administrator in Settings.',
            }),
      });
      show(data);
      toast({ title: 'Saved', description: 'Authorized scope updated' });
    } catch (error) {
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Failed to save'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><ShieldCheck className="h-5 w-5" /> Authorized scope</CardTitle>
        <CardDescription>
          Optional. Off, this customer can scan any asset they acknowledge owning. On, scans are limited to the
          list below. Admins can change this.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!orgId ? (
          <p className="text-sm text-muted-foreground">Select an organization.</p>
        ) : loadError ? (
          <p className="text-sm text-destructive">{loadError}</p>
        ) : loadedOrg !== orgId ? (
          <div className="flex items-center gap-2 text-muted-foreground text-sm"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>
        ) : (
          <>
            <div className="flex items-center justify-between">
              <Label htmlFor="scope-enabled" className="font-medium">Only scan the authorized scope</Label>
              <Switch id="scope-enabled" checked={enabled} onCheckedChange={setEnabled} />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="scope-in">Allowed (one per line)</Label>
                <Textarea id="scope-in" rows={6} className="font-mono text-sm" value={scopeIn}
                          onChange={(e) => setScopeIn(e.target.value)} placeholder={'example.com\n203.0.113.0/24'} />
                <p className="text-xs text-muted-foreground">A domain includes its subdomains.</p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="scope-out">Never scan (one per line)</Label>
                <Textarea id="scope-out" rows={6} className="font-mono text-sm" value={scopeOut}
                          onChange={(e) => setScopeOut(e.target.value)} placeholder="payments.example.com" />
                <p className="text-xs text-muted-foreground">Overrides the allowed list.</p>
              </div>
            </div>
            {emptyScope && (
              <p className="text-sm text-destructive">Add at least one allowed domain or IP before turning this on.</p>
            )}
            {accepted && <p className="text-xs text-muted-foreground">{accepted}</p>}
            <Button onClick={save} disabled={saving || emptyScope}>
              {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />} Save Authorized Scope
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  );
}
