'use client';

import { useEffect, useState } from 'react';
import { Bot, Loader2 } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { api, getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

export function ApprovalReviewerCard({ orgId }: { orgId: number | null }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [loaded, setLoaded] = useState(false);
  const [aiReviewer, setAiReviewer] = useState(false);
  const [tools, setTools] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!orgId) return;
    setLoaded(false);
    api.getProjectSettings(orgId, 'agent')
      .then((data) => {
        setAiReviewer(data.tool_confirmation_reviewer === 'ai');
        setTools((data.ai_reviewer_tools || []).join(', '));
      })
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [orgId]);

  const save = async () => {
    if (!orgId) return;
    setSaving(true);
    try {
      await api.updateProjectSettingsModule(orgId, 'agent', {
        tool_confirmation_reviewer: aiReviewer ? 'ai' : 'human',
        ai_reviewer_tools: tools.split(/[\s,]+/).filter(Boolean),
      });
      toast({ title: t('common.saved'), description: t('approvalReviewerCard.approvalReviewerUpdated') });
    } catch (error) {
      toast({ title: t('common.error'), description: getApiErrorMessage(error, t('errors.failedToSave')), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Bot className="h-5 w-5" /> {t('approvalReviewerCard.aiApprovalReviewer')}</CardTitle>
        <CardDescription>
          {t('approvalReviewerCard.letASmallModelApprove')}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!loaded ? (
          <div className="flex items-center gap-2 text-muted-foreground text-sm"><Loader2 className="h-4 w-4 animate-spin" /> {t('common.loading')}</div>
        ) : (
          <>
            <div className="flex items-center justify-between">
              <p className="font-medium">{t('approvalReviewerCard.useTheAiReviewer')}</p>
              <Switch checked={aiReviewer} onCheckedChange={setAiReviewer} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="ai-tools">{t('approvalReviewerCard.toolsItMayApproveOptional')}</Label>
              <Input id="ai-tools" value={tools} onChange={(e) => setTools(e.target.value)}
                     placeholder={t('approvalReviewerCard.defaultNucleiNaabuNmapFfuf')} />
            </div>
            <Button onClick={save} disabled={saving || !orgId}>
              {saving && <Loader2 className="h-4 w-4 mr-2 animate-spin" />} {t('approvalReviewerCard.saveReviewerSettings')}
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  );
}
