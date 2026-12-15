'use client';

import { useCallback, useEffect, useState } from 'react';
import { GraduationCap, Loader2, RefreshCw } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { api, getApiErrorMessage, type AgentLessonUsageSummary } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

/**
 * Lesson usage (P13a E42): how often lessons were shown to the commander and
 * specialists, per mode (shadow = logged only, inject = in the prompt), and how
 * often a negative lesson's finding class was reported again in the same run.
 */
export function LessonUsageCard() {
  const { t } = useI18n();
  const { toast } = useToast();
  const [data, setData] = useState<AgentLessonUsageSummary | null>(null);
  const [sessionId, setSessionId] = useState('');
  const [loading, setLoading] = useState(false);

  const load = useCallback(async (sid = '') => {
    setLoading(true);
    try {
      setData(await api.getAgentLessonUsage(sid.trim() || undefined));
    } catch (error) {
      toast({ title: t('lessonUsageCard.couldNotLoadLessonUsage'), description: getApiErrorMessage(error, t('errors.failed')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { load(''); }, [load]);

  const modes = Object.entries(data?.modes || {});

  return (
    <Card>
      <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><GraduationCap className="h-4 w-4" /> {t('common.lessonUsage')}</CardTitle>
        <div className="flex items-center gap-2">
          {data && <Badge variant="outline">mode: {data.current_mode}</Badge>}
          {data && <Badge variant={data.specialists_enabled ? 'secondary' : 'outline'}>{(data.specialists_enabled ? t('lessonUsageCard.specialistsOn') : t('lessonUsageCard.specialistsOff'))}</Badge>}
          <Input className="h-8 w-48" placeholder={t('lessonUsageCard.sessionIdOptional')} value={sessionId}
            onChange={(e) => setSessionId(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && load(sessionId)} />
          <Button variant="outline" size="sm" onClick={() => load(sessionId)} disabled={loading} aria-label={t('lessonUsageCard.refreshLessonUsage')}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('common.mode')}</TableHead><TableHead className="text-right">{t('common.shown')}</TableHead>
              <TableHead className="text-right">{t('common.runs')}</TableHead><TableHead className="text-right">{t('common.negative')}</TableHead>
              <TableHead className="text-right">{t('common.caution')}</TableHead><TableHead className="text-right">{t('common.positive')}</TableHead>
              <TableHead className="text-right">{t('common.toSpecialists')}</TableHead>
              <TableHead className="text-right" title={t('lessonUsageCard.findingsOfANegativeLesson')}>{t('common.negativeReReports')}</TableHead>
              <TableHead className="text-right">{t('lessonUsageCard.reReportsRun')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {modes.map(([mode, m]) => (
              <TableRow key={mode}>
                <TableCell className="font-mono text-xs">{mode}</TableCell>
                <TableCell className="text-right">{m.rows}</TableCell>
                <TableCell className="text-right">{m.sessions}</TableCell>
                <TableCell className="text-right">{m.negative}</TableCell>
                <TableCell className="text-right">{m.caution}</TableCell>
                <TableCell className="text-right">{m.positive}</TableCell>
                <TableCell className="text-right">{m.specialist_rows}</TableCell>
                <TableCell className="text-right">{m.negative_rereports}</TableCell>
                <TableCell className="text-right">{m.sessions ? (m.negative_rereports / m.sessions).toFixed(2) : '—'}</TableCell>
              </TableRow>
            ))}
            {data && modes.length === 0 && (
              <TableRow><TableCell colSpan={9} className="text-muted-foreground">{t('lessonUsageCard.noLessonsHaveBeenShown')}</TableCell></TableRow>
            )}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

export default LessonUsageCard;
