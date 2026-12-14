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

/**
 * Lesson usage (P13a E42): how often lessons were shown to the commander and
 * specialists, per mode (shadow = logged only, inject = in the prompt), and how
 * often a negative lesson's finding class was reported again in the same run.
 */
export function LessonUsageCard() {
  const { toast } = useToast();
  const [data, setData] = useState<AgentLessonUsageSummary | null>(null);
  const [sessionId, setSessionId] = useState('');
  const [loading, setLoading] = useState(false);

  const load = useCallback(async (sid = '') => {
    setLoading(true);
    try {
      setData(await api.getAgentLessonUsage(sid.trim() || undefined));
    } catch (error) {
      toast({ title: 'Could not load lesson usage', description: getApiErrorMessage(error, 'Failed'), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { load(''); }, [load]);

  const modes = Object.entries(data?.modes || {});

  return (
    <Card>
      <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><GraduationCap className="h-4 w-4" /> Lesson usage</CardTitle>
        <div className="flex items-center gap-2">
          {data && <Badge variant="outline">mode: {data.current_mode}</Badge>}
          {data && <Badge variant={data.specialists_enabled ? 'secondary' : 'outline'}>specialists {data.specialists_enabled ? 'on' : 'off'}</Badge>}
          <Input className="h-8 w-48" placeholder="Session id (optional)" value={sessionId}
            onChange={(e) => setSessionId(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && load(sessionId)} />
          <Button variant="outline" size="sm" onClick={() => load(sessionId)} disabled={loading} aria-label="Refresh lesson usage">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Mode</TableHead><TableHead className="text-right">Shown</TableHead>
              <TableHead className="text-right">Runs</TableHead><TableHead className="text-right">Negative</TableHead>
              <TableHead className="text-right">Caution</TableHead><TableHead className="text-right">Positive</TableHead>
              <TableHead className="text-right">To specialists</TableHead>
              <TableHead className="text-right" title="Findings of a negative lesson's class and host reported again in the same run">Negative re-reports</TableHead>
              <TableHead className="text-right">Re-reports / run</TableHead>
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
              <TableRow><TableCell colSpan={9} className="text-muted-foreground">No lessons have been shown yet.</TableCell></TableRow>
            )}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

export default LessonUsageCard;
