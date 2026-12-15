'use client';

import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ChevronDown, Loader2, Pause, Play, RefreshCw } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '@/components/ui/table';
import { api, getApiErrorMessage, type BackendLogItem } from '@/lib/api';
import { appendLines, lastSeq, lineKey, prependLines } from '@/lib/log-lines.mjs';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/store/auth';
import { useI18n } from '@/i18n';

const PAGE = 200;
const LIVE_MAX = 2000;
const HISTORY_MAX = 5000;
const LEVELS = ['all', 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'];
const RECONNECT_MS = [1000, 2000, 5000, 10000];

type Meta = Awaited<ReturnType<typeof api.getAdminLogsMeta>>;
type LiveState = 'off' | 'connecting' | 'live' | 'retrying';

const levelVariant = (level: string) =>
  level === 'ERROR' || level === 'CRITICAL' ? 'destructive' : level === 'WARNING' ? 'default' : level === 'DEBUG' ? 'outline' : 'secondary';

export default function BackendLogsPage() {
  const { t } = useI18n();
  const { toast } = useToast();
  const { user } = useAuth();
  const isSuperuser = Boolean(user?.is_superuser);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [lines, setLines] = useState<BackendLogItem[]>([]);
  const [level, setLevel] = useState('all');
  const [logger, setLogger] = useState('all');
  const [query, setQuery] = useState('');
  const [appliedQuery, setAppliedQuery] = useState('');
  const [history, setHistory] = useState<'memory' | 'db'>('memory');
  const [loading, setLoading] = useState(false);
  const [hasOlder, setHasOlder] = useState(false);
  const [follow, setFollow] = useState(true);
  const [live, setLive] = useState<LiveState>('off');
  const [expanded, setExpanded] = useState<string | null>(null);
  // Resume point for the live tail: highest ring seq seen (Last-Event-ID).
  const cursor = useRef(0);

  const filters = useCallback(() => ({
    level: level === 'all' ? undefined : level,
    logger: logger === 'all' ? undefined : logger,
    q: appliedQuery.trim() || undefined,
  }), [level, logger, appliedQuery]);

  useEffect(() => {
    if (!isSuperuser) return;
    api.getAdminLogsMeta().then(setMeta).catch((error) => {
      toast({ title: t('logs.couldNotLoad'), description: getApiErrorMessage(error, t('logs.superuserOnly')), variant: 'destructive' });
    });
  }, [isSuperuser, toast, t]);

  const load = useCallback(async () => {
    if (!meta?.enabled) return;
    setLoading(true);
    try {
      const data = await api.getAdminLogs({ ...filters(), source: history, limit: PAGE });
      setLines(data.items);
      setHasOlder(history === 'db' && data.items.length >= PAGE);
      cursor.current = history === 'memory' ? (data.latest_seq ?? lastSeq(data.items, 0)) : 0;
      setExpanded(null);
    } catch (error) {
      toast({ title: t('logs.couldNotLoad'), description: getApiErrorMessage(error, t('logs.superuserOnly')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [meta?.enabled, filters, history, toast, t]);

  useEffect(() => { load(); }, [load]);

  const loadOlder = async () => {
    const oldest = lines.find((line) => line.id !== undefined);
    if (!oldest?.id) return;
    setLoading(true);
    try {
      const data = await api.getAdminLogs({ ...filters(), source: 'db', limit: PAGE, before_id: oldest.id });
      setLines((prev) => prependLines(prev, data.items, HISTORY_MAX));
      setHasOlder(data.items.length >= PAGE);
    } catch (error) {
      toast({ title: t('logs.couldNotLoad'), description: getApiErrorMessage(error, t('logs.superuserOnly')), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  };

  // Live tail (in-memory history only): reconnects with Last-Event-ID and
  // drops lines it already shows, so a replay never duplicates a line.
  const liveOn = follow && history === 'memory' && Boolean(meta?.enabled) && !loading;
  useEffect(() => {
    if (!liveOn) {
      setLive('off');
      return undefined;
    }
    const controller = new AbortController();
    let attempt = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const connect = async () => {
      setLive(attempt ? 'retrying' : 'connecting');
      try {
        await api.streamAdminLogs(filters(), (items) => {
          attempt = 0;
          setLive('live');
          setLines((prev) => appendLines(prev, items, LIVE_MAX));
        }, controller.signal, {
          lastEventId: cursor.current,
          onEventId: (id) => { cursor.current = Math.max(cursor.current, id); },
          onReady: (ready) => {
            setLive('live');
            // The backend restarted: sequence numbers began again, so earlier
            // lines no longer share an identity with what will arrive.
            if (ready.reset) {
              cursor.current = ready.seq;
              setLines([]);
            }
          },
        });
      } catch {
        if (controller.signal.aborted) return;
      }
      if (controller.signal.aborted) return;
      // The server ends a stream after a while, or the connection dropped.
      setLive('retrying');
      timer = setTimeout(connect, RECONNECT_MS[Math.min(attempt, RECONNECT_MS.length - 1)]);
      attempt += 1;
    };
    connect();
    return () => {
      controller.abort();
      if (timer) clearTimeout(timer);
    };
  }, [liveOn, filters]);

  if (user && !isSuperuser) {
    return (
      <MainLayout>
        <Header title={t('nav.backendLogs')} subtitle={t('logs.subtitle')} />
        <div className="p-6 text-sm text-muted-foreground">{t('logs.superuserOnly')}</div>
      </MainLayout>
    );
  }

  const liveLabel = live === 'live' ? t('logs.liveOn') : live === 'off' ? t('logs.liveOff') : t('logs.liveConnecting');

  return (
    <MainLayout>
      <Header title={t('nav.backendLogs')} subtitle={t('logs.subtitle')} />
      <div className="p-6 space-y-4">
        {meta && !meta.enabled && (
          <Card><CardContent className="p-6 text-sm text-muted-foreground">{t('logs.disabled')}</CardContent></Card>
        )}
        {meta?.enabled && (
          <>
            <div className="flex flex-wrap gap-2 items-center">
              <Select value={history} onValueChange={(v) => setHistory(v as 'memory' | 'db')}>
                <SelectTrigger className="w-44" aria-label={t('logs.history')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="memory">{t('logs.historyMemory')}</SelectItem>
                  {meta.persist && <SelectItem value="db">{t('logs.historyDb')}</SelectItem>}
                </SelectContent>
              </Select>
              <Select value={level} onValueChange={setLevel}>
                <SelectTrigger className="w-36" aria-label={t('logs.level')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {LEVELS.map((l) => <SelectItem key={l} value={l}>{l === 'all' ? t('logs.allLevels') : l}</SelectItem>)}
                </SelectContent>
              </Select>
              <Select value={logger} onValueChange={setLogger}>
                <SelectTrigger className="w-56" aria-label={t('logs.source')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t('logs.allSources')}</SelectItem>
                  {meta.loggers.map((name) => <SelectItem key={name} value={name}>{name}</SelectItem>)}
                </SelectContent>
              </Select>
              <Input className="w-56" placeholder={t('logs.searchPlaceholder')} value={query}
                     onChange={(e) => setQuery(e.target.value)}
                     onKeyDown={(e) => { if (e.key === 'Enter') setAppliedQuery(query); }} />
              <Button variant="outline" onClick={() => { setAppliedQuery(query); load(); }} disabled={loading}>
                {loading ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-2" />}
                {t('common.refresh')}
              </Button>
              {history === 'memory' && (
                <Button variant="outline" onClick={() => setFollow((v) => !v)}>
                  {follow ? <Pause className="h-4 w-4 mr-2" /> : <Play className="h-4 w-4 mr-2" />}
                  {follow ? t('logs.pauseLive') : t('logs.resumeLive')}
                </Button>
              )}
              <span className="text-sm text-muted-foreground ml-auto flex items-center gap-2">
                {history === 'memory' && (
                  <Badge variant={live === 'live' ? 'secondary' : 'outline'}>{liveLabel}</Badge>
                )}
                {t('logs.count', { count: lines.length })}
                {meta.dropped > 0 && <span>{t('logs.dropped', { count: meta.dropped })}</span>}
              </span>
            </div>
            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('common.timeUtc')}</TableHead>
                      <TableHead>{t('logs.level')}</TableHead>
                      <TableHead>{t('logs.source')}</TableHead>
                      <TableHead>{t('logs.message')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {history === 'db' && hasOlder && (
                      <TableRow>
                        <TableCell colSpan={4} className="text-center">
                          <Button variant="ghost" size="sm" onClick={loadOlder} disabled={loading}>
                            <ChevronDown className="h-4 w-4 mr-1" /> {t('logs.loadOlder')}
                          </Button>
                        </TableCell>
                      </TableRow>
                    )}
                    {lines.map((line) => {
                      const key = lineKey(line);
                      return (
                        <Fragment key={key}>
                          <TableRow className={line.exc || line.where ? 'cursor-pointer' : undefined}
                                    onClick={() => setExpanded(expanded === key ? null : key)}>
                            <TableCell className="whitespace-nowrap font-mono text-xs">{line.ts.replace('T', ' ').slice(0, 23)}</TableCell>
                            <TableCell><Badge variant={levelVariant(line.level)}>{line.level}</Badge></TableCell>
                            <TableCell className="font-mono text-xs max-w-[14rem] truncate" title={line.logger}>{line.logger}</TableCell>
                            <TableCell className="font-mono text-xs whitespace-pre-wrap break-all">{line.message}</TableCell>
                          </TableRow>
                          {expanded === key && (line.exc || line.where) && (
                            <TableRow>
                              <TableCell colSpan={4}>
                                {line.where && <p className="text-xs text-muted-foreground font-mono">{line.where}</p>}
                                {line.exc && (
                                  <pre className="text-xs whitespace-pre-wrap break-all bg-muted/40 rounded p-2 mt-1">{line.exc}</pre>
                                )}
                              </TableCell>
                            </TableRow>
                          )}
                        </Fragment>
                      );
                    })}
                    {!lines.length && !loading && (
                      <TableRow><TableCell colSpan={4} className="text-center text-muted-foreground py-8">{t('logs.empty')}</TableCell></TableRow>
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </MainLayout>
  );
}
