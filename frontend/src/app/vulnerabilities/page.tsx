'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ExternalLink, Search } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { api, getApiErrorMessage } from '@/lib/api';
import { cn } from '@/lib/utils';

type Worklist = Awaited<ReturnType<typeof api.getVulnerabilityWorklist>>;
type Finding = Worklist['items'][number];
type Queue = 'work' | 'exposure' | 'refuted' | 'closed' | 'all';

const queues: Record<Queue, { title: string; description: string }> = {
  work: { title: 'Work now', description: 'Active vulnerabilities, ordered by severity. Start here.' },
  exposure: { title: 'Exposure & info', description: 'Ports and informational observations to review separately.' },
  refuted: { title: 'Review refuted', description: 'Latest Judah validation refuted these open findings. Review before changing remediation status.' },
  closed: { title: 'Closed & accepted', description: 'Resolved, mitigated, accepted, and false positive findings.' },
  all: { title: 'All findings', description: 'The complete in-scope inventory.' },
};
const severities: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', exposure: 'Exposure' };
const severityColors: Record<string, string> = {
  critical: 'border-red-500/40 bg-red-500/10 text-red-400',
  high: 'border-orange-500/40 bg-orange-500/10 text-orange-400',
  medium: 'border-amber-500/40 bg-amber-500/10 text-amber-400',
  low: 'border-blue-500/40 bg-blue-500/10 text-blue-400',
  info: 'border-border bg-muted/40 text-muted-foreground',
  exposure: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-400',
};

function statusLabel(finding: Finding) {
  if (finding.queue === 'refuted') return 'Refuted · review';
  if (finding.status === 'resolved') return 'Resolved';
  if (finding.status === 'mitigated') return 'Mitigated';
  if (finding.status === 'accepted') return 'Accepted';
  if (finding.status === 'false_positive') return 'False positive';
  if (finding.proof_state === 'demonstrated') return 'Demonstrated';
  if (finding.status === 'in_progress') return 'In progress';
  return 'Detected';
}

function statusColor(finding: Finding) {
  if (finding.queue === 'refuted' || finding.status === 'false_positive') return 'border-slate-500/40 bg-slate-500/10 text-slate-400';
  if (finding.queue === 'closed') return 'border-green-500/40 bg-green-500/10 text-green-400';
  if (finding.proof_state === 'demonstrated') return 'border-red-500/40 bg-red-500/10 text-red-400';
  return 'border-amber-500/40 bg-amber-500/10 text-amber-400';
}

function ticketUrl(value: string | null) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? value : null;
  } catch { return null; }
}

export default function VulnerabilitiesPage() {
  const [queue, setQueue] = useState<Queue>('work');
  const [severity, setSeverity] = useState('all');
  const [origin, setOrigin] = useState('all');
  const [status, setStatus] = useState('all');
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [page, setPage] = useState(0);
  const [data, setData] = useState<Worklist | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const pageSize = 50;

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api.getVulnerabilityWorklist({ queue, severity: severity === 'all' ? undefined : severity,
      origin: origin === 'all' ? undefined : origin, status: status === 'all' ? undefined : status,
      search: debouncedSearch || undefined, skip: page * pageSize, limit: pageSize,
    }).then((result) => { if (active) setData(result); })
      .catch((err) => { if (active) setError(getApiErrorMessage(err)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [queue, severity, origin, status, debouncedSearch, page]);

  const chooseQueue = (value: Queue) => { setQueue(value); setStatus('all'); setSeverity('all'); setPage(0); };
  const counts = data?.counts;
  const order: Exclude<Queue, 'all'>[] = ['work', 'refuted', 'exposure', 'closed'];

  return <MainLayout>
    <Header title="Vulnerabilities" subtitle="An analyst queue for evidence and remediation" />
    <div className="space-y-5 p-6">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" role="group" aria-label="Finding queues">
        {order.map((item) => <button type="button" key={item} onClick={() => chooseQueue(item)} aria-pressed={queue === item}
          className={cn('rounded-lg border p-4 text-left transition-colors hover:border-primary/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            queue === item ? 'border-primary bg-primary/10' : 'border-border bg-card')}>
          <span className="block text-sm font-medium">{queues[item].title}</span>
          <span className="mt-2 block text-2xl font-semibold tabular-nums">{counts ? counts[item].toLocaleString() : '—'}</span>
          <span className="mt-1 block text-xs text-muted-foreground">{queues[item].description}</span>
        </button>)}
      </div>
      <div className="flex items-center justify-between gap-3"><p className="text-sm text-muted-foreground">{queues[queue].description}</p>
        <Button variant="link" size="sm" onClick={() => chooseQueue(queue === 'all' ? 'work' : 'all')}>{queue === 'all' ? 'Back to work now' : `All findings${counts ? ` (${Object.values(counts).reduce((sum, count) => sum + count, 0).toLocaleString()})` : ''}`}</Button></div>
      <Card><CardContent className="flex flex-wrap items-center gap-3 p-4">
        <div className="relative min-w-[220px] flex-1"><Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input aria-label="Search findings" placeholder="Search finding, CVE, or asset" value={search} onChange={(event) => { setSearch(event.target.value); setPage(0); }} className="pl-10" /></div>
        <Select value={severity} onValueChange={(value) => { setSeverity(value); if (value === 'exposure' || value === 'info') setQueue('exposure'); setPage(0); }}><SelectTrigger aria-label="Severity" className="w-[150px]"><SelectValue /></SelectTrigger><SelectContent>
          <SelectItem value="all">All severities</SelectItem>{Object.entries(severities).map(([value, label]) => <SelectItem key={value} value={value}>{label}</SelectItem>)}
        </SelectContent></Select>
        <Select value={origin} onValueChange={(value) => { setOrigin(value); setPage(0); }}><SelectTrigger aria-label="Origin" className="w-[170px]"><SelectValue /></SelectTrigger><SelectContent>
          <SelectItem value="all">All origins</SelectItem>{(data?.origins || []).map((value) => <SelectItem key={value} value={value}>{value}</SelectItem>)}
        </SelectContent></Select>
        <Select value={status} onValueChange={(value) => { setStatus(value); if (value === 'refuted') setQueue('refuted'); if (value === 'resolved' || value === 'accepted') setQueue('closed'); if ((value === 'detected' || value === 'demonstrated') && (queue === 'closed' || queue === 'refuted')) setQueue('work'); setPage(0); }}><SelectTrigger aria-label="Status" className="w-[170px]"><SelectValue /></SelectTrigger><SelectContent>
          <SelectItem value="all">All statuses</SelectItem><SelectItem value="detected">Detected</SelectItem><SelectItem value="demonstrated">Demonstrated</SelectItem>
          <SelectItem value="refuted">Refuted</SelectItem><SelectItem value="resolved">Resolved</SelectItem><SelectItem value="accepted">Accepted</SelectItem>
        </SelectContent></Select>
      </CardContent></Card>
      <Card><div className="overflow-x-auto"><Table>
        <TableHeader><TableRow><TableHead>Status</TableHead><TableHead>Severity</TableHead><TableHead className="min-w-[300px]">Finding</TableHead>
          <TableHead className="min-w-[220px]">Judah verification</TableHead><TableHead>Origin</TableHead><TableHead>Linked ticket</TableHead><TableHead>Last seen</TableHead></TableRow></TableHeader>
        <TableBody>{loading ? <TableRow><TableCell colSpan={7} className="py-12 text-center">Loading findings…</TableCell></TableRow> :
          error ? <TableRow><TableCell colSpan={7} className="py-12 text-center text-destructive">{error}</TableCell></TableRow> :
          !data?.items.length ? <TableRow><TableCell colSpan={7} className="py-12 text-center text-muted-foreground">No findings match this queue and its filters.</TableCell></TableRow> :
          data.items.map((finding) => <TableRow key={finding.id}>
            <TableCell><Badge variant="outline" className={statusColor(finding)}>{statusLabel(finding)}</Badge></TableCell>
            <TableCell><Badge variant="outline" className={cn('capitalize', finding.queue === 'closed' || finding.queue === 'refuted' ? severityColors.info : severityColors[finding.severity])}>{severities[finding.severity] || finding.severity}</Badge></TableCell>
            <TableCell><Link className="font-medium hover:underline" href={`/findings?id=${finding.id}`}>{finding.title}</Link><div className="text-xs text-muted-foreground">{finding.asset}</div></TableCell>
            <TableCell><span className="capitalize">{finding.proof_state.replaceAll('_', ' ')}</span><div className="max-w-[300px] text-xs text-muted-foreground" title={finding.proof_basis}>{finding.proof_basis}</div></TableCell>
            <TableCell className="text-sm">{finding.origin || 'Unknown'}</TableCell>
            <TableCell>{finding.tickets.length ? finding.tickets.map((ticket) => { const url = ticketUrl(ticket.url); return <div key={`${ticket.system}-${ticket.key}`} className="whitespace-nowrap text-sm">
              {url ? <a href={url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">{ticket.system} {ticket.key}<ExternalLink className="h-3 w-3" /></a> : <span>{ticket.system} {ticket.key}</span>}
              {ticket.status && <span className="ml-1 text-xs text-muted-foreground">· {ticket.status}</span>}</div>; }) : <span className="text-muted-foreground">—</span>}</TableCell>
            <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{finding.last_detected ? new Date(finding.last_detected).toLocaleDateString() : '—'}</TableCell>
          </TableRow>)}
        </TableBody></Table></div></Card>
      <div className="flex items-center justify-between text-sm text-muted-foreground"><span>{data ? `${data.total.toLocaleString()} matching · page ${page + 1}` : ''}</span>
        <div className="flex gap-2"><Button variant="outline" size="sm" disabled={page === 0 || loading} onClick={() => setPage(page - 1)}>Previous</Button>
          <Button variant="outline" size="sm" disabled={loading || !data || (page + 1) * pageSize >= data.total} onClick={() => setPage(page + 1)}>Next</Button></div></div>
    </div>
  </MainLayout>;
}
