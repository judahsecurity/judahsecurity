'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { CheckCircle, ExternalLink, FileText, Loader2, RotateCcw, ScanSearch, XCircle } from 'lucide-react';
import { api } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';

interface FilingRef {
  form: string;
  accession_number: string;
  filing_date: string | null;
  report_date: string | null;
  url: string;
}

interface FilingCandidate {
  id: number;
  target_name: string;
  target_domain: string | null;
  acquisition_type: string;
  deal_status: string;
  announced_date: string | null;
  closed_date: string | null;
  deal_value: number | null;
  deal_currency: string;
  evidence: string | null;
  confidence: number;
  extraction_method: string;
  filer_name: string | null;
  filings: FilingRef[];
  review_status: 'pending' | 'tracked' | 'accepted' | 'dismissed';
  acquisition_id: number | null;
  last_seen_at: string | null;
}

interface ScanSummary {
  company: { cik: number; name: string; ticker: string | null };
  extraction_method: string;
  filings_reviewed: Array<FilingRef & { passages?: number; candidates?: number; extraction_method?: string }>;
  candidates_found: number;
  new_candidates: number;
  already_tracked: number;
  errors: string[];
}

const STATUS_FILTERS = [
  { value: 'pending', label: 'Needs review' },
  { value: 'tracked', label: 'Already tracked' },
  { value: 'accepted', label: 'Accepted' },
  { value: 'dismissed', label: 'Dismissed' },
  { value: 'all', label: 'All' },
];

function formatValue(c: FilingCandidate) {
  if (c.deal_value == null) return '—';
  const v = c.deal_value >= 1000 ? `${(c.deal_value / 1000).toFixed(2)}B` : `${c.deal_value.toFixed(1)}M`;
  return `${c.deal_currency === 'USD' ? '$' : c.deal_currency + ' '}${v}`;
}

function reviewBadge(status: FilingCandidate['review_status']) {
  switch (status) {
    case 'pending':
      return <Badge className="bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300">Needs review</Badge>;
    case 'tracked':
      return <Badge variant="secondary">Already tracked</Badge>;
    case 'accepted':
      return <Badge className="bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300">Accepted</Badge>;
    default:
      return <Badge variant="outline">Dismissed</Badge>;
  }
}

export default function SecFilingReview({ onAcquisitionsChanged }: { onAcquisitionsChanged?: () => void }) {
  const { toast } = useToast();
  const [candidates, setCandidates] = useState<FilingCandidate[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('pending');

  const [scanOpen, setScanOpen] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [company, setCompany] = useState('');
  const [lookbackYears, setLookbackYears] = useState('3');
  const [maxFilings, setMaxFilings] = useState('8');
  const [includeTenK, setIncludeTenK] = useState(true);
  const [includeTenQ, setIncludeTenQ] = useState(true);
  const [useLlm, setUseLlm] = useState(true);
  const [lastScan, setLastScan] = useState<ScanSummary | null>(null);

  const [accepting, setAccepting] = useState<FilingCandidate | null>(null);
  const [acceptName, setAcceptName] = useState('');
  const [acceptDomain, setAcceptDomain] = useState('');
  const [busyId, setBusyId] = useState<number | null>(null);

  const load = async () => {
    try {
      setLoading(true);
      setCandidates(await api.getSecFilingCandidates());
    } catch (error: any) {
      toast({
        title: 'Error',
        description: error.response?.data?.detail || 'Failed to load SEC filing candidates',
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    const saved = typeof window !== 'undefined' ? window.localStorage.getItem('secFilingCompany') : null;
    if (saved) setCompany(saved);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: candidates.length };
    for (const x of candidates) c[x.review_status] = (c[x.review_status] || 0) + 1;
    return c;
  }, [candidates]);

  const visible = useMemo(
    () => (filter === 'all' ? candidates : candidates.filter((c) => c.review_status === filter)),
    [candidates, filter],
  );

  const runScan = async () => {
    const forms = [includeTenK && '10-K', includeTenQ && '10-Q'].filter(Boolean) as string[];
    if (!company.trim() || forms.length === 0) {
      toast({ title: 'Error', description: 'Enter a company and pick at least one form', variant: 'destructive' });
      return;
    }
    try {
      setScanning(true);
      window.localStorage.setItem('secFilingCompany', company.trim());
      const result: ScanSummary = await api.scanSecFilings({
        company: company.trim(),
        forms,
        lookback_years: Number(lookbackYears),
        max_filings: Number(maxFilings),
        use_llm: useLlm,
      });
      setLastScan(result);
      setScanOpen(false);
      setFilter('pending');
      toast({
        title: `Reviewed ${result.filings_reviewed.length} filings for ${result.company.name}`,
        description: `${result.new_candidates} new acquisitions to review, ${result.already_tracked} already tracked`,
      });
      await load();
    } catch (error: any) {
      toast({
        title: 'SEC filing review failed',
        description: error.response?.data?.detail || 'Failed to review SEC filings',
        variant: 'destructive',
      });
    } finally {
      setScanning(false);
    }
  };

  const openAccept = (c: FilingCandidate) => {
    setAccepting(c);
    setAcceptName(c.target_name);
    setAcceptDomain(c.target_domain || '');
  };

  const confirmAccept = async () => {
    if (!accepting) return;
    try {
      setBusyId(accepting.id);
      const res = await api.acceptSecFilingCandidate(accepting.id, {
        target_name: acceptName.trim() || undefined,
        target_domain: acceptDomain.trim() || undefined,
      });
      toast({
        title: res.created ? 'Added to M&A inventory' : 'Linked to existing acquisition',
        description: res.acquisition?.target_domain
          ? `${res.acquisition.target_name} — run Discover Domains to expand its footprint`
          : `${res.acquisition?.target_name} — add a primary domain to start discovery`,
      });
      setAccepting(null);
      await load();
      onAcquisitionsChanged?.();
    } catch (error: any) {
      toast({
        title: 'Error',
        description: error.response?.data?.detail || 'Failed to accept candidate',
        variant: 'destructive',
      });
    } finally {
      setBusyId(null);
    }
  };

  const changeStatus = async (c: FilingCandidate, action: 'dismiss' | 'reopen') => {
    try {
      setBusyId(c.id);
      if (action === 'dismiss') await api.dismissSecFilingCandidate(c.id);
      else await api.reopenSecFilingCandidate(c.id);
      await load();
    } catch (error: any) {
      toast({
        title: 'Error',
        description: error.response?.data?.detail || `Failed to ${action} candidate`,
        variant: 'destructive',
      });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col md:flex-row gap-4 justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <FileText className="h-5 w-5" />
              SEC Filing Review (10-K / 10-Q)
            </CardTitle>
            <CardDescription>
              Acquisitions, mergers and divestitures disclosed in SEC periodic reports. Review each one and add the
              ones missing from your M&amp;A inventory.
            </CardDescription>
          </div>
          <div className="flex gap-2 items-start">
            <Select value={filter} onValueChange={setFilter}>
              <SelectTrigger className="w-48">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {STATUS_FILTERS.map((f) => (
                  <SelectItem key={f.value} value={f.value}>
                    {f.label} ({counts[f.value] || 0})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button onClick={() => setScanOpen(true)} disabled={scanning}>
              {scanning ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <ScanSearch className="h-4 w-4 mr-2" />}
              {scanning ? 'Reviewing filings…' : 'Review SEC Filings'}
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {lastScan && (
          <div className="rounded-md border p-3 text-sm space-y-2 bg-muted/30">
            <div>
              <span className="font-medium">{lastScan.company.name}</span>
              {lastScan.company.ticker && <span className="text-muted-foreground"> ({lastScan.company.ticker})</span>}
              <span className="text-muted-foreground"> · CIK {lastScan.company.cik} · extraction: {lastScan.extraction_method}</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {lastScan.filings_reviewed.map((f) => (
                <a
                  key={f.accession_number}
                  href={f.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs hover:bg-muted"
                >
                  {f.form} {f.report_date || f.filing_date}
                  <span className="text-muted-foreground">· {f.candidates ?? 0} deals</span>
                  <ExternalLink className="h-3 w-3" />
                </a>
              ))}
            </div>
            {lastScan.errors.length > 0 && (
              <ul className="text-xs text-amber-700 dark:text-amber-400 list-disc pl-5">
                {lastScan.errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {loading ? (
          <div className="flex items-center justify-center py-8">
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          </div>
        ) : visible.length === 0 ? (
          <div className="text-center py-8 text-sm text-muted-foreground">
            {candidates.length === 0
              ? 'No filings reviewed yet. Click "Review SEC Filings" and enter your company\'s ticker or name.'
              : 'Nothing in this view.'}
          </div>
        ) : (
          <div className="rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Company</TableHead>
                  <TableHead>Deal</TableHead>
                  <TableHead>Value</TableHead>
                  <TableHead className="w-[40%]">Evidence</TableHead>
                  <TableHead>Filings</TableHead>
                  <TableHead className="text-right">Review</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="align-top">
                      <div className="font-medium">{c.target_name}</div>
                      {c.target_domain && <div className="text-xs text-muted-foreground">{c.target_domain}</div>}
                      <div className="mt-1">{reviewBadge(c.review_status)}</div>
                    </TableCell>
                    <TableCell className="align-top text-sm">
                      <div className="capitalize">{c.acquisition_type.replace('_', ' ')}</div>
                      <div className="text-xs text-muted-foreground capitalize">
                        {c.deal_status}
                        {(c.closed_date || c.announced_date) && ` · ${c.closed_date || c.announced_date}`}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {c.extraction_method} · {Math.round(c.confidence * 100)}%
                      </div>
                    </TableCell>
                    <TableCell className="align-top text-sm">{formatValue(c)}</TableCell>
                    <TableCell className="align-top text-xs text-muted-foreground">
                      <p className="line-clamp-4" title={c.evidence || ''}>
                        {c.evidence ? `“${c.evidence}”` : '—'}
                      </p>
                    </TableCell>
                    <TableCell className="align-top">
                      <div className="flex flex-col gap-1">
                        {c.filings.slice(0, 4).map((f) => (
                          <a
                            key={f.accession_number}
                            href={f.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-xs text-blue-600 hover:underline whitespace-nowrap"
                          >
                            {f.form} {f.report_date || f.filing_date}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ))}
                        {c.filings.length > 4 && (
                          <span className="text-xs text-muted-foreground">+{c.filings.length - 4} more</span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="align-top text-right">
                      <div className="flex justify-end gap-1">
                        {(c.review_status === 'pending' || c.review_status === 'tracked') && (
                          <Button size="sm" onClick={() => openAccept(c)} disabled={busyId === c.id}>
                            <CheckCircle className="h-4 w-4 mr-1" />
                            {c.review_status === 'tracked' ? 'Link' : 'Add'}
                          </Button>
                        )}
                        {c.review_status === 'pending' && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => changeStatus(c, 'dismiss')}
                            disabled={busyId === c.id}
                            title="Dismiss"
                          >
                            <XCircle className="h-4 w-4" />
                          </Button>
                        )}
                        {c.review_status === 'dismissed' && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => changeStatus(c, 'reopen')}
                            disabled={busyId === c.id}
                            title="Reopen"
                          >
                            <RotateCcw className="h-4 w-4" />
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>

      {/* Scan dialog */}
      <Dialog open={scanOpen} onOpenChange={setScanOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Review SEC Filings</DialogTitle>
            <DialogDescription>
              Pulls recent 10-K and 10-Q reports from SEC EDGAR and extracts the acquisitions, mergers and divestitures
              they disclose. New deals land in the review queue below.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div>
              <Label htmlFor="sec_company">Company (ticker, CIK or name)</Label>
              <Input
                id="sec_company"
                value={company}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) => setCompany(e.target.value)}
                placeholder="e.g., ROK, 1024478 or Rockwell Automation"
              />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <Label>Look back</Label>
                <Select value={lookbackYears} onValueChange={setLookbackYears}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {['1', '2', '3', '5', '10'].map((y) => (
                      <SelectItem key={y} value={y}>
                        {y} year{y === '1' ? '' : 's'}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label>Max filings</Label>
                <Select value={maxFilings} onValueChange={setMaxFilings}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {['4', '8', '12', '24'].map((n) => (
                      <SelectItem key={n} value={n}>
                        {n}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex flex-wrap gap-6">
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={includeTenK} onCheckedChange={setIncludeTenK} /> 10-K
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={includeTenQ} onCheckedChange={setIncludeTenQ} /> 10-Q
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={useLlm} onCheckedChange={setUseLlm} /> AI extraction
              </label>
            </div>
            <p className="text-xs text-muted-foreground">
              AI extraction uses the platform&apos;s configured LLM and falls back to pattern matching when none is set.
            </p>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setScanOpen(false)} disabled={scanning}>
              Cancel
            </Button>
            <Button onClick={runScan} disabled={scanning}>
              {scanning ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <ScanSearch className="h-4 w-4 mr-2" />}
              {scanning ? 'Reviewing…' : 'Review'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Accept dialog */}
      <Dialog open={!!accepting} onOpenChange={(o: boolean) => !o && setAccepting(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add to M&amp;A inventory</DialogTitle>
            <DialogDescription>
              Confirm the company name and, if you know it, its primary domain so domain discovery can run.
            </DialogDescription>
          </DialogHeader>
          {accepting?.evidence && (
            <blockquote className="border-l-2 pl-3 text-xs text-muted-foreground">“{accepting.evidence}”</blockquote>
          )}
          <div className="space-y-3 py-2">
            <div>
              <Label htmlFor="accept_name">Company name</Label>
              <Input
                id="accept_name"
                value={acceptName}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) => setAcceptName(e.target.value)}
              />
            </div>
            <div>
              <Label htmlFor="accept_domain">Primary domain (optional)</Label>
              <Input
                id="accept_domain"
                value={acceptDomain}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) => setAcceptDomain(e.target.value)}
                placeholder="e.g., initech.com"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAccepting(null)}>
              Cancel
            </Button>
            <Button onClick={confirmAccept} disabled={!acceptName.trim() || busyId === accepting?.id}>
              {busyId === accepting?.id && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Add acquisition
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
