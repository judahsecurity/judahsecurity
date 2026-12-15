'use client';

import { useCallback, useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, ClipboardCheck, Download, FileCheck2, Link2, Loader2, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import {
  api, getApiErrorMessage, FindingEvidenceBinding, FindingEvidenceView, REPORT_STATES, SessionEvidenceRecord,
  type ReportReviewResult, type StoredReportReview,
} from '@/lib/api';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';
import { ReportDraftPanel } from '@/components/findings/ReportDraftPanel';
import { cn, formatDate } from '@/lib/utils';

const ROLES = ['proof', 'baseline', 'verification', 'retest', 'supporting'] as const;
const selectClass = 'mt-1 w-full rounded-md border border-input bg-background px-2 py-1.5 text-sm text-foreground';

export const POE_STYLE: Record<number, string> = {
  0: 'bg-gray-500/15 text-gray-600 dark:text-gray-300 border-gray-500/30',
  1: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
  2: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30',
  3: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
  4: 'bg-green-600/20 text-green-700 dark:text-green-300 border-green-600/40',
};
const POE_LABEL: Record<number, string> = { 0: 'none', 1: 'claim only', 2: 'bound response', 3: 'proof with indicator', 4: 'independently verified' };

export function PoeBadge({ level, title, compact = false }: { level?: number | null; title?: string; compact?: boolean }) {
  if (level === undefined || level === null) return <span className="text-muted-foreground">—</span>;
  return <Badge variant="outline" title={title || POE_LABEL[level]} className={cn('w-fit whitespace-nowrap', POE_STYLE[level])}>
    L{level}{compact ? '' : ` · ${POE_LABEL[level]}`}
  </Badge>;
}

function when(epoch?: number | null) {
  return epoch ? formatDate(new Date(epoch * 1000).toISOString()) : 'unknown';
}

function saveBlob(blob: Blob, name: string) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}

function HttpBlock({ title, head, headers, body, clipped, note }: { title: string; head: string; headers: Record<string, string>; body: string; clipped: boolean; note?: string }) {
  return <details className="rounded-md border bg-muted/20">
    <summary className="cursor-pointer px-3 py-2 text-xs font-medium">{title}: <span className="font-mono">{head}</span></summary>
    <pre className="max-h-96 overflow-auto border-t p-3 text-xs whitespace-pre-wrap break-all">
      {Object.entries(headers || {}).map(([key, value]) => `${key}: ${value}`).join('\n')}
      {'\n\n'}{body || '(empty body)'}
    </pre>
    {(clipped || note) && <p className="border-t px-3 py-1 text-[11px] text-muted-foreground">{clipped ? 'Body clipped for display; the bundle has the full stored body. ' : ''}{note ? `Decoding: ${note}.` : ''}</p>}
  </details>;
}

function BindingCard({ binding, index, total, busy, onEdit, onUnbind, onMove }: {
  binding: FindingEvidenceBinding; index: number; total: number; busy: boolean;
  onEdit: (changes: { role?: string; note?: string; indicator?: string; force_reason?: string }) => Promise<boolean>;
  onUnbind: (reason: string) => Promise<boolean>;
  onMove: (delta: -1 | 1) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [role, setRole] = useState(binding.role);
  const [note, setNote] = useState(binding.note);
  const [indicator, setIndicator] = useState(binding.indicator);
  const [force, setForce] = useState('');
  const [unbinding, setUnbinding] = useState(false);
  const [reason, setReason] = useState('');
  useEffect(() => { setRole(binding.role); setNote(binding.note); setIndicator(binding.indicator); setForce(''); }, [binding]);

  return <section className="space-y-2 rounded-md border p-3" aria-label={`Evidence ${index + 1}`}>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="secondary" className="capitalize">{binding.role}</Badge>
        {binding.hash_verified
          ? <Badge variant="outline" className="border-green-600/40 text-green-700 dark:text-green-300"><ShieldCheck className="mr-1 h-3 w-3" />Hash verified</Badge>
          : <Badge variant="destructive"><ShieldAlert className="mr-1 h-3 w-3" />Hash mismatch</Badge>}
        {binding.request && <span className="font-mono text-xs">{binding.request.method} {binding.request.url}</span>}
        {binding.response && <Badge variant="outline">HTTP {binding.response.status ?? '?'}</Badge>}
        {binding.truncated && <Badge variant="outline">truncated</Badge>}
      </div>
      <div className="flex items-center gap-1">
        <Button size="icon" variant="ghost" className="h-7 w-7" aria-label="Move up" disabled={busy || index === 0} onClick={() => onMove(-1)}><ArrowUp className="h-3.5 w-3.5" /></Button>
        <Button size="icon" variant="ghost" className="h-7 w-7" aria-label="Move down" disabled={busy || index === total - 1} onClick={() => onMove(1)}><ArrowDown className="h-3.5 w-3.5" /></Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => setEditing(value => !value)}>{editing ? 'Cancel' : 'Edit'}</Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => setUnbinding(value => !value)}><Trash2 className="mr-1 h-3.5 w-3.5" />Unbind</Button>
      </div>
    </div>
    {binding.note && <p className="text-sm">{binding.note}</p>}
    {binding.indicator && <p className="text-xs">
      Indicator <span className="rounded bg-muted px-1 font-mono">{binding.indicator}</span>{' '}
      {binding.indicator_found === true && <span className="text-green-700 dark:text-green-400">found in the response body</span>}
      {binding.indicator_found === false && <span className="text-amber-700 dark:text-amber-400">not found{binding.indicator_reason ? ` (${binding.indicator_reason})` : ''}</span>}
      {binding.indicator_override && <span className="block text-muted-foreground">Bound anyway by {binding.indicator_override.by}: {binding.indicator_override.reason}</span>}
    </p>}
    <p className="text-[11px] text-muted-foreground break-all">
      Bound by {binding.bound_by || 'unknown'} · {when(binding.bound_at)} · captured {when(binding.captured_at)} · identity {binding.identity || 'anonymous'} · evidence {binding.evidence_id} · sha256 {binding.snapshot_sha256?.slice(0, 16)}…
      {binding.exact_replay_available ? ' · exact replay sealed' : ''}
      {binding.referenced_by.length ? ` · cited by ${binding.referenced_by.join(', ')}` : ''}
    </p>
    {binding.request && <HttpBlock title="Request (redacted)" head={`${binding.request.method} ${binding.request.url}`} headers={binding.request.headers} body={binding.request.body} clipped={binding.request.body_clipped} />}
    {binding.response && <HttpBlock title="Response (redacted)" head={`HTTP ${binding.response.status ?? ''}`} headers={binding.response.headers} body={binding.response.body} clipped={binding.response.body_clipped} note={binding.response.decoding} />}
    {binding.content && <details className="rounded-md border bg-muted/20"><summary className="cursor-pointer px-3 py-2 text-xs font-medium">Snapshot content ({binding.kind})</summary><pre className="max-h-96 overflow-auto border-t p-3 text-xs whitespace-pre-wrap break-all">{binding.content}</pre></details>}
    {editing && <div className="grid gap-2 rounded-md border bg-muted/10 p-3 sm:grid-cols-2">
      <label className="text-xs text-muted-foreground">Role<select className={selectClass} value={role} onChange={event => setRole(event.target.value)}>{ROLES.map(item => <option key={item} value={item}>{item}</option>)}</select></label>
      <label className="text-xs text-muted-foreground">Indicator (text the response must contain)<Input className="mt-1" value={indicator} maxLength={300} onChange={event => setIndicator(event.target.value)} /></label>
      <label className="text-xs text-muted-foreground sm:col-span-2">Note<Input className="mt-1" value={note} maxLength={500} onChange={event => setNote(event.target.value)} /></label>
      <label className="text-xs text-muted-foreground sm:col-span-2">Force reason (only if a proof indicator is not in the response)<Input className="mt-1" value={force} maxLength={500} onChange={event => setForce(event.target.value)} /></label>
      <div className="sm:col-span-2"><Button size="sm" disabled={busy} onClick={async () => {
        if (await onEdit({ role, note, indicator, force_reason: force })) setEditing(false);
      }}>Save binding</Button></div>
    </div>}
    {unbinding && <div className="space-y-2 rounded-md border border-destructive/40 p-3">
      <label className="block text-xs text-muted-foreground">Reason for unbinding (kept in the audit trail{binding.referenced_by.length ? '; this snapshot is cited by a retest or verification' : ''})
        <Input className="mt-1" value={reason} maxLength={500} onChange={event => setReason(event.target.value)} />
      </label>
      <Button size="sm" variant="destructive" disabled={busy || reason.trim().length < 5} onClick={async () => {
        if (await onUnbind(reason.trim())) { setUnbinding(false); setReason(''); }
      }}>Unbind snapshot</Button>
    </div>}
  </section>;
}

function BindForm({ findingId, defaultSession, busy, onBind }: {
  findingId: number; defaultSession?: string | null; busy: boolean;
  onBind: (body: { session_id: string; refs: Array<{ evidence_id: string; role: string; note: string; indicator: string }>; force_reason: string }) => Promise<boolean>;
}) {
  const [sessionId, setSessionId] = useState(defaultSession || '');
  const [records, setRecords] = useState<SessionEvidenceRecord[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [evidenceId, setEvidenceId] = useState('');
  const [role, setRole] = useState('proof');
  const [note, setNote] = useState('');
  const [indicator, setIndicator] = useState('');
  const [force, setForce] = useState('');

  const load = async () => {
    if (!sessionId.trim()) return;
    setLoading(true); setError('');
    try { setRecords((await api.listSessionEvidence(findingId, sessionId.trim())).records); }
    catch (cause) { setError(getApiErrorMessage(cause)); setRecords(null); }
    finally { setLoading(false); }
  };

  return <details className="rounded-md border p-3">
    <summary className="cursor-pointer text-sm font-medium"><Link2 className="mr-1 inline h-4 w-4" />Bind evidence from an agent session</summary>
    <div className="mt-3 grid gap-2 sm:grid-cols-2">
      <label className="text-xs text-muted-foreground">Agent session id
        <div className="mt-1 flex gap-2"><Input value={sessionId} maxLength={64} onChange={event => setSessionId(event.target.value)} /><Button size="sm" variant="outline" disabled={loading || !sessionId.trim()} onClick={load}>{loading ? <Loader2 className="h-4 w-4 animate-spin" /> : 'List'}</Button></div>
      </label>
      <label className="text-xs text-muted-foreground">Evidence record id
        {records && records.length > 0
          ? <select className={selectClass} value={evidenceId} onChange={event => setEvidenceId(event.target.value)}>
              <option value="">Choose a recorded exchange…</option>
              {records.map(record => <option key={record.evidence_id} value={record.evidence_id}>{record.method} {record.url} → {record.status ?? '?'} · {when(record.created_at)}</option>)}
            </select>
          : <Input className="mt-1" value={evidenceId} maxLength={64} placeholder="32-character evidence id" onChange={event => setEvidenceId(event.target.value)} />}
      </label>
      {records && records.length === 0 && <p className="text-xs text-muted-foreground sm:col-span-2">No persisted exchanges for this session (evidence persistence may be off, or the records were pruned).</p>}
      {error && <p role="alert" className="text-xs text-destructive sm:col-span-2">{error}</p>}
      <label className="text-xs text-muted-foreground">Role<select className={selectClass} value={role} onChange={event => setRole(event.target.value)}>{ROLES.map(item => <option key={item} value={item}>{item}</option>)}</select></label>
      <label className="text-xs text-muted-foreground">Indicator (checked against the response body)<Input className="mt-1" value={indicator} maxLength={300} onChange={event => setIndicator(event.target.value)} /></label>
      <label className="text-xs text-muted-foreground sm:col-span-2">Note<Input className="mt-1" value={note} maxLength={500} onChange={event => setNote(event.target.value)} /></label>
      <label className="text-xs text-muted-foreground sm:col-span-2">Force reason (only to bind a proof whose indicator is not in the response)<Input className="mt-1" value={force} maxLength={500} onChange={event => setForce(event.target.value)} /></label>
      <div className="sm:col-span-2"><Button size="sm" disabled={busy || !sessionId.trim() || !evidenceId.trim()} onClick={async () => {
        if (await onBind({ session_id: sessionId.trim(), refs: [{ evidence_id: evidenceId.trim(), role, note, indicator }], force_reason: force })) {
          setEvidenceId(''); setNote(''); setIndicator(''); setForce('');
        }
      }}>Bind snapshot</Button></div>
    </div>
  </details>;
}

const REVIEW_STATUS_STYLE: Record<string, string> = {
  submit_ready: 'border-green-600/40 text-green-700 dark:text-green-300',
  blocked: '',
  unreliable: 'border-amber-500/40 text-amber-700 dark:text-amber-300',
  error: '',
};

function ReportReviewPanel({ findingId, canEdit }: { findingId: number; canEdit: boolean }) {
  const { toast } = useToast();
  const [rules, setRules] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ReportReviewResult | null>(null);
  const [stored, setStored] = useState<StoredReportReview | null>(null);

  useEffect(() => {
    let active = true;
    api.getReportReview(findingId)
      .then(r => { if (active) { setStored(r.report_review); if (r.report_review) setResult(r.report_review.result); } })
      .catch(() => undefined);
    return () => { active = false; };
  }, [findingId]);

  const review = async () => {
    setBusy(true);
    try {
      const res = await api.runReportReview(findingId, { program_rules: rules.trim() || undefined });
      setResult(res.review);
      setStored(null);
      toast(res.review.status === 'submit_ready'
        ? { title: 'Review: submit-ready', description: 'No blocking issues found.' }
        : res.review.status === 'unreliable'
          ? { variant: 'destructive', title: 'Review unreliable', description: res.review.unreliable_reasons.join('; ') }
          : { variant: 'destructive', title: 'Blocking issues found', description: `${res.review.blocking_issues.length} issue(s) must be fixed before submission.` });
    } catch (cause) {
      toast({ variant: 'destructive', title: 'Review failed', description: getApiErrorMessage(cause) });
    } finally { setBusy(false); }
  };

  const status = result?.status;
  return <details className="rounded-md border p-3">
    <summary className="cursor-pointer text-sm font-medium flex items-center gap-2">
      <ClipboardCheck className="h-4 w-4" />Pre-submission review
      {status && <Badge variant={status === 'submit_ready' ? 'outline' : status === 'blocked' || status === 'error' ? 'destructive' : 'outline'}
        className={cn('ml-1', REVIEW_STATUS_STYLE[status])}>{status.replaceAll('_', ' ')}</Badge>}
    </summary>
    <div className="space-y-3 pt-3">
      <p className="text-xs text-muted-foreground">
        An independent reviewer model checks the draft against the program rules and the bound evidence.
        It must pass a falsification battery first, or the review is marked unreliable. No report is submitted.
      </p>
      <label className="text-xs font-medium">Program rules / scope (optional)
        <Textarea rows={3} className="mt-1 text-xs" value={rules} onChange={e => setRules(e.target.value)}
          placeholder="Paste the program's eligibility rules and scope. A linked HackerOne program is added automatically." />
      </label>
      <Button size="sm" disabled={!canEdit || busy} onClick={review}>
        {busy ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <ClipboardCheck className="mr-1 h-3.5 w-3.5" />}Review draft
      </Button>
      {stored && <p className="text-[11px] text-muted-foreground">Last reviewed {when(stored.at)}{stored.by ? ` by ${stored.by}` : ''}.</p>}
      {result && result.unreliable_reasons.length > 0 && <div role="status" className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-800 dark:text-amber-300">
        <p className="font-medium">Review may be unreliable</p>
        <ul className="list-disc pl-4">{result.unreliable_reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
      </div>}
      {result && result.blocking_issues.length > 0 && <div className="space-y-1">
        <p className="text-xs font-medium text-destructive">Blocking issues</p>
        <ul className="space-y-1">{result.blocking_issues.map((c, i) => <li key={i} className="rounded border border-destructive/30 p-2 text-xs">
          <span className="font-medium capitalize">{c.id.replaceAll('_', ' ')}</span>: {c.reason}{c.fix ? <span className="block text-muted-foreground">Fix: {c.fix}</span> : null}
        </li>)}</ul>
      </div>}
      {result && result.warnings.length > 0 && <div className="space-y-1">
        <p className="text-xs font-medium text-amber-700 dark:text-amber-300">Warnings</p>
        <ul className="list-disc pl-4 text-xs">{result.warnings.map((c, i) => <li key={i}><span className="capitalize">{c.id.replaceAll('_', ' ')}</span>: {c.reason}</li>)}</ul>
      </div>}
      {result && result.status === 'submit_ready' && <p className="text-xs text-green-700 dark:text-green-300">No blocking issues. The reviewer still does not submit the report.</p>}
    </div>
  </details>;
}

export function FindingEvidencePanel({ findingId, canEdit = true }: { findingId: number; canEdit?: boolean }) {
  const { toast } = useToast();
  const [view, setView] = useState<FindingEvidenceView | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true); setError('');
    try { setView(await api.getFindingEvidence(findingId)); }
    catch (cause) { setError(getApiErrorMessage(cause)); }
    finally { setLoading(false); }
  }, [findingId]);
  useEffect(() => { void load(); }, [load]);

  const run = async (action: () => Promise<FindingEvidenceView | void>, done: string): Promise<boolean> => {
    setBusy(true);
    try {
      const next = await action();
      if (next) setView(next); else await load();
      toast({ title: done });
      return true;
    } catch (cause) {
      toast({ variant: 'destructive', title: 'Evidence not changed', description: getApiErrorMessage(cause) });
      return false;
    } finally { setBusy(false); }
  };

  const move = (index: number, delta: -1 | 1) => {
    if (!view) return;
    const order = view.bindings.map(b => b.snapshot_sha256);
    const target = index + delta;
    [order[index], order[target]] = [order[target], order[index]];
    void run(() => api.reorderFindingEvidence(findingId, order), 'Evidence reordered');
  };

  const download = async () => {
    setBusy(true);
    try { saveBlob(await api.downloadFindingEvidenceBundle(findingId), `finding-${findingId}-evidence.zip`); }
    catch (cause) { toast({ variant: 'destructive', title: 'Bundle unavailable', description: getApiErrorMessage(cause) }); }
    finally { setBusy(false); }
  };

  if (loading && !view) return <p role="status" className="text-sm text-muted-foreground">Loading bound evidence…</p>;
  if (error && !view) return <div role="alert" className="text-sm text-destructive">{error} <Button variant="link" size="sm" onClick={load}>Retry</Button></div>;
  if (!view) return null;

  return <section aria-label="Bound evidence" className="space-y-4">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="space-y-1">
        <h4 className="flex items-center gap-2 text-sm font-semibold"><FileCheck2 className="h-4 w-4" />Bound evidence</h4>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <PoeBadge level={view.poe.level} title={view.poe.basis} />
          {view.count > 0 && (view.intact
            ? <Badge variant="outline" className="border-green-600/40 text-green-700 dark:text-green-300"><ShieldCheck className="mr-1 h-3 w-3" />All hashes verify</Badge>
            : <Badge variant="destructive"><ShieldAlert className="mr-1 h-3 w-3" />Hash check failed</Badge>)}
          {view.verification_level && <Badge variant="outline">{view.verification_level.replaceAll('_', ' ')}</Badge>}
          {view.last_replay_verdict && <Badge variant="outline">Last retest: {view.last_replay_verdict}</Badge>}
        </div>
        <p className="text-xs text-muted-foreground">{view.poe.basis}</p>
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <label className="text-xs text-muted-foreground">Report state
          <select aria-label="Report state" className={selectClass} disabled={!canEdit || busy} value={view.report_state}
            onChange={event => { const next = event.target.value; void run(async () => { await api.setFindingReportState(findingId, next); }, `Report state: ${next}`); }}>
            {REPORT_STATES.map(state => <option key={state} value={state}>{state}</option>)}
          </select>
        </label>
        <Button size="sm" variant="outline" disabled={busy || view.count === 0 || !view.intact} onClick={download}><Download className="mr-1 h-3.5 w-3.5" />Download bundle</Button>
      </div>
    </div>

    {view.evidence_stale.length > 0 && <div role="status" className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-300">
      <p className="font-medium">Evidence may be stale</p>
      <ul className="list-disc pl-5 text-xs">{view.evidence_stale.map(reason => <li key={reason}>{reason}</li>)}</ul>
    </div>}
    {view.problems.length > 0 && <ul role="alert" className="list-disc pl-5 text-xs text-destructive">{view.problems.map(problem => <li key={problem}>{problem}</li>)}</ul>}

    {(view.confidence_rationale || view.counterevidence) && <div className="grid gap-3 sm:grid-cols-2">
      {view.confidence_rationale && <div><h5 className="text-xs font-medium">Confidence rationale</h5><p className="whitespace-pre-wrap text-sm">{view.confidence_rationale}</p></div>}
      {view.counterevidence && <div><h5 className="text-xs font-medium">Counterevidence (tried and failed)</h5><p className="whitespace-pre-wrap text-sm">{view.counterevidence}</p></div>}
    </div>}

    {view.count === 0 && <p className="rounded-md border border-dashed p-4 text-sm text-muted-foreground">No request/response snapshots are bound to this finding.</p>}
    {view.bindings.map((binding, index) => <BindingCard key={binding.snapshot_sha256} binding={binding} index={index} total={view.bindings.length} busy={busy || !canEdit}
      onEdit={changes => run(() => api.editFindingEvidence(findingId, binding.snapshot_sha256, changes), 'Binding updated')}
      onUnbind={reason => run(() => api.unbindFindingEvidence(findingId, binding.snapshot_sha256, reason), 'Snapshot unbound')}
      onMove={delta => move(index, delta)} />)}

    {canEdit && <BindForm findingId={findingId} defaultSession={view.session_id} busy={busy}
      onBind={body => run(() => api.bindFindingEvidence(findingId, body), 'Evidence bound')} />}

    {view.evidence_digest && <p className="text-[11px] text-muted-foreground break-all">Evidence digest (also in the bundle manifest and exports): <span className="font-mono">{view.evidence_digest}</span></p>}

    <details className="rounded-md border p-3" open={view.retests.length > 0}>
      <summary className="cursor-pointer text-sm font-medium">Retest history ({view.retests.length})</summary>
      {view.retests.length === 0 && <p className="pt-2 text-xs text-muted-foreground">Never retested.</p>}
      <ol className="space-y-2 pt-2">{view.retests.slice().reverse().map((retest, i) => <li key={`${retest.at}-${i}`} className="text-sm">
        <Badge variant={retest.verdict === 'reproduced' ? 'destructive' : 'outline'} className="mr-2 capitalize">{retest.verdict}</Badge>
        <span className="text-xs text-muted-foreground">{when(retest.at)} · {retest.by || 'agent'}{retest.basis ? ` · basis ${retest.basis}` : ''}</span>
        {retest.summary && <p className="whitespace-pre-wrap pt-1 text-xs">{retest.summary}</p>}
      </li>)}</ol>
    </details>

    <ReportDraftPanel findingId={findingId} canEdit={canEdit} />
    <ReportReviewPanel findingId={findingId} canEdit={canEdit} />

    {(view.history.length > 0 || view.report_state_history.length > 0) && <details className="rounded-md border p-3">
      <summary className="cursor-pointer text-sm font-medium">Evidence audit trail</summary>
      <ul className="space-y-1 pt-2 text-xs">
        {view.history.map((entry, i) => <li key={`h-${entry.at}-${i}`} className="break-all">
          <span className="font-medium">{entry.action}</span> · {entry.by} · {when(entry.at)}
          {entry.role ? ` · ${entry.role}` : ''}{entry.evidence_id ? ` · ${entry.evidence_id}` : ''}
          {entry.reason ? ` · reason: ${entry.reason}` : ''}{entry.forced ? ' · indicator override' : ''}
          {entry.referenced_by?.length ? ` · was cited by ${entry.referenced_by.join(', ')}` : ''}
          {entry.changes ? ` · ${Object.entries(entry.changes).map(([key, change]) => `${key}: ${String(change.from ?? '')} → ${String(change.to ?? '')}`).join('; ')}` : ''}
        </li>)}
        {view.report_state_history.map((entry, i) => <li key={`r-${entry.at}-${i}`}>
          <span className="font-medium">report state</span> {entry.from} → {entry.to} · {entry.by} · {when(entry.at)}{entry.note ? ` · ${entry.note}` : ''}
        </li>)}
      </ul>
    </details>}
  </section>;
}
