'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  FileText,
  KeyRound,
  Loader2,
  LogIn,
  ShieldCheck,
} from 'lucide-react';
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';
import type { SitemapNode } from '@/components/assets/SitemapInventory';

type FormField = {
  name: string;
  type: string;
  label: string;
  placeholder: string;
  required: boolean;
  role: string;
};

type LoginForm = {
  purpose: string;
  action: string;
  method: string;
  submit_text: string;
  cross_origin_action: boolean;
  insecure_action: boolean;
  has_csrf_token: boolean;
  fields: FormField[];
};

type LoginAnalysis = {
  page_type: string | null;
  has_login: boolean;
  has_sso: boolean;
  title?: string | null;
  forms: LoginForm[];
  captcha: { provider: string; site_key: string | null } | null;
  sso_providers: string[];
};

type SecretFinding = {
  id: number;
  title: string;
  severity: string;
  status: string;
  rule_id?: string | null;
  rule_name?: string | null;
  finding?: string | null;
  fingerprint?: string | null;
  public: boolean;
  source_url?: string | null;
  line?: number | null;
  snippet?: string | null;
  evidence_id?: number | null;
  first_seen?: string | null;
  last_seen?: string | null;
};

type EvidenceSummary = {
  id: number;
  page_url: string;
  source?: string | null;
  request_count: number;
  content_length: number;
  http_status?: number | null;
  captured_at?: string | null;
};

type EntryDetail = {
  entry: SitemapNode & { first_seen?: string | null; last_seen?: string | null };
  screenshot: { id: number; url: string; page_title?: string | null; captured_at?: string | null } | null;
  login: LoginAnalysis | null;
  secrets: SecretFinding[];
  evidence: EvidenceSummary[];
  redirects: { from: string; to: string; status?: number | null }[];
  api_calls: { method: string; url: string; status?: number | null }[];
  third_party_hosts: string[];
};

type CapturedRequest = {
  requested_url: string;
  resolved_url: string;
  method: string;
  headers: Record<string, string[]>;
  body: string;
  notes?: string;
  last_seen?: string | null;
  response: {
    status_code?: number | null;
    headers?: Record<string, string[]>;
    body?: string;
    notes?: string;
  };
};

export const PAGE_TYPE_LABEL: Record<string, string> = {
  login: 'Login',
  registration: 'Sign-up',
  password_reset: 'Password reset',
  mfa: 'MFA',
  sso: 'SSO',
};

const ROLE_LABEL: Record<string, string> = {
  email: 'Email',
  email_confirm: 'Email confirmation',
  username: 'Username',
  password: 'Password',
  password_confirm: 'Password confirmation',
  otp: 'One-time code',
  name: 'Name',
  choice: 'Choice',
  other: 'Other',
};

const SEVERITY_CLASS: Record<string, string> = {
  critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  low: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  info: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
};

function fmtDate(iso?: string | null) {
  if (!iso) return '—';
  const t = Date.parse(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso}Z`);
  return Number.isNaN(t) ? iso : new Date(t).toLocaleString();
}

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function Section({ title, icon: Icon, children, right }: {
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  children: React.ReactNode;
  right?: React.ReactNode;
}) {
  return (
    <section className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold">
          <Icon className="h-4 w-4 text-muted-foreground" />
          {title}
        </h3>
        {right}
      </div>
      {children}
    </section>
  );
}

function KV({ k, v, mono }: { k: string; v: React.ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[8rem_1fr] gap-2 text-xs">
      <span className="text-muted-foreground">{k}</span>
      <span className={cn('min-w-0 break-all', mono && 'font-mono')}>{v}</span>
    </div>
  );
}

function HeaderList({ headers }: { headers?: Record<string, string[]> }) {
  const entries = Object.entries(headers || {});
  if (!entries.length) return <p className="text-xs text-muted-foreground">No headers</p>;
  return (
    <div className="font-mono text-[11px] leading-5">
      {entries.map(([k, vals]) =>
        (vals || []).map((v, i) => (
          <div key={`${k}-${i}`} className="break-all">
            <span className="text-sky-400">{k}</span>: {v}
          </div>
        )),
      )}
    </div>
  );
}

function BodyBlock({ body }: { body?: string }) {
  const [full, setFull] = useState(false);
  if (!body) return <p className="text-xs text-muted-foreground">Empty body</p>;
  const limit = 20000;
  const shown = full ? body : body.slice(0, limit);
  return (
    <div>
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 font-mono text-[11px]">
        {shown}
      </pre>
      {body.length > limit && (
        <Button variant="link" size="sm" className="h-6 px-0 text-xs" onClick={() => setFull((v) => !v)}>
          {full ? 'Show less' : `Show all ${fmtBytes(body.length)}`}
        </Button>
      )}
    </div>
  );
}

function RequestRow({ req }: { req: CapturedRequest }) {
  const [open, setOpen] = useState(false);
  const status = req.response?.status_code;
  const redirected = req.requested_url !== req.resolved_url;
  return (
    <>
      <TableRow className="cursor-pointer" onClick={() => setOpen((v) => !v)}>
        <TableCell className="w-6 px-2">
          {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
        </TableCell>
        <TableCell className="w-16 font-mono text-xs">{req.method}</TableCell>
        <TableCell className="max-w-0 font-mono text-xs">
          <div className="truncate" title={req.requested_url}>{req.requested_url}</div>
          {redirected && (
            <div className="truncate text-muted-foreground" title={req.resolved_url}>→ {req.resolved_url}</div>
          )}
        </TableCell>
        <TableCell className="w-14 font-mono text-xs">{status ?? '—'}</TableCell>
        <TableCell className="w-20 text-right text-xs text-muted-foreground">
          {fmtBytes((req.response?.body || '').length)}
        </TableCell>
      </TableRow>
      {open && (
        <TableRow>
          <TableCell colSpan={5} className="space-y-3 bg-muted/20">
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-2">
                <p className="text-xs font-semibold">Request</p>
                <HeaderList headers={req.headers} />
                {req.body && <BodyBlock body={req.body} />}
                {req.notes && <p className="text-xs text-muted-foreground">{req.notes}</p>}
              </div>
              <div className="space-y-2">
                <p className="text-xs font-semibold">Response</p>
                <HeaderList headers={req.response?.headers} />
                {req.response?.notes && <p className="text-xs text-muted-foreground">{req.response.notes}</p>}
              </div>
            </div>
            <BodyBlock body={req.response?.body} />
          </TableCell>
        </TableRow>
      )}
    </>
  );
}

function EvidenceViewer({ ev }: { ev: EvidenceSummary }) {
  const [open, setOpen] = useState(false);
  const [reqs, setReqs] = useState<CapturedRequest[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    if (reqs || loading) return reqs;
    setLoading(true);
    setError(null);
    try {
      const data = await api.getSitemapEvidence(ev.id);
      setReqs(data.requests || []);
      return data.requests || [];
    } catch {
      setError('Could not load this evidence file');
      return null;
    } finally {
      setLoading(false);
    }
  };

  const toggle = async () => {
    if (!open) await load();
    setOpen((v) => !v);
  };

  const download = async () => {
    const data = reqs || (await load());
    if (!data) return;
    const blob = new Blob([JSON.stringify({ requests: data }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `evidence_${ev.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="rounded-md border border-border">
      <div className="flex items-center gap-3 p-3">
        <button type="button" onClick={toggle} className="flex min-w-0 flex-1 items-start gap-2 text-left">
          {loading ? (
            <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin" />
          ) : open ? (
            <ChevronDown className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <ChevronRight className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <div className="min-w-0">
            <div className="truncate font-mono text-xs" title={ev.page_url}>{ev.page_url}</div>
            <div className="text-xs text-muted-foreground">
              Content Length: {ev.content_length.toLocaleString()} · {ev.request_count} request
              {ev.request_count === 1 ? '' : 's'} · {fmtDate(ev.captured_at)}
              {ev.source ? ` · ${ev.source}` : ''}
            </div>
          </div>
        </button>
        <Button variant="ghost" size="icon" className="h-8 w-8" onClick={download} title="Download JSON">
          <Download className="h-4 w-4" />
        </Button>
      </div>
      {error && <p className="px-3 pb-3 text-xs text-red-400">{error}</p>}
      {open && reqs && (
        <div className="max-h-[60vh] overflow-auto border-t border-border">
          <Table className="table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="w-6 px-2" />
                <TableHead className="w-16">Method</TableHead>
                <TableHead>URL</TableHead>
                <TableHead className="w-14">Status</TableHead>
                <TableHead className="w-20 text-right">Size</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {reqs.map((r, i) => <RequestRow key={i} req={r} />)}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

function LoginSection({ login }: { login: LoginAnalysis }) {
  return (
    <Section
      title="Login page"
      icon={LogIn}
      right={login.page_type ? <Badge variant="secondary">{PAGE_TYPE_LABEL[login.page_type] || login.page_type}</Badge> : null}
    >
      <div className="space-y-1">
        {login.title && <KV k="Page title" v={login.title} />}
        <KV k="CAPTCHA" v={login.captcha ? (
          <span>
            {login.captcha.provider}
            {login.captcha.site_key && <span className="ml-2 font-mono text-muted-foreground">{login.captcha.site_key}</span>}
          </span>
        ) : 'None detected'} />
        <KV k="SSO providers" v={login.sso_providers.length ? login.sso_providers.join(', ') : 'None detected'} />
      </div>
      {login.forms.map((form, idx) => (
        <div key={idx} className="space-y-2 rounded-md border border-border p-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant="outline">{PAGE_TYPE_LABEL[form.purpose] || form.purpose}</Badge>
            <span className="font-mono">{form.method}</span>
            <span className="min-w-0 break-all font-mono text-muted-foreground">{form.action || '(same page)'}</span>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <Badge variant="outline" className={form.has_csrf_token ? 'text-emerald-400' : 'text-amber-400'}>
              {form.has_csrf_token ? 'CSRF token present' : 'No CSRF token'}
            </Badge>
            {form.insecure_action && (
              <Badge variant="outline" className="text-red-400">Posts over HTTP</Badge>
            )}
            {form.cross_origin_action && (
              <Badge variant="outline" className="text-amber-400">Cross-origin action</Badge>
            )}
            {form.submit_text && <Badge variant="outline">Submit: {form.submit_text}</Badge>}
          </div>
          <div className="rounded border border-border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Field</TableHead>
                  <TableHead className="w-24">Type</TableHead>
                  <TableHead className="w-36">Role</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {form.fields.map((f, i) => (
                  <TableRow key={i}>
                    <TableCell className="text-xs">
                      <div>{f.label || f.placeholder || f.name}</div>
                      {(f.label || f.placeholder) && f.name && (
                        <div className="font-mono text-[11px] text-muted-foreground">{f.name}</div>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{f.type}</TableCell>
                    <TableCell className="text-xs">
                      {ROLE_LABEL[f.role] || f.role}
                      {f.required && <span className="ml-1 text-muted-foreground">*</span>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      ))}
    </Section>
  );
}

function SecretCard({ s }: { s: SecretFinding }) {
  return (
    <div className="space-y-2 rounded-md border border-border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className={cn('capitalize', SEVERITY_CLASS[s.severity] || '')}>{s.severity}</Badge>
        <span className="text-sm font-medium">{s.rule_name || s.title}</span>
        {s.public && <Badge variant="secondary">Public by design</Badge>}
        <Link href={`/findings?id=${s.id}`} className="ml-auto text-xs text-primary hover:underline">
          Open finding
        </Link>
      </div>
      <div className="space-y-1">
        {s.rule_id && <KV k="Rule ID" v={s.rule_id} mono />}
        {s.finding && <KV k="Finding" v={s.finding} mono />}
        {s.source_url && (
          <KV k="Source" mono v={
            <a href={s.source_url} target="_blank" rel="noopener noreferrer" className="hover:underline">
              {s.source_url}{s.line ? `:${s.line}` : ''}
            </a>
          } />
        )}
        <KV k="First seen" v={fmtDate(s.first_seen)} />
        <KV k="Last seen" v={fmtDate(s.last_seen)} />
      </div>
      {s.snippet && (
        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 font-mono text-[11px]">
          {s.snippet}
        </pre>
      )}
    </div>
  );
}

export function SitemapEntryDetail({
  assetId,
  row,
  onClose,
}: {
  assetId: number;
  row: SitemapNode | null;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<EntryDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDetail(null);
    setError(null);
    if (!row?.id) return;
    let cancelled = false;
    setLoading(true);
    api
      .getSitemapEntryDetail(assetId, row.id)
      .then((d) => { if (!cancelled) setDetail(d); })
      .catch(() => { if (!cancelled) setError('Could not load details for this path'); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [assetId, row?.id]);

  const entry = detail?.entry || row;

  return (
    <Sheet open={!!row} onOpenChange={(o) => !o && onClose()}>
      <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-2xl">
        {entry && (
          <div className="space-y-6">
            <SheetHeader>
              <SheetTitle className="break-all pr-6 font-mono text-base">
                {entry.method && entry.kind !== 'external' ? `${entry.method} ` : ''}
                {entry.path || entry.url}
              </SheetTitle>
              <SheetDescription asChild>
                <a href={entry.url} target="_blank" rel="noopener noreferrer"
                   className="inline-flex items-center gap-1 break-all font-mono text-xs hover:underline">
                  {entry.url}
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              </SheetDescription>
            </SheetHeader>

            <Section title="Overview" icon={FileText}>
              <div className="space-y-1">
                <KV k="Response" v={entry.http_status ?? '—'} mono />
                {entry.response_title && <KV k="Title" v={entry.response_title} />}
                <KV k="Discovered by" v={(entry.sources || []).join(', ') || entry.source || '—'} />
                {entry.parameters && entry.parameters.length > 0 && (
                  <KV k={`Parameters (${entry.parameters.length})`} v={entry.parameters.join(', ')} mono />
                )}
                <KV k="First seen" v={fmtDate(detail?.entry.first_seen)} />
                <KV k="Last seen" v={fmtDate(detail?.entry.last_seen)} />
              </div>
            </Section>

            {loading && (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" /> Loading evidence…
              </div>
            )}
            {error && (
              <div className="flex items-center gap-2 text-sm text-red-400">
                <AlertTriangle className="h-4 w-4" /> {error}
              </div>
            )}
            {!row?.id && (
              <p className="text-sm text-muted-foreground">
                This row comes from legacy scan output and has no stored evidence.
              </p>
            )}

            {detail?.login?.has_login && <LoginSection login={detail.login} />}

            {detail && detail.secrets.length > 0 && (
              <Section title={`Secrets (${detail.secrets.length})`} icon={KeyRound}>
                <div className="space-y-3">
                  {detail.secrets.map((s) => <SecretCard key={s.id} s={s} />)}
                </div>
              </Section>
            )}

            {detail?.screenshot && (
              <Section title="Screenshot" icon={ShieldCheck}>
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={api.getScreenshotImageUrl(detail.screenshot.id)}
                  alt={`Screenshot of ${detail.screenshot.url}`}
                  className="w-full rounded-md border border-border"
                />
                <p className="text-xs text-muted-foreground">Captured {fmtDate(detail.screenshot.captured_at)}</p>
              </Section>
            )}

            {detail && detail.redirects.length > 0 && (
              <Section title="Redirects" icon={ChevronRight}>
                <div className="space-y-1 font-mono text-xs">
                  {detail.redirects.map((r, i) => (
                    <div key={i} className="break-all">
                      <span className="text-muted-foreground">{r.status ?? '→'}</span> {r.from} → {r.to}
                    </div>
                  ))}
                </div>
              </Section>
            )}

            {detail && (
              <Section title={`Evidence files (${detail.evidence.length})`} icon={FileText}>
                {detail.evidence.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    No captured responses yet. Screenshots and imported captures add evidence here.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {detail.evidence.map((ev) => <EvidenceViewer key={ev.id} ev={ev} />)}
                  </div>
                )}
              </Section>
            )}

            {detail && detail.third_party_hosts.length > 0 && (
              <Section title={`Third-party hosts (${detail.third_party_hosts.length})`} icon={ExternalLink}>
                <div className="flex flex-wrap gap-1.5">
                  {detail.third_party_hosts.map((h) => (
                    <Badge key={h} variant="outline" className="font-mono text-[11px]">{h}</Badge>
                  ))}
                </div>
              </Section>
            )}
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}
