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
import { useI18n, tr } from '@/i18n';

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
  get login() { return tr('common.login'); },
  get registration() { return tr('common.signUp'); },
  get password_reset() { return tr('common.passwordReset'); },
  mfa: 'MFA',
  sso: 'SSO',
};

const ROLE_LABEL: Record<string, string> = {
  get email() { return tr('common.email'); },
  get email_confirm() { return tr('common.emailConfirmation'); },
  get username() { return tr('login.username'); },
  get password() { return tr('login.password'); },
  get password_confirm() { return tr('common.passwordConfirmation'); },
  get otp() { return tr('common.oneTimeCode'); },
  get name() { return tr('common.name'); },
  get choice() { return tr('common.choice'); },
  get other() { return tr('common.other'); },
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
  const { t } = useI18n();
  const entries = Object.entries(headers || {});
  if (!entries.length) return <p className="text-xs text-muted-foreground">{t('common.noHeaders')}</p>;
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
  const { t } = useI18n();
  const [full, setFull] = useState(false);
  if (!body) return <p className="text-xs text-muted-foreground">{t('common.emptyBody')}</p>;
  const limit = 20000;
  const shown = full ? body : body.slice(0, limit);
  return (
    <div>
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 font-mono text-[11px]">
        {shown}
      </pre>
      {body.length > limit && (
        <Button variant="link" size="sm" className="h-6 px-0 text-xs" onClick={() => setFull((v) => !v)}>
          {full ? t('common.showLess') : t('sitemapEntryDetail.showAll', { bodyCount: fmtBytes(body.length) })}
        </Button>
      )}
    </div>
  );
}

function RequestRow({ req }: { req: CapturedRequest }) {
  const { t } = useI18n();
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
                <p className="text-xs font-semibold">{t('common.request')}</p>
                <HeaderList headers={req.headers} />
                {req.body && <BodyBlock body={req.body} />}
                {req.notes && <p className="text-xs text-muted-foreground">{req.notes}</p>}
              </div>
              <div className="space-y-2">
                <p className="text-xs font-semibold">{t('common.response')}</p>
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
  const { t } = useI18n();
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
      setError(t('sitemapEntryDetail.couldNotLoadThisEvidence'));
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
              {t('sitemapEntryDetail.contentLengthRequest', { content_length: ev.content_length.toLocaleString(), request_count: ev.request_count, captured_at: fmtDate(ev.captured_at), value2: ev.source ? ` · ${ev.source}` : '' })}
            </div>
          </div>
        </button>
        <Button variant="ghost" size="icon" className="h-8 w-8" onClick={download} title={t('common.downloadJson')}>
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
                <TableHead className="w-16">{t('common.method')}</TableHead>
                <TableHead>URL</TableHead>
                <TableHead className="w-14">{t('common.status')}</TableHead>
                <TableHead className="w-20 text-right">{t('common.size')}</TableHead>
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
  const { t } = useI18n();
  return (
    <Section
      title={t('common.loginPage')}
      icon={LogIn}
      right={login.page_type ? <Badge variant="secondary">{PAGE_TYPE_LABEL[login.page_type] || login.page_type}</Badge> : null}
    >
      <div className="space-y-1">
        {login.title && <KV k={t('sitemapEntryDetail.pageTitle')} v={login.title} />}
        <KV k={t('sitemapEntryDetail.captcha')} v={login.captcha ? (
          <span>
            {login.captcha.provider}
            {login.captcha.site_key && <span className="ml-2 font-mono text-muted-foreground">{login.captcha.site_key}</span>}
          </span>
        ) : t('sitemapEntryDetail.noneDetected')} />
        <KV k={t('sitemapEntryDetail.ssoProviders')} v={login.sso_providers.length ? login.sso_providers.join(', ') : t('sitemapEntryDetail.noneDetected')} />
      </div>
      {login.forms.map((form, idx) => (
        <div key={idx} className="space-y-2 rounded-md border border-border p-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant="outline">{PAGE_TYPE_LABEL[form.purpose] || form.purpose}</Badge>
            <span className="font-mono">{form.method}</span>
            <span className="min-w-0 break-all font-mono text-muted-foreground">{form.action || t('common.samePage')}</span>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <Badge variant="outline" className={form.has_csrf_token ? 'text-emerald-400' : 'text-amber-400'}>
              {form.has_csrf_token ? t('sitemapEntryDetail.csrfTokenPresent') : t('sitemapEntryDetail.noCsrfToken')}
            </Badge>
            {form.insecure_action && (
              <Badge variant="outline" className="text-red-400">{t('sitemapEntryDetail.postsOverHttp')}</Badge>
            )}
            {form.cross_origin_action && (
              <Badge variant="outline" className="text-amber-400">{t('common.crossOriginAction')}</Badge>
            )}
            {form.submit_text && <Badge variant="outline">Submit: {form.submit_text}</Badge>}
          </div>
          <div className="rounded border border-border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('common.field')}</TableHead>
                  <TableHead className="w-24">{t('common.type')}</TableHead>
                  <TableHead className="w-36">{t('common.role')}</TableHead>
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
  const { t } = useI18n();
  return (
    <div className="space-y-2 rounded-md border border-border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className={cn('capitalize', SEVERITY_CLASS[s.severity] || '')}>{s.severity}</Badge>
        <span className="text-sm font-medium">{s.rule_name || s.title}</span>
        {s.public && <Badge variant="secondary">{t('sitemapEntryDetail.publicByDesign')}</Badge>}
        <Link href={`/findings?id=${s.id}`} className="ml-auto text-xs text-primary hover:underline">
          {t('common.openFinding')}
        </Link>
      </div>
      <div className="space-y-1">
        {s.rule_id && <KV k={t('sitemapEntryDetail.ruleId')} v={s.rule_id} mono />}
        {s.finding && <KV k={t('common.finding')} v={s.finding} mono />}
        {s.source_url && (
          <KV k={t('common.source')} mono v={
            <a href={s.source_url} target="_blank" rel="noopener noreferrer" className="hover:underline">
              {s.source_url}{s.line ? `:${s.line}` : ''}
            </a>
          } />
        )}
        <KV k={t('sitemapEntryDetail.firstSeen')} v={fmtDate(s.first_seen)} />
        <KV k={t('sitemapEntryDetail.lastSeen')} v={fmtDate(s.last_seen)} />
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
  const { t } = useI18n();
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
      .catch(() => { if (!cancelled) setError(t('sitemapEntryDetail.couldNotLoadDetailsFor')); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [assetId, row?.id, t]);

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

            <Section title={t('nav.group.overview')} icon={FileText}>
              <div className="space-y-1">
                <KV k={t('common.response')} v={entry.http_status ?? '—'} mono />
                {entry.response_title && <KV k={t('common.title')} v={entry.response_title} />}
                <KV k={t('sitemapEntryDetail.discoveredBy')} v={(entry.sources || []).join(', ') || entry.source || '—'} />
                {entry.parameters && entry.parameters.length > 0 && (
                  <KV k={`Parameters (${entry.parameters.length})`} v={entry.parameters.join(', ')} mono />
                )}
                <KV k={t('sitemapEntryDetail.firstSeen')} v={fmtDate(detail?.entry.first_seen)} />
                <KV k={t('sitemapEntryDetail.lastSeen')} v={fmtDate(detail?.entry.last_seen)} />
              </div>
            </Section>

            {loading && (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" /> {t('common.loadingEvidence')}
              </div>
            )}
            {error && (
              <div className="flex items-center gap-2 text-sm text-red-400">
                <AlertTriangle className="h-4 w-4" /> {error}
              </div>
            )}
            {!row?.id && (
              <p className="text-sm text-muted-foreground">
                {t('sitemapEntryDetail.thisRowComesFromLegacy')}
              </p>
            )}

            {detail?.login?.has_login && <LoginSection login={detail.login} />}

            {detail && detail.secrets.length > 0 && (
              <Section title={t('sitemapEntryDetail.secrets', { secretsCount: detail.secrets.length })} icon={KeyRound}>
                <div className="space-y-3">
                  {detail.secrets.map((s) => <SecretCard key={s.id} s={s} />)}
                </div>
              </Section>
            )}

            {detail?.screenshot && (
              <Section title={t('common.screenshot')} icon={ShieldCheck}>
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={api.getScreenshotImageUrl(detail.screenshot.id)}
                  alt={t('sitemapEntryDetail.screenshotOf', { url: detail.screenshot.url })}
                  className="w-full rounded-md border border-border"
                />
                <p className="text-xs text-muted-foreground">{t('sitemapEntryDetail.captured', { captured_at: fmtDate(detail.screenshot.captured_at) })}</p>
              </Section>
            )}

            {detail && detail.redirects.length > 0 && (
              <Section title={t('common.redirects')} icon={ChevronRight}>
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
              <Section title={t('sitemapEntryDetail.evidenceFiles', { evidenceCount: detail.evidence.length })} icon={FileText}>
                {detail.evidence.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    {t('sitemapEntryDetail.noCapturedResponsesYetScreenshots')}
                  </p>
                ) : (
                  <div className="space-y-2">
                    {detail.evidence.map((ev) => <EvidenceViewer key={ev.id} ev={ev} />)}
                  </div>
                )}
              </Section>
            )}

            {detail && detail.third_party_hosts.length > 0 && (
              <Section title={t('sitemapEntryDetail.thirdPartyHosts', { third_party_hostsCount: detail.third_party_hosts.length })} icon={ExternalLink}>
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
