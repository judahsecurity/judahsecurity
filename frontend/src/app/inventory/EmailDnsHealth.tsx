'use client';

import { useMemo, useState } from 'react';
import { api, getApiErrorMessage } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useI18n, tr } from '@/i18n';

export type EmailDnsSnapshot = {
  checked_at: string;
  mx_status: string;
  mx_truncated?: boolean;
  mx: { host: string; priority: number; provider?: string | null; resolution: string }[];
  spf: { status: string; records?: string[]; includes?: string[] };
  dmarc: { status: string; source?: string; record?: string; inherited?: boolean; direct_issue?: string };
};

type Row = { id: number; value: string; metadata_?: { email_dns_health?: EmailDnsSnapshot } };
const SIZE = 25;
const labels: Record<string, string> = {
  get unknown() { return tr('common.couldnTVerify'); }, get nxdomain() { return tr('inventoryEmailDnsHealth.domainDoesNotResolve'); }, get no_data() { return tr('inventoryEmailDnsHealth.noExplicitMx'); },
  get null() { return tr('inventoryEmailDnsHealth.intentionallyAcceptsNoMail'); }, get invalid_null_mix() { return tr('inventoryEmailDnsHealth.invalidMixedNullMx'); },
  get invalid_domain() { return tr('common.unsupportedHostname'); }, get no_address() { return tr('inventoryEmailDnsHealth.noAAaaaAddress'); }, get not_checked() { return tr('common.notChecked'); },
  get resolves() { return tr('common.resolves'); }, get missing() { return tr('common.missing'); }, get multiple() { return tr('common.multipleRecords'); }, get invalid() { return tr('common.invalidRecord'); },
  get neutral() { return tr('common.neutralAll'); }, get softfail() { return tr('inventoryEmailDnsHealth.softFailAll'); }, get fail() { return tr('common.failAll'); }, get pass_all() { return tr('inventoryEmailDnsHealth.allowsAllAll'); },
  get no_all() { return tr('inventoryEmailDnsHealth.noAllMechanism'); }, get redirect() { return tr('inventoryEmailDnsHealth.redirectNotEvaluated'); }, get none() { return tr('inventoryEmailDnsHealth.monitoringOnlyPNone'); },
  get quarantine() { return tr('inventoryEmailDnsHealth.quarantinePQuarantine'); }, get reject() { return tr('common.rejectPReject'); }, get policy_unspecified() { return tr('inventoryEmailDnsHealth.noExplicitPolicy'); },
};
const label = (value: string) => labels[value] ?? value;
const fresh = (snapshot?: EmailDnsSnapshot) => !!snapshot && Date.now() - Date.parse(snapshot.checked_at) < 15 * 60_000;

function matchesBaseline(mx: EmailDnsSnapshot['mx'][number], expected: string[]) {
  return expected.some((entry) => mx.provider?.toLowerCase() === entry
    || mx.host === entry || mx.host.endsWith('.' + entry));
}

export default function EmailDnsHealth({ domains, organizationId, canCheck }: {
  domains: Row[]; organizationId: number; canCheck: boolean;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [page, setPage] = useState(0);
  const [expectedInput, setExpectedInput] = useState('');
  const [reviewOnly, setReviewOnly] = useState(false);
  const [snapshots, setSnapshots] = useState<Record<number, EmailDnsSnapshot>>({});
  const [pending, setPending] = useState<number[]>([]);
  const [error, setError] = useState('');
  const expected = useMemo(() => expectedInput.toLowerCase().split(',').map((x) => x.trim().replace(/\.$/, '')).filter(Boolean), [expectedInput]);
  const sorted = useMemo(() => [...domains].sort((a, b) => a.value.localeCompare(b.value)), [domains]);
  const snapshotFor = (row: Row) => snapshots[row.id] ?? row.metadata_?.email_dns_health;
  const differs = (mx: EmailDnsSnapshot['mx'][number]) => expected.length > 0 && mx.host !== '.' && !matchesBaseline(mx, expected);
  const issues = (s?: EmailDnsSnapshot) => !!s && (
    s.mx.some((mx) => differs(mx) || mx.resolution === 'no_address')
    || ['invalid_null_mix', 'nxdomain'].includes(s.mx_status) || !!s.dmarc.direct_issue
    || ['missing', 'multiple', 'neutral', 'softfail', 'pass_all', 'no_all'].includes(s.spf.status)
    || ['missing', 'multiple', 'none', 'invalid', 'policy_unspecified'].includes(s.dmarc.status)
  );
  const matching = reviewOnly ? sorted.filter((row) => issues(snapshotFor(row))) : sorted;
  const pages = Math.max(1, Math.ceil(matching.length / SIZE));
  const current = Math.min(page, pages - 1);
  const rows = matching.slice(current * SIZE, (current + 1) * SIZE);
  const nextBatch = rows.filter((row) => !fresh(snapshotFor(row))).slice(0, 10).map((row) => row.id);

  async function run(assetIds: number[]) {
    if (!canCheck || !assetIds.length || pending.length) return;
    setPending(assetIds);
    setError('');
    try {
      const response = await api.post('/assets/email-dns-health', {
        organization_id: organizationId, asset_ids: assetIds,
      });
      setSnapshots((previous) => ({ ...previous, ...response.data.snapshots }));
    } catch (e) {
      setError(getApiErrorMessage(e, t('emailDnsHealth.couldNotCheck')));
    } finally {
      setPending([]);
    }
  }

  return (
    <Card className="my-4">
      <CardHeader>
        <div className="flex items-center justify-between gap-3">
          <CardTitle>{t('inventoryEmailDnsHealth.emailDnsHealth')}</CardTitle>
          <Button variant="outline" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? t('common.hideReport') : t('common.showReport')}
          </Button>
        </div>
      </CardHeader>
      {open && (
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">
            {t('inventoryEmailDnsHealth.organizationInventoryOnlyChecksRead')}
          </p>
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1">
              <Label htmlFor="mail-provider-baseline">{t('inventoryEmailDnsHealth.expectedMxProvidersOrHost')}</Label>
              <Input id="mail-provider-baseline" placeholder={t('inventoryEmailDnsHealth.microsoft365ExampleNet')}
                     value={expectedInput} onChange={(event) => { setPage(0); setExpectedInput(event.target.value); }} />
            </div>
            <Button variant="outline" aria-pressed={reviewOnly} onClick={() => { setPage(0); setReviewOnly(!reviewOnly); }}>
              {reviewOnly ? t('common.showAll') : t('common.reviewFindings')}
            </Button>
            {canCheck && <Button disabled={!nextBatch.length || !!pending.length} onClick={() => void run(nextBatch)}>
              {pending.length ? t('common.checkingDns') : t('inventoryEmailDnsHealth.checkNext10OnThis')}
            </Button>}
          </div>
          <p className="text-xs text-muted-foreground">
            {t('inventoryEmailDnsHealth.providerDifferencesNeedReviewNot')}
          </p>
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <Table>
            <TableHeader><TableRow>
              <TableHead>{t('common.domain')}</TableHead><TableHead>{t('common.mxExchanges')}</TableHead>
              <TableHead>SPF</TableHead><TableHead>DMARC</TableHead><TableHead>{t('common.lastChecked')}</TableHead>
            </TableRow></TableHeader>
            <TableBody>
              {rows.map((row) => {
                const s = snapshotFor(row);
                return (
                  <TableRow key={row.id}>
                    <TableCell className="font-mono">{row.value}</TableCell>
                    <TableCell>
                      {s?.mx.length ? (
                        <ul className="space-y-1">
                          {s.mx.map((mx) => (
                            <li key={mx.priority + ':' + mx.host}>
                              {mx.priority} {mx.host}{mx.provider ? ` (${mx.provider})` : ''} · {label(mx.resolution)}
                              {differs(mx) && <strong className="block text-amber-700">{t('inventoryEmailDnsHealth.reviewOutsideExpectedMxBaseline')}</strong>}
                            </li>
                          ))}
                          {s.mx_status !== 'published' && <li>{label(s.mx_status)}</li>}
                          {s.mx_truncated && <li>{t('inventoryEmailDnsHealth.additionalMxRecordsNotShown')}</li>}
                        </ul>
                      ) : s ? label(s.mx_status) : t('common.notChecked')}
                    </TableCell>
                    <TableCell>
                      {s ? label(s.spf.status) : t('common.notChecked')}
                      {s?.spf.includes?.length ? <p className="text-xs">Includes: {s.spf.includes.join(', ')}</p> : null}
                      {s?.spf.records?.length ? <details><summary>{t('common.txtEvidence')}</summary>
                        <div className="max-w-sm break-all font-mono text-xs">{s.spf.records.join(' | ')}</div>
                      </details> : null}
                    </TableCell>
                    <TableCell>
                      {s ? label(s.dmarc.status) : t('common.notChecked')}
                      {s?.dmarc.source && <p className="text-xs">{s.dmarc.inherited ? t('common.inheritedFrom') + ' ' : 'Source: '}{s.dmarc.source}</p>}
                      {s?.dmarc.direct_issue && <p className="text-xs">{t('inventoryEmailDnsHealth.directPolicy', { direct_issue: label(s.dmarc.direct_issue) })}</p>}
                      {s?.dmarc.record && <details><summary>{t('common.txtEvidence')}</summary>
                        <div className="max-w-sm break-all font-mono text-xs">{s.dmarc.record}</div>
                      </details>}
                    </TableCell>
                    <TableCell>
                      {s ? new Date(s.checked_at).toLocaleString() : '—'}
                      {canCheck && <Button size="sm" variant="outline" className="mt-1 block"
                        aria-label={t('inventoryEmailDnsHealth.checkEmailDnsFor', { value: row.value })} disabled={!!pending.length || fresh(s)}
                        onClick={() => void run([row.id])}>{pending.includes(row.id) ? t('common.checking') : t('common.checkDns')}</Button>}
                    </TableCell>
                  </TableRow>
                );
              })}
              {!rows.length && <TableRow><TableCell colSpan={5}>{t('inventoryEmailDnsHealth.noDomainsInThisView')}</TableCell></TableRow>}
            </TableBody>
          </Table>
          <div className="flex items-center justify-between">
            <Button variant="outline" disabled={current === 0} onClick={() => setPage(current - 1)}>{t('common.previous')}</Button>
            <span className="text-sm">{t('inventoryEmailDnsHealth.pageOfDomainRecords', { value: current + 1, pages, matchingCount: matching.length })}</span>
            <Button variant="outline" disabled={current + 1 >= pages} onClick={() => setPage(current + 1)}>{t('common.next')}</Button>
          </div>
        </CardContent>
      )}
    </Card>
  );
}
