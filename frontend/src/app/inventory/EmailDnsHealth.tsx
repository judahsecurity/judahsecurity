'use client';

import { useMemo, useState } from 'react';
import { api, getApiErrorMessage } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';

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
  unknown: "Couldn't verify", nxdomain: 'Domain does not resolve', no_data: 'No explicit MX',
  null: 'Intentionally accepts no mail', invalid_null_mix: 'Invalid mixed null MX',
  invalid_domain: 'Unsupported hostname', no_address: 'No A/AAAA address', not_checked: 'Not checked',
  resolves: 'Resolves', missing: 'Missing', multiple: 'Multiple records', invalid: 'Invalid record',
  neutral: 'Neutral (?all)', softfail: 'Soft fail (~all)', fail: 'Fail (-all)', pass_all: 'Allows all (+all)',
  no_all: 'No all mechanism', redirect: 'Redirect (not evaluated)', none: 'Monitoring only (p=none)',
  quarantine: 'Quarantine (p=quarantine)', reject: 'Reject (p=reject)', policy_unspecified: 'No explicit policy',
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
      setError(getApiErrorMessage(e, 'Could not check email DNS.'));
    } finally {
      setPending([]);
    }
  }

  return (
    <Card className="my-4">
      <CardHeader>
        <div className="flex items-center justify-between gap-3">
          <CardTitle>Email DNS Health</CardTitle>
          <Button variant="outline" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? 'Hide report' : 'Show report'}
          </Button>
        </div>
      </CardHeader>
      {open && (
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Organization inventory only. Checks read DNS; they don’t send email, start scans, or change records.
            “No explicit MX” does not prove that a domain cannot receive mail. SPF is a record review, not a sender test.
          </p>
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1">
              <Label htmlFor="mail-provider-baseline">Expected MX providers or host suffixes (this view)</Label>
              <Input id="mail-provider-baseline" placeholder="Microsoft 365, example.net"
                     value={expectedInput} onChange={(event) => { setPage(0); setExpectedInput(event.target.value); }} />
            </div>
            <Button variant="outline" aria-pressed={reviewOnly} onClick={() => { setPage(0); setReviewOnly(!reviewOnly); }}>
              {reviewOnly ? 'Show all' : 'Review findings'}
            </Button>
            {canCheck && <Button disabled={!nextBatch.length || !!pending.length} onClick={() => void run(nextBatch)}>
              {pending.length ? 'Checking DNS…' : 'Check next 10 on this page'}
            </Button>}
          </div>
          <p className="text-xs text-muted-foreground">
            Provider differences need review, not automatic changes. Results are cached for 15 minutes.
          </p>
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <Table>
            <TableHeader><TableRow>
              <TableHead>Domain</TableHead><TableHead>MX exchanges</TableHead>
              <TableHead>SPF</TableHead><TableHead>DMARC</TableHead><TableHead>Last checked</TableHead>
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
                              {differs(mx) && <strong className="block text-amber-700">Review: outside expected MX baseline</strong>}
                            </li>
                          ))}
                          {s.mx_status !== 'published' && <li>{label(s.mx_status)}</li>}
                          {s.mx_truncated && <li>Additional MX records not shown.</li>}
                        </ul>
                      ) : s ? label(s.mx_status) : 'Not checked'}
                    </TableCell>
                    <TableCell>
                      {s ? label(s.spf.status) : 'Not checked'}
                      {s?.spf.includes?.length ? <p className="text-xs">Includes: {s.spf.includes.join(', ')}</p> : null}
                      {s?.spf.records?.length ? <details><summary>TXT evidence</summary>
                        <div className="max-w-sm break-all font-mono text-xs">{s.spf.records.join(' | ')}</div>
                      </details> : null}
                    </TableCell>
                    <TableCell>
                      {s ? label(s.dmarc.status) : 'Not checked'}
                      {s?.dmarc.source && <p className="text-xs">{s.dmarc.inherited ? 'Inherited from ' : 'Source: '}{s.dmarc.source}</p>}
                      {s?.dmarc.direct_issue && <p className="text-xs">Direct policy: {label(s.dmarc.direct_issue)}</p>}
                      {s?.dmarc.record && <details><summary>TXT evidence</summary>
                        <div className="max-w-sm break-all font-mono text-xs">{s.dmarc.record}</div>
                      </details>}
                    </TableCell>
                    <TableCell>
                      {s ? new Date(s.checked_at).toLocaleString() : '—'}
                      {canCheck && <Button size="sm" variant="outline" className="mt-1 block"
                        aria-label={`Check email DNS for ${row.value}`} disabled={!!pending.length || fresh(s)}
                        onClick={() => void run([row.id])}>{pending.includes(row.id) ? 'Checking…' : 'Check DNS'}</Button>}
                    </TableCell>
                  </TableRow>
                );
              })}
              {!rows.length && <TableRow><TableCell colSpan={5}>No domains in this view.</TableCell></TableRow>}
            </TableBody>
          </Table>
          <div className="flex items-center justify-between">
            <Button variant="outline" disabled={current === 0} onClick={() => setPage(current - 1)}>Previous</Button>
            <span className="text-sm">Page {current + 1} of {pages} · {matching.length} domain records</span>
            <Button variant="outline" disabled={current + 1 >= pages} onClick={() => setPage(current + 1)}>Next</Button>
          </div>
        </CardContent>
      )}
    </Card>
  );
}
