'use client';

import { useMemo, useState } from 'react';
import Link from 'next/link';
import {
  Building2,
  Globe,
  Network,
  Search,
  CalendarClock,
  ClipboardCheck,
  Check,
  ChevronLeft,
  ChevronRight,
  Loader2,
  AlertTriangle,
  Plus,
  X,
  PartyPopper,
} from 'lucide-react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';

// ---------------------------------------------------------------------------
// Parsing / validation (mirrors backend app/schemas/organization.py)
// ---------------------------------------------------------------------------

function splitEntries(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const DOMAIN_RE = /^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$/;

export function normalizeDomain(raw: string): string | null {
  let v = raw.trim().toLowerCase();
  v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  v = v.split(/[/?#]/)[0];
  v = v.split('@').pop() || '';
  v = v.split(':')[0].replace(/\.$/, '');
  if (v.startsWith('*.')) v = v.slice(2);
  return DOMAIN_RE.test(v) ? v : null;
}

function isIPv4(v: string): boolean {
  const parts = v.split('.');
  return (
    parts.length === 4 &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)
  );
}

function isIPv6(v: string): boolean {
  if (!v.includes(':') || !/^[0-9a-fA-F:.]+$/.test(v)) return false;
  try {
    new URL(`http://[${v}]/`);
    return true;
  } catch {
    return false;
  }
}

export function normalizeIpEntry(raw: string): string | null {
  const v = raw.trim();
  const [addr, prefix, extra] = v.split('/');
  if (extra !== undefined) return null;
  const v4 = isIPv4(addr);
  const v6 = !v4 && isIPv6(addr);
  if (!v4 && !v6) return null;
  if (prefix === undefined) return addr.toLowerCase();
  if (!/^\d{1,3}$/.test(prefix)) return null;
  const bits = Number(prefix);
  if (bits > (v4 ? 32 : 128)) return null;
  if ((v4 && bits === 32) || (v6 && bits === 128)) return addr.toLowerCase();
  return `${addr.toLowerCase()}/${bits}`;
}

function parseList(text: string, normalize: (s: string) => string | null) {
  const valid: string[] = [];
  const invalid: string[] = [];
  for (const entry of splitEntries(text)) {
    const n = normalize(entry);
    if (n === null) invalid.push(entry);
    else if (!valid.includes(n)) valid.push(n);
  }
  return { valid, invalid };
}

function ipv4CidrSize(cidr: string): number {
  const [addr, prefix] = cidr.split('/');
  if (!prefix || !isIPv4(addr)) return 1;
  return 2 ** (32 - Number(prefix));
}

const MULTI_PART_SUFFIX = new Set(['co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'ne', 'or']);

function suggestTerms(name: string, domains: string[]): string[] {
  const out: string[] = [];
  const add = (t: string) => {
    const term = t.trim().toLowerCase();
    if (term.length >= 3 && !out.includes(term)) out.push(term);
  };
  const words = name
    .toLowerCase()
    .replace(/\b(inc|llc|ltd|corp|corporation|co|company|gmbh|plc|sa|ag|group|holdings)\b\.?/g, '')
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (words.length) {
    add(words.join(''));
    if (words.length > 1) add(words.join('-'));
  }
  for (const d of domains) {
    const labels = d.split('.');
    let base = labels[labels.length - 2];
    if (labels.length > 2 && MULTI_PART_SUFFIX.has(base)) base = labels[labels.length - 3];
    if (base) add(base);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

const SCAN_TYPES = [
  {
    value: 'critical_ports' as const,
    title: 'Critical ports',
    badge: 'Recommended',
    description:
      'Fast masscan sweep of high-risk ports (databases, remote access, file sharing, containers). Raises findings for exposed services.',
  },
  {
    value: 'port_scan' as const,
    title: 'Top 1,000 ports + services',
    description: 'Detailed service and version detection on the 1,000 most common ports.',
  },
  {
    value: 'masscan' as const,
    title: 'Full range (1-65535)',
    description: 'Every TCP port. Most thorough, slowest; best for small ranges.',
  },
];

const FREQUENCIES = [
  { value: 'every_6_hours', label: 'Every 6 hours' },
  { value: 'every_12_hours', label: 'Every 12 hours' },
  { value: 'daily', label: 'Daily' },
  { value: 'weekly', label: 'Weekly' },
  { value: 'monthly', label: 'Monthly' },
];

const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

const STEPS = [
  { key: 'details', title: 'Organization', icon: Building2 },
  { key: 'domains', title: 'Domains', icon: Globe },
  { key: 'ips', title: 'IP addresses', icon: Network },
  { key: 'terms', title: 'Search terms', icon: Search },
  { key: 'schedule', title: 'Port scans', icon: CalendarClock },
  { key: 'review', title: 'Review', icon: ClipboardCheck },
] as const;

type ScanTypeValue = (typeof SCAN_TYPES)[number]['value'];

interface OnboardResult {
  organization: { id: number; name: string };
  domains_added: string[];
  ips_added: string[];
  netblocks_added: string[];
  search_terms: string[];
  schedule_id: number | null;
  scans_queued: number[];
}

function browserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

function errorMessage(error: any): string {
  const detail = error?.response?.data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((d: any) => String(d?.msg || d).replace(/^Value error, /, ''))
      .join('; ');
  }
  return 'Failed to create organization';
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated?: (result: OnboardResult) => void;
}

export function OrganizationSetupWizard({ open, onOpenChange, onCreated }: Props) {
  const [step, setStep] = useState(0);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [industry, setIndustry] = useState('');
  const [domainsText, setDomainsText] = useState('');
  const [ipsText, setIpsText] = useState('');
  const [terms, setTerms] = useState<string[]>([]);
  const [termInput, setTermInput] = useState('');
  const [runDiscovery, setRunDiscovery] = useState(true);
  const [authorized, setAuthorized] = useState(false);
  const [authReference, setAuthReference] = useState('');
  const [scheduleEnabled, setScheduleEnabled] = useState(true);
  const [scanType, setScanType] = useState<ScanTypeValue>('critical_ports');
  const [frequency, setFrequency] = useState('weekly');
  const [runAtHour, setRunAtHour] = useState('2');
  const [weekday, setWeekday] = useState('5');
  const [monthDay, setMonthDay] = useState('1');
  const [timezone, setTimezone] = useState(browserTimezone);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<OnboardResult | null>(null);

  const domains = useMemo(() => parseList(domainsText, normalizeDomain), [domainsText]);
  const ips = useMemo(() => parseList(ipsText, normalizeIpEntry), [ipsText]);
  const singleIps = ips.valid.filter((v) => !v.includes('/'));
  const cidrs = ips.valid.filter((v) => v.includes('/'));
  const ipv4Total = singleIps.filter(isIPv4).length +
    cidrs.filter((c) => isIPv4(c.split('/')[0])).reduce((n, c) => n + ipv4CidrSize(c), 0);
  const suggestions = useMemo(
    () => suggestTerms(name, domains.valid).filter((t) => !terms.some((x) => x.toLowerCase() === t)),
    [name, domains.valid, terms]
  );
  const timezones = Array.from(new Set([browserTimezone(), 'UTC']));

  const reset = () => {
    setStep(0);
    setName('');
    setDescription('');
    setIndustry('');
    setDomainsText('');
    setIpsText('');
    setTerms([]);
    setTermInput('');
    setRunDiscovery(true);
    setAuthorized(false);
    setAuthReference('');
    setScheduleEnabled(true);
    setScanType('critical_ports');
    setFrequency('weekly');
    setRunAtHour('2');
    setWeekday('5');
    setMonthDay('1');
    setTimezone(browserTimezone());
    setError(null);
    setResult(null);
  };

  const handleOpenChange = (next: boolean) => {
    if (submitting) return;
    onOpenChange(next);
    if (!next) setTimeout(reset, 200);
  };

  const addTerms = (raw: string) => {
    const incoming = raw
      .split(/[,;\n]+/)
      .map((t) => t.trim())
      .filter((t) => t && t.length <= 100);
    setTerms((prev) => {
      const next = [...prev];
      for (const t of incoming) {
        if (!next.some((x) => x.toLowerCase() === t.toLowerCase())) next.push(t);
      }
      return next;
    });
    setTermInput('');
  };

  const stepError = (index: number): string | null => {
    switch (STEPS[index].key) {
      case 'details':
        return name.trim().length < 2 ? 'Enter an organization name (at least 2 characters).' : null;
      case 'domains':
        return domains.invalid.length
          ? `Fix or remove: ${domains.invalid.slice(0, 3).join(', ')}${domains.invalid.length > 3 ? '…' : ''}`
          : null;
      case 'ips':
        return ips.invalid.length
          ? `Fix or remove: ${ips.invalid.slice(0, 3).join(', ')}${ips.invalid.length > 3 ? '…' : ''}`
          : null;
      default:
        return null;
    }
  };

  const currentError = stepError(step);
  const canAdvance = currentError === null;
  const isReview = STEPS[step].key === 'review';
  const noScope = domains.valid.length === 0 && ips.valid.length === 0;

  const goTo = (target: number) => {
    // Only allow jumping forward past steps that are valid.
    for (let i = 0; i < target; i++) {
      if (stepError(i)) {
        setStep(i);
        return;
      }
    }
    setStep(target);
  };

  const submit = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const pendingTerm = termInput.trim();
      const allTerms = pendingTerm && !terms.some((t) => t.toLowerCase() === pendingTerm.toLowerCase())
        ? [...terms, pendingTerm]
        : terms;
      const data = await api.onboardOrganization({
        name: name.trim(),
        description: description.trim() || undefined,
        industry: industry.trim() || undefined,
        domains: domains.valid,
        ip_ranges: ips.valid,
        search_terms: allTerms,
        run_initial_discovery: runDiscovery,
        authorization_confirmed: authorized && !noScope,
        authorization_reference: noScope ? undefined : authReference.trim() || undefined,
        port_schedule: scheduleEnabled
          ? {
              scan_type: scanType,
              frequency,
              run_at_hour: Number(runAtHour),
              run_on_day:
                frequency === 'weekly'
                  ? Number(weekday)
                  : frequency === 'monthly'
                    ? Number(monthDay)
                    : undefined,
              timezone,
            }
          : null,
      });
      setResult(data);
      onCreated?.(data);
    } catch (e: any) {
      setError(errorMessage(e));
    } finally {
      setSubmitting(false);
    }
  };

  const scheduleSummary = () => {
    const freq = FREQUENCIES.find((f) => f.value === frequency)?.label || frequency;
    const time = `${runAtHour.padStart(2, '0')}:00 ${timezone}`;
    if (frequency === 'weekly') return `${freq}, ${WEEKDAYS[Number(weekday)]} at ${time}`;
    if (frequency === 'monthly') return `${freq}, day ${monthDay} at ${time}`;
    if (frequency === 'daily') return `${freq} at ${time}`;
    return freq;
  };

  // -------------------------------------------------------------------------
  // Render
  // -------------------------------------------------------------------------

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
        {result ? (
          <SuccessView result={result} onClose={() => handleOpenChange(false)} />
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>Set up a new organization</DialogTitle>
              <DialogDescription>
                Seed the attack surface in a few steps. Everything is created together when you finish.
              </DialogDescription>
            </DialogHeader>

            {/* Stepper */}
            <ol className="flex items-center gap-1 overflow-x-auto pb-1">
              {STEPS.map((s, i) => {
                const Icon = s.icon;
                const done = i < step;
                const active = i === step;
                return (
                  <li key={s.key} className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => goTo(i)}
                      disabled={submitting}
                      className={cn(
                        'flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs transition-colors',
                        active && 'bg-primary text-primary-foreground',
                        done && !active && 'text-primary hover:bg-primary/10',
                        !done && !active && 'text-muted-foreground hover:bg-muted'
                      )}
                      aria-current={active ? 'step' : undefined}
                    >
                      {done ? <Check className="h-3.5 w-3.5" /> : <Icon className="h-3.5 w-3.5" />}
                      <span className="hidden sm:inline">{s.title}</span>
                    </button>
                    {i < STEPS.length - 1 && <ChevronRight className="h-3 w-3 text-muted-foreground" />}
                  </li>
                );
              })}
            </ol>

            <div className="min-h-[300px] space-y-4 py-2">
              {STEPS[step].key === 'details' && (
                <>
                  <StepIntro
                    title="Organization details"
                    text="Who are we mapping? The name is also used as the organization search term for CommonCrawl discovery."
                  />
                  <div className="space-y-2">
                    <Label htmlFor="wiz-name">Organization name *</Label>
                    <Input
                      id="wiz-name"
                      autoFocus
                      placeholder="Acme Corporation"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      maxLength={255}
                    />
                  </div>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <div className="space-y-2">
                      <Label htmlFor="wiz-industry">Industry (optional)</Label>
                      <Input
                        id="wiz-industry"
                        placeholder="Manufacturing"
                        value={industry}
                        onChange={(e) => setIndustry(e.target.value)}
                        maxLength={100}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="wiz-desc">Description (optional)</Label>
                      <Input
                        id="wiz-desc"
                        placeholder="Brief description"
                        value={description}
                        onChange={(e) => setDescription(e.target.value)}
                      />
                    </div>
                  </div>
                </>
              )}

              {STEPS[step].key === 'domains' && (
                <>
                  <StepIntro
                    title="Root domains"
                    text="Add the organization's root domains. Each one starts subdomain enumeration, TLD discovery and CommonCrawl enumeration. The first domain becomes the primary domain."
                  />
                  <div className="space-y-2">
                    <Label htmlFor="wiz-domains">Domains (one per line, or comma-separated)</Label>
                    <Textarea
                      id="wiz-domains"
                      autoFocus
                      rows={6}
                      className="font-mono"
                      placeholder={'example.com\nexample.io\nexample-corp.net'}
                      value={domainsText}
                      onChange={(e) => setDomainsText(e.target.value)}
                    />
                    <p className="text-xs text-muted-foreground">
                      URLs are fine: <code>https://www.example.com/login</code> becomes <code>www.example.com</code>.
                    </p>
                  </div>
                  <ParsedPreview valid={domains.valid} invalid={domains.invalid} noun="domain" primaryFirst />
                </>
              )}

              {STEPS[step].key === 'ips' && (
                <>
                  <StepIntro
                    title="IP addresses and ranges"
                    text="Add public IPs the organization owns. Single IPs become IP assets; CIDR ranges become owned, in-scope netblocks that port scans cover."
                  />
                  <div className="space-y-2">
                    <Label htmlFor="wiz-ips">IPs or CIDR ranges (one per line, or comma-separated)</Label>
                    <Textarea
                      id="wiz-ips"
                      autoFocus
                      rows={6}
                      className="font-mono"
                      placeholder={'203.0.113.10\n198.51.100.0/24\n2001:db8::/48'}
                      value={ipsText}
                      onChange={(e) => setIpsText(e.target.value)}
                    />
                  </div>
                  <ParsedPreview valid={ips.valid} invalid={ips.invalid} noun="entry" />
                  {ips.valid.length > 0 && (
                    <p className="text-xs text-muted-foreground">
                      {singleIps.length} single IP{singleIps.length !== 1 ? 's' : ''}, {cidrs.length} range
                      {cidrs.length !== 1 ? 's' : ''} · about {ipv4Total.toLocaleString()} IPv4 address
                      {ipv4Total !== 1 ? 'es' : ''} to scan.
                      {cidrs.some((c) => !isIPv4(c.split('/')[0])) && ' IPv6 ranges are stored but skipped by port scans.'}
                    </p>
                  )}
                  {ipv4Total > 65536 && (
                    <Warning>
                      That is a large range. Consider the Critical ports scan type and a weekly schedule.
                    </Warning>
                  )}
                </>
              )}

              {STEPS[step].key === 'terms' && (
                <>
                  <StepIntro
                    title="Company search terms"
                    text="Keywords that identify the company: brand names, product names, former names. They are used for CommonCrawl wildcard search and SNI certificate discovery to find assets you did not list."
                  />
                  <div className="space-y-2">
                    <Label htmlFor="wiz-term">Add a term</Label>
                    <div className="flex gap-2">
                      <Input
                        id="wiz-term"
                        autoFocus
                        placeholder="acme, acme-widgets, roadrunner"
                        value={termInput}
                        onChange={(e) => setTermInput(e.target.value)}
                        onKeyDown={(e) => {
                          if ((e.key === 'Enter' || e.key === ',') && termInput.trim()) {
                            e.preventDefault();
                            addTerms(termInput);
                          }
                        }}
                      />
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => addTerms(termInput)}
                        disabled={!termInput.trim()}
                      >
                        <Plus className="h-4 w-4 mr-1" /> Add
                      </Button>
                    </div>
                  </div>
                  {terms.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {terms.map((t) => (
                        <Badge key={t} variant="secondary" className="gap-1 pr-1">
                          {t}
                          <button
                            type="button"
                            aria-label={`Remove ${t}`}
                            onClick={() => setTerms(terms.filter((x) => x !== t))}
                            className="rounded-sm hover:bg-background/50"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-muted-foreground">No search terms yet. This step is optional.</p>
                  )}
                  {suggestions.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-muted-foreground">Suggested from the name and domains:</p>
                      <div className="flex flex-wrap gap-2">
                        {suggestions.map((s) => (
                          <button
                            key={s}
                            type="button"
                            onClick={() => addTerms(s)}
                            className="inline-flex items-center gap-1 rounded-full border border-dashed px-2.5 py-0.5 text-xs text-muted-foreground hover:border-primary hover:text-primary"
                          >
                            <Plus className="h-3 w-3" /> {s}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  <p className="text-xs text-muted-foreground">
                    Short or generic words (e.g. &quot;cloud&quot;) match unrelated sites; prefer distinctive terms.
                  </p>
                </>
              )}

              {STEPS[step].key === 'schedule' && (
                <>
                  <div className="flex items-start justify-between gap-4">
                    <StepIntro
                      title="Port discovery schedule"
                      text="Recurring port scans across every in-scope domain, IP and netblock, including assets found later by discovery."
                    />
                    <div className="flex items-center gap-2 pt-1">
                      <Label htmlFor="wiz-sched" className="text-sm">Enabled</Label>
                      <Switch id="wiz-sched" checked={scheduleEnabled} onCheckedChange={setScheduleEnabled} />
                    </div>
                  </div>

                  <div className={cn('space-y-4', !scheduleEnabled && 'pointer-events-none opacity-40')}>
                    <div className="grid gap-2 sm:grid-cols-3" role="radiogroup" aria-label="Scan type">
                      {SCAN_TYPES.map((t) => (
                        <button
                          key={t.value}
                          type="button"
                          role="radio"
                          aria-checked={scanType === t.value}
                          onClick={() => setScanType(t.value)}
                          className={cn(
                            'rounded-lg border p-3 text-left transition-colors',
                            scanType === t.value ? 'border-primary bg-primary/5 ring-1 ring-primary' : 'hover:bg-muted/50'
                          )}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-sm font-medium">{t.title}</span>
                            {'badge' in t && t.badge && (
                              <Badge variant="info" className="text-[10px] px-1.5 py-0">{t.badge}</Badge>
                            )}
                          </div>
                          <p className="mt-1 text-xs text-muted-foreground">{t.description}</p>
                        </button>
                      ))}
                    </div>

                    <div className="grid gap-4 sm:grid-cols-3">
                      <div className="space-y-2">
                        <Label>Frequency</Label>
                        <Select value={frequency} onValueChange={setFrequency}>
                          <SelectTrigger><SelectValue /></SelectTrigger>
                          <SelectContent>
                            {FREQUENCIES.map((f) => (
                              <SelectItem key={f.value} value={f.value}>{f.label}</SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>

                      {frequency === 'weekly' && (
                        <div className="space-y-2">
                          <Label>Day</Label>
                          <Select value={weekday} onValueChange={setWeekday}>
                            <SelectTrigger><SelectValue /></SelectTrigger>
                            <SelectContent>
                              {WEEKDAYS.map((d, i) => (
                                <SelectItem key={d} value={String(i)}>{d}</SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                      )}

                      {frequency === 'monthly' && (
                        <div className="space-y-2">
                          <Label>Day of month</Label>
                          <Select value={monthDay} onValueChange={setMonthDay}>
                            <SelectTrigger><SelectValue /></SelectTrigger>
                            <SelectContent>
                              {Array.from({ length: 28 }, (_, i) => (
                                <SelectItem key={i + 1} value={String(i + 1)}>{i + 1}</SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                      )}

                      {['daily', 'weekly', 'monthly'].includes(frequency) && (
                        <div className="space-y-2">
                          <Label>Time</Label>
                          <Select value={runAtHour} onValueChange={setRunAtHour}>
                            <SelectTrigger><SelectValue /></SelectTrigger>
                            <SelectContent>
                              {Array.from({ length: 24 }, (_, i) => (
                                <SelectItem key={i} value={String(i)}>
                                  {String(i).padStart(2, '0')}:00
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                      )}
                    </div>

                    {['daily', 'weekly', 'monthly'].includes(frequency) && (
                      <div className="space-y-2 sm:w-1/3">
                        <Label>Timezone</Label>
                        <Select value={timezone} onValueChange={setTimezone}>
                          <SelectTrigger><SelectValue /></SelectTrigger>
                          <SelectContent>
                            {timezones.map((tz) => (
                              <SelectItem key={tz} value={tz}>{tz}</SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    )}

                    <p className="text-xs text-muted-foreground">
                      You can change targets, ports and timing later on the Schedules page.
                    </p>
                  </div>
                </>
              )}

              {isReview && (
                <>
                  <StepIntro title="Review" text="Check the setup, then create the organization." />
                  <dl className="divide-y rounded-lg border text-sm">
                    <ReviewRow label="Organization" onEdit={() => setStep(0)}>
                      <span className="font-medium">{name.trim()}</span>
                      {industry.trim() && <span className="text-muted-foreground"> · {industry.trim()}</span>}
                      {description.trim() && <p className="text-xs text-muted-foreground">{description.trim()}</p>}
                    </ReviewRow>
                    <ReviewRow label="Domains" onEdit={() => setStep(1)}>
                      <ChipList items={domains.valid} empty="None" />
                    </ReviewRow>
                    <ReviewRow label="IPs & ranges" onEdit={() => setStep(2)}>
                      <ChipList items={ips.valid} empty="None" />
                    </ReviewRow>
                    <ReviewRow label="Search terms" onEdit={() => setStep(3)}>
                      <ChipList items={terms} empty="None" />
                    </ReviewRow>
                    <ReviewRow label="Port scans" onEdit={() => setStep(4)}>
                      {scheduleEnabled ? (
                        <>
                          {SCAN_TYPES.find((t) => t.value === scanType)?.title} · {scheduleSummary()}
                        </>
                      ) : (
                        <span className="text-muted-foreground">No schedule</span>
                      )}
                    </ReviewRow>
                  </dl>

                  <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
                    <div>
                      <Label htmlFor="wiz-discovery" className="text-sm font-medium">Start discovery now</Label>
                      <p className="text-xs text-muted-foreground">
                        Queue subdomain enumeration, TLD discovery and CommonCrawl enumeration for each domain
                        {domains.valid.length > 0 && ` (${domains.valid.length * 3} scans)`}.
                      </p>
                    </div>
                    <Switch
                      id="wiz-discovery"
                      checked={runDiscovery}
                      onCheckedChange={setRunDiscovery}
                      disabled={domains.valid.length === 0}
                    />
                  </div>

                  {!noScope && (
                    <div className="space-y-3 rounded-lg border p-3">
                      <div className="flex items-start gap-3">
                        <Checkbox
                          id="wiz-authorized"
                          className="mt-0.5"
                          checked={authorized}
                          onCheckedChange={(v) => setAuthorized(v === true)}
                          aria-describedby="wiz-authorized-help"
                        />
                        <div className="space-y-1">
                          <Label htmlFor="wiz-authorized" className="text-sm font-medium">
                            The customer authorized scanning of every domain and IP address above *
                          </Label>
                          <p id="wiz-authorized-help" className="text-xs text-muted-foreground">
                            Scans are limited to these domains, their subdomains and these IPs. Anything else
                            discovery finds is not scanned until an admin adds it under Settings → Authorized scope.
                          </p>
                        </div>
                      </div>
                      <div className="space-y-2">
                        <Label htmlFor="wiz-auth-ref">Authorization reference (optional)</Label>
                        <Input
                          id="wiz-auth-ref"
                          placeholder="Contract number, ticket or contact"
                          value={authReference}
                          onChange={(e) => setAuthReference(e.target.value)}
                          maxLength={500}
                        />
                      </div>
                    </div>
                  )}
                  {noScope && (
                    <Warning>
                      No domains or IPs were added. Discovery and port scans will have nothing to start from
                      until you add assets.
                    </Warning>
                  )}
                  {error && (
                    <div className="rounded-md border border-destructive/50 bg-destructive/10 p-3 text-sm text-destructive">
                      {error}
                    </div>
                  )}
                </>
              )}

              {!isReview && currentError && STEPS[step].key !== 'details' && (
                <p className="text-sm text-destructive">{currentError}</p>
              )}
            </div>

            <div className="flex items-center justify-between border-t pt-4">
              <Button
                variant="ghost"
                onClick={() => (step === 0 ? handleOpenChange(false) : setStep(step - 1))}
                disabled={submitting}
              >
                {step === 0 ? 'Cancel' : (<><ChevronLeft className="h-4 w-4 mr-1" /> Back</>)}
              </Button>
              <div className="flex items-center gap-2">
                <span className="text-xs text-muted-foreground">
                  Step {step + 1} of {STEPS.length}
                </span>
                {isReview ? (
                  <Button onClick={submit} disabled={submitting || (!noScope && !authorized)}>
                    {submitting ? (
                      <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> Creating…</>
                    ) : (
                      <><Check className="h-4 w-4 mr-2" /> Create organization</>
                    )}
                  </Button>
                ) : (
                  <>
                    {['domains', 'ips', 'terms'].includes(STEPS[step].key) && (
                      <Button variant="outline" onClick={() => setStep(step + 1)} disabled={!canAdvance}>
                        Skip
                      </Button>
                    )}
                    <Button onClick={() => setStep(step + 1)} disabled={!canAdvance}>
                      Next <ChevronRight className="h-4 w-4 ml-1" />
                    </Button>
                  </>
                )}
              </div>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Pieces
// ---------------------------------------------------------------------------

function StepIntro({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <h3 className="text-base font-semibold">{title}</h3>
      <p className="text-sm text-muted-foreground">{text}</p>
    </div>
  );
}

function Warning({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-md border border-yellow-600/30 bg-yellow-600/10 p-3 text-sm text-yellow-500">
      <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
      <div>{children}</div>
    </div>
  );
}

function ParsedPreview({
  valid,
  invalid,
  noun,
  primaryFirst,
}: {
  valid: string[];
  invalid: string[];
  noun: string;
  primaryFirst?: boolean;
}) {
  if (!valid.length && !invalid.length) return null;
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-1.5">
        {valid.map((v, i) => (
          <Badge key={v} variant="outline" className="font-mono text-xs">
            {v}
            {primaryFirst && i === 0 && <span className="ml-1 text-[10px] text-primary">primary</span>}
          </Badge>
        ))}
        {invalid.map((v) => (
          <Badge key={`bad-${v}`} variant="critical" className="font-mono text-xs line-through">
            {v}
          </Badge>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">
        {valid.length} valid {noun === 'entry' ? (valid.length === 1 ? 'entry' : 'entries') : `${noun}${valid.length !== 1 ? 's' : ''}`}
        {invalid.length > 0 && <span className="text-destructive"> · {invalid.length} invalid</span>}
      </p>
    </div>
  );
}

function ReviewRow({ label, onEdit, children }: { label: string; onEdit: () => void; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-4 p-3">
      <dt className="w-28 shrink-0 text-muted-foreground">{label}</dt>
      <dd className="min-w-0 flex-1">{children}</dd>
      <button type="button" onClick={onEdit} className="text-xs text-primary hover:underline">
        Edit
      </button>
    </div>
  );
}

function ChipList({ items, empty }: { items: string[]; empty: string }) {
  if (!items.length) return <span className="text-muted-foreground">{empty}</span>;
  const shown = items.slice(0, 12);
  return (
    <div className="flex flex-wrap gap-1">
      {shown.map((i) => (
        <Badge key={i} variant="outline" className="font-mono text-xs">{i}</Badge>
      ))}
      {items.length > shown.length && (
        <span className="text-xs text-muted-foreground">+{items.length - shown.length} more</span>
      )}
    </div>
  );
}

function SuccessView({ result, onClose }: { result: OnboardResult; onClose: () => void }) {
  const stats = [
    { label: 'Domains', value: result.domains_added.length },
    { label: 'IP addresses', value: result.ips_added.length },
    { label: 'Netblocks', value: result.netblocks_added.length },
    { label: 'Search terms', value: result.search_terms.length },
    { label: 'Scans queued', value: result.scans_queued.length },
  ];
  return (
    <div className="space-y-6 py-2">
      <div className="flex flex-col items-center gap-2 text-center">
        <div className="rounded-full bg-primary/10 p-3">
          <PartyPopper className="h-6 w-6 text-primary" />
        </div>
        <h2 className="text-lg font-semibold">{result.organization.name} is set up</h2>
        <p className="text-sm text-muted-foreground">
          {result.scans_queued.length > 0
            ? 'Discovery is running. New assets will appear in the inventory as scans finish.'
            : 'Add assets or start discovery from the organization page.'}
        </p>
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {stats.map((s) => (
          <div key={s.label} className="rounded-lg border p-3 text-center">
            <div className="text-xl font-semibold tabular-nums">{s.value}</div>
            <div className="text-xs text-muted-foreground">{s.label}</div>
          </div>
        ))}
      </div>
      <p className="text-center text-sm text-muted-foreground">
        {result.schedule_id ? 'Port discovery schedule created.' : 'No port discovery schedule was created.'}
      </p>
      <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
        <Button variant="outline" onClick={onClose}>Close</Button>
        {result.schedule_id && (
          <Button variant="outline" asChild>
            <Link href="/schedules">View schedules</Link>
          </Button>
        )}
        <Button asChild>
          <Link href={`/organizations/${result.organization.id}`}>Open organization</Link>
        </Button>
      </div>
    </div>
  );
}
