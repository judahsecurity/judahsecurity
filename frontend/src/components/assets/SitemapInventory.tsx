'use client';

import { useMemo, useRef, useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  FileJson,
  Filter,
  Folder,
  FolderOpen,
  Loader2,
  Search,
  Upload,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { api } from '@/lib/api';
import { PAGE_TYPE_LABEL, SitemapEntryDetail } from '@/components/assets/SitemapEntryDetail';
import { useI18n, tr } from '@/i18n';

export type SitemapNode = {
  kind: string;
  path: string;
  url: string;
  host?: string | null;
  method?: string | null;
  has_secrets?: boolean;
  has_login?: boolean;
  has_sso?: boolean;
  screenshot_count?: number;
  screenshot_id?: number | null;
  http_status?: number | null;
  response_title?: string | null;
  source?: string | null;
  sources?: string[];
  parameters?: string[];
  param_count?: number;
  access?: string | null;
  id?: number | null;
  login_page?: {
    page_type?: string | null;
    captcha?: string | null;
    sso_providers?: string[];
  } | null;
  secret_rules?: string[];
  evidence_count?: number;
};

type OnSelect = (row: SitemapNode) => void;

type FilterKey = 'secrets' | 'login' | 'sso' | 'screenshots' | 'response';

const FILTERS: { key: FilterKey; label: string }[] = [
  { key: 'secrets', get label() { return tr('common.secrets'); } },
  { key: 'login', get label() { return tr('common.login'); } },
  { key: 'sso', label: 'SSO' },
  { key: 'screenshots', get label() { return tr('nav.screenshots'); } },
  { key: 'response', get label() { return tr('common.response'); } },
];

function matchesFilters(row: SitemapNode, active: Set<FilterKey>) {
  if (active.size === 0) return true;
  if (active.has('secrets') && !row.has_secrets) return false;
  if (active.has('login') && !row.has_login) return false;
  if (active.has('sso') && !row.has_sso) return false;
  if (active.has('screenshots') && !(row.screenshot_count && row.screenshot_count > 0)) return false;
  if (active.has('response') && row.http_status == null) return false;
  return true;
}

function Flag({ on }: { on?: boolean }) {
  if (!on) {
    return <span className="text-muted-foreground/40">—</span>;
  }
  return (
    <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-400">
      <Check className="h-3 w-3" />
    </span>
  );
}

function LoginFlag({ row }: { row: SitemapNode }) {
  const type = row.login_page?.page_type;
  if (row.has_login && type) {
    return (
      <Badge variant="outline" className="h-5 border-emerald-500/30 px-1.5 text-[10px] text-emerald-400">
        {PAGE_TYPE_LABEL[type] || type}
      </Badge>
    );
  }
  return <Flag on={row.has_login} />;
}

function SecretsFlag({ row }: { row: SitemapNode }) {
  const { t } = useI18n();
  if (!row.has_secrets) return <Flag on={false} />;
  const rules = row.secret_rules || [];
  return (
    <span title={rules.length ? rules.join(', ') : t('sitemapInventory.secretLikePathOrContent')}>
      <Flag on />
    </span>
  );
}

function statusClass(status?: number | null) {
  if (status == null) return 'text-muted-foreground';
  if (status >= 200 && status < 300) return 'text-emerald-400';
  if (status >= 300 && status < 400) return 'text-sky-400';
  if (status >= 400 && status < 500) return 'text-amber-400';
  return 'text-red-400';
}

function accessLabel(access?: string | null) {
  if (access === 'auth_required') return 'Auth Required';
  if (access === 'no_auth') return 'No Auth';
  return 'Unknown';
}

function relativeCaptured(iso?: string | null) {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const sec = Math.max(0, (Date.now() - t) / 1000);
  if (sec < 60) return 'just now';
  if (sec < 3600) {
    const n = Math.floor(sec / 60);
    return `${n} minute${n === 1 ? '' : 's'} ago`;
  }
  if (sec < 86400) {
    const n = Math.floor(sec / 3600);
    return `${n} hour${n === 1 ? '' : 's'} ago`;
  }
  const n = Math.floor(sec / 86400);
  return `${n} day${n === 1 ? '' : 's'} ago`;
}

function RestApiTable({
  rows,
  summary,
  specs,
  assetId,
  primaryHost,
  onSelect,
}: {
  rows: SitemapNode[];
  summary?: Record<string, any>;
  specs?: Array<Record<string, any>>;
  assetId?: number;
  primaryHost?: string;
  onSelect?: OnSelect;
}) {
  const { t } = useI18n();
  const [methodFilter, setMethodFilter] = useState<string | null>(null);
  const [accessFilter, setAccessFilter] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [collapsed, setCollapsed] = useState(false);

  const filtered = rows.filter((row) => {
    if (methodFilter && (row.method || 'GET') !== methodFilter) return false;
    if (accessFilter && (row.access || 'unknown') !== accessFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      if (
        !(row.path || '').toLowerCase().includes(q) &&
        !(row.url || '').toLowerCase().includes(q) &&
        !(row.host || '').toLowerCase().includes(q)
      ) {
        return false;
      }
    }
    return true;
  });

  const downloadYaml = async () => {
    if (!assetId) return;
    try {
      const blob = await api.downloadAssetOpenapi(assetId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'openapi.yaml';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      // 404 when nothing is stored yet
    }
  };

  const viewSpec = async () => {
    if (!assetId) return;
    const remote = specs?.[0]?.url;
    if (remote && !specs?.[0]?.has_spec) {
      window.open(String(remote), '_blank');
      return;
    }
    try {
      const body = await api.getAssetApiSpec(assetId, 0);
      const blob = new Blob([JSON.stringify(body, null, 2)], { type: 'application/json' });
      window.open(URL.createObjectURL(blob), '_blank');
    } catch {
      if (remote) window.open(String(remote), '_blank');
    }
  };

  if (rows.length === 0 && !(specs && specs.length)) return null;

  const discovered = summary?.discovered_by || rows[0]?.source || 'vespasian';

  return (
    <Card>
      <CardHeader className="py-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <CardTitle className="text-base">{t('sitemapInventory.restApiEndpoints')}</CardTitle>
            <CardDescription>
              {t('common.discoveredBy')} {discovered}
              {summary?.last_captured ? ' ' + t('sitemapInventory.lastCaptured', { last_captured: relativeCaptured(summary.last_captured) }) : ''}
            </CardDescription>
            <div className="flex flex-wrap gap-2 mt-2 text-xs text-muted-foreground">
              <span>{summary?.endpoint_count ?? rows.length} {t('common.endpoints')}</span>
              <span>· {summary?.method_count ?? new Set(rows.map((r) => r.method)).size} {t('common.methods')}</span>
              <span>· {summary?.unauthenticated_count ?? 0} {t('common.unauthenticated2')}</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {assetId && (
              <>
                <Button variant="outline" size="sm" onClick={downloadYaml}>
                  <Download className="h-3.5 w-3.5 mr-1.5" />
                  {t('sitemapInventory.downloadOpenapiYaml')}
                </Button>
                <Button variant="outline" size="sm" onClick={viewSpec}>
                  <FileJson className="h-3.5 w-3.5 mr-1.5" />
                  {t('common.viewSpec')}
                </Button>
              </>
            )}
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setCollapsed((v) => !v)}>
              {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </Button>
          </div>
        </div>
      </CardHeader>
      {!collapsed && (
        <CardContent className="pt-0 space-y-3">
          <div className="flex flex-wrap gap-2">
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t('common.searchEndpoints')}
              className="max-w-xs h-8"
            />
            {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
              <Button
                key={m}
                size="sm"
                variant={methodFilter === m ? 'default' : 'outline'}
                className="h-8"
                onClick={() => setMethodFilter((cur) => (cur === m ? null : m))}
              >
                {m}
              </Button>
            ))}
            <Button
              size="sm"
              variant={accessFilter === 'no_auth' ? 'default' : 'outline'}
              className="h-8"
              onClick={() => setAccessFilter((cur) => (cur === 'no_auth' ? null : 'no_auth'))}
            >
              {t('common.noAuth')}
            </Button>
            <Button
              size="sm"
              variant={accessFilter === 'auth_required' ? 'default' : 'outline'}
              className="h-8"
              onClick={() => setAccessFilter((cur) => (cur === 'auth_required' ? null : 'auth_required'))}
            >
              {t('common.authRequired')}
            </Button>
          </div>
          <div className="rounded-md border border-border max-h-[480px] overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-24">{t('common.method')}</TableHead>
                  <TableHead>{t('common.path')}</TableHead>
                  <TableHead className="w-28">{t('common.parameters')}</TableHead>
                  <TableHead className="w-32">{t('common.access2')}</TableHead>
                  <TableHead className="w-24">{t('common.response')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="text-center text-sm text-muted-foreground py-6">
                      {t('sitemapInventory.noEndpointsMatchTheCurrent')}
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((row, idx) => (
                  <TableRow
                    key={`${row.method}-${row.host}-${row.path}-${idx}`}
                    className={cn(onSelect && 'cursor-pointer')}
                    onClick={() => onSelect?.(row)}
                  >
                    <TableCell className="font-mono text-xs">{row.method || 'GET'}</TableCell>
                    <TableCell className="max-w-0 font-mono text-xs">
                      <div className="truncate" title={row.url}>
                        {row.host && primaryHost && row.host !== primaryHost && (
                          <span className="text-muted-foreground">{row.host}</span>
                        )}
                        {row.path}
                      </div>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {t('sitemapInventory.param', { value: row.param_count ?? row.parameters?.length ?? 0 })}
                    </TableCell>
                    <TableCell className="text-xs">{accessLabel(row.access)}</TableCell>
                    <TableCell className={cn('font-mono text-xs', statusClass(row.http_status))}>
                      {row.http_status ?? '—'}
                    </TableCell>
                  </TableRow>
                ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      )}
    </Card>
  );
}

type TreeLeaf = { row: SitemapNode; label: string };

type TreeFolder = {
  name: string;
  key: string;
  folders: Map<string, TreeFolder>;
  leaves: TreeLeaf[];
  count: number;
  secrets: boolean;
  login: boolean;
  sso: boolean;
  screenshots: number;
};

function newFolder(name: string, key: string): TreeFolder {
  return { name, key, folders: new Map(), leaves: [], count: 0, secrets: false, login: false, sso: false, screenshots: 0 };
}

/** Group paths into folders by segment: /kb/index.php?x → kb/ › index.php?x */
function buildTree(rows: SitemapNode[]): TreeFolder {
  const root = newFolder('/', '');
  for (const row of rows) {
    const raw = row.path || '/';
    const q = raw.indexOf('?');
    const pathOnly = q >= 0 ? raw.slice(0, q) : raw;
    const query = q >= 0 ? raw.slice(q) : '';
    const segs = pathOnly.split('/').filter(Boolean);
    // A trailing slash means the row is the folder's own index page.
    const isIndex = pathOnly.endsWith('/') || segs.length === 0;
    const folderSegs = isIndex ? segs : segs.slice(0, -1);
    let node = root;
    const chain: TreeFolder[] = [root];
    for (const seg of folderSegs) {
      const key = `${node.key}/${seg}`;
      let next = node.folders.get(seg);
      if (!next) {
        next = newFolder(seg, key);
        node.folders.set(seg, next);
      }
      node = next;
      chain.push(node);
    }
    node.leaves.push({ row, label: isIndex ? `/${query}` : `${segs[segs.length - 1]}${query}` });
    for (const f of chain) {
      f.count += 1;
      f.secrets = f.secrets || !!row.has_secrets;
      f.login = f.login || !!row.has_login;
      f.sso = f.sso || !!row.has_sso;
      f.screenshots += row.screenshot_count || 0;
    }
  }
  return root;
}

function allFolderKeys(node: TreeFolder, out: string[] = []): string[] {
  node.folders.forEach((f) => {
    out.push(f.key);
    allFolderKeys(f, out);
  });
  return out;
}

const indent = (depth: number) => ({ paddingLeft: `${0.75 + depth * 1.1}rem` });

function TreeRows({
  node,
  depth,
  expanded,
  toggle,
  onSelect,
}: {
  node: TreeFolder;
  depth: number;
  expanded: Set<string>;
  toggle: (key: string) => void;
  onSelect: OnSelect;
}) {
  const folders = Array.from(node.folders.values()).sort((a, b) => a.name.localeCompare(b.name));
  const leaves = [...node.leaves].sort((a, b) => a.label.localeCompare(b.label));
  return (
    <>
      {folders.map((f) => {
        const open = expanded.has(f.key);
        return (
          <FolderRow key={f.key} f={f} depth={depth} open={open} toggle={toggle}>
            {open && (
              <TreeRows node={f} depth={depth + 1} expanded={expanded} toggle={toggle} onSelect={onSelect} />
            )}
          </FolderRow>
        );
      })}
      {leaves.map(({ row, label }, idx) => (
        <TableRow
          key={`${row.id ?? row.path}-${idx}`}
          className="cursor-pointer"
          onClick={() => onSelect(row)}
        >
          <TableCell className="max-w-0 font-mono text-xs" style={indent(depth)}>
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="w-3.5 shrink-0" />
              <span className="max-w-full shrink-0 truncate" title={row.url}>{label}</span>
              {row.response_title && (
                <span className="hidden min-w-0 truncate text-muted-foreground lg:inline">— {row.response_title}</span>
              )}
            </div>
          </TableCell>
          <TableCell className="text-center"><SecretsFlag row={row} /></TableCell>
          <TableCell className="text-center"><LoginFlag row={row} /></TableCell>
          <TableCell className="text-center"><Flag on={row.has_sso} /></TableCell>
          <TableCell className="text-center">
            {(row.screenshot_count || 0) > 0 ? (
              <span className="text-xs tabular-nums">{row.screenshot_count}</span>
            ) : (
              <span className="text-muted-foreground/40">—</span>
            )}
          </TableCell>
          <TableCell className={cn('text-center font-mono text-xs tabular-nums', statusClass(row.http_status))}>
            {row.http_status ?? '—'}
          </TableCell>
        </TableRow>
      ))}
    </>
  );
}

function FolderRow({
  f,
  depth,
  open,
  toggle,
  children,
}: {
  f: TreeFolder;
  depth: number;
  open: boolean;
  toggle: (key: string) => void;
  children?: React.ReactNode;
}) {
  return (
    <>
      <TableRow className="cursor-pointer bg-muted/10 hover:bg-muted/30" onClick={() => toggle(f.key)}>
        <TableCell className="font-mono text-xs" style={indent(depth)}>
          <div className="flex items-center gap-1.5">
            {open ? <ChevronDown className="h-3.5 w-3.5 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0" />}
            {open ? (
              <FolderOpen className="h-3.5 w-3.5 shrink-0 text-sky-400" />
            ) : (
              <Folder className="h-3.5 w-3.5 shrink-0 text-sky-400" />
            )}
            <span>{f.name}</span>
            <span className="text-muted-foreground">({f.count})</span>
          </div>
        </TableCell>
        <TableCell className="text-center"><Flag on={f.secrets} /></TableCell>
        <TableCell className="text-center"><Flag on={f.login} /></TableCell>
        <TableCell className="text-center"><Flag on={f.sso} /></TableCell>
        <TableCell className="text-center">
          {f.screenshots > 0 ? <span className="text-xs tabular-nums">{f.screenshots}</span> : <span className="text-muted-foreground/40">—</span>}
        </TableCell>
        <TableCell />
      </TableRow>
      {children}
    </>
  );
}

function SitemapTree({
  rows,
  onSelect,
  forceExpand,
}: {
  rows: SitemapNode[];
  onSelect: OnSelect;
  forceExpand: boolean;
}) {
  const { t } = useI18n();
  const [collapsed, setCollapsed] = useState(false);
  const tree = useMemo(() => buildTree(rows), [rows]);
  const allKeys = useMemo(() => allFolderKeys(tree), [tree]);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const effective = forceExpand ? new Set(allKeys) : expanded;

  const toggle = (key: string) =>
    setExpanded((prev) => {
      const next = new Set(forceExpand ? allKeys : prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  return (
    <Card>
      <CardHeader className="py-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <CardTitle className="text-base">{t('sitemapInventory.sitemap', { rowsCount: rows.length })}</CardTitle>
            <CardDescription>{t('sitemapInventory.selectAPathForLogin')}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {allKeys.length > 0 && (
              <>
                <Button variant="ghost" size="sm" onClick={() => setExpanded(new Set(allKeys))}>{t('common.showAll')}</Button>
                <Button variant="ghost" size="sm" onClick={() => setExpanded(new Set())}>{t('common.collapseAll')}</Button>
              </>
            )}
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setCollapsed((v) => !v)}>
              {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </Button>
          </div>
        </div>
      </CardHeader>
      {!collapsed && (
        <CardContent className="pt-0">
          {rows.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">{t('sitemapInventory.noneDiscoveredYet')}</p>
          ) : (
            <div className="max-h-[560px] overflow-auto rounded-md border border-border">
              <Table className="table-fixed">
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('common.path')}</TableHead>
                    <TableHead className="w-20 text-center">{t('common.secrets')}</TableHead>
                    <TableHead className="w-28 text-center">{t('common.login')}</TableHead>
                    <TableHead className="w-16 text-center">SSO</TableHead>
                    <TableHead className="w-24 text-center">{t('nav.screenshots')}</TableHead>
                    <TableHead className="w-24 text-center">{t('common.response')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  <TreeRows node={tree} depth={0} expanded={effective} toggle={toggle} onSelect={onSelect} />
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      )}
    </Card>
  );
}

function ExternalTable({ rows, onSelect }: { rows: SitemapNode[]; onSelect: OnSelect }) {
  const { t } = useI18n();
  const [collapsed, setCollapsed] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const visible = showAll ? rows : rows.slice(0, 200);

  return (
    <Card>
      <CardHeader className="py-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <CardTitle className="text-base">{t('sitemapInventory.externalUrls', { rowsCount: rows.length })}</CardTitle>
            <CardDescription>{t('sitemapInventory.otherHostsThisApplicationLinks')}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {rows.length > 200 && (
              <Button variant="ghost" size="sm" onClick={() => setShowAll((v) => !v)}>
                {showAll ? t('common.collapseAll') : t('common.showAll')}
              </Button>
            )}
            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setCollapsed((v) => !v)}>
              {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </Button>
          </div>
        </div>
      </CardHeader>
      {!collapsed && (
        <CardContent className="pt-0">
          {rows.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">{t('sitemapInventory.noneDiscoveredYet')}</p>
          ) : (
            <div className="max-h-[480px] overflow-auto rounded-md border border-border">
              <Table className="table-fixed">
                <TableHeader>
                  <TableRow>
                    <TableHead>URL</TableHead>
                    <TableHead className="w-20 text-center">{t('common.secrets')}</TableHead>
                    <TableHead className="w-28 text-center">{t('common.login')}</TableHead>
                    <TableHead className="w-16 text-center">SSO</TableHead>
                    <TableHead className="w-24 text-center">{t('nav.screenshots')}</TableHead>
                    <TableHead className="w-24 text-center">{t('common.response')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {[...visible].sort((a, b) => (a.url || '').localeCompare(b.url || '')).map((row, idx) => (
                    <TableRow key={`${row.id ?? row.url}-${idx}`} className="cursor-pointer" onClick={() => onSelect(row)}>
                      <TableCell className="max-w-0 font-mono text-xs">
                        <div className="truncate" title={row.url}>{row.url || row.path}</div>
                      </TableCell>
                      <TableCell className="text-center"><SecretsFlag row={row} /></TableCell>
                      <TableCell className="text-center"><LoginFlag row={row} /></TableCell>
                      <TableCell className="text-center"><Flag on={row.has_sso} /></TableCell>
                      <TableCell className="text-center">
                        {(row.screenshot_count || 0) > 0 ? (
                          <span className="text-xs tabular-nums">{row.screenshot_count}</span>
                        ) : (
                          <span className="text-muted-foreground/40">—</span>
                        )}
                      </TableCell>
                      <TableCell className={cn('text-center font-mono text-xs tabular-nums', statusClass(row.http_status))}>
                        {row.http_status ?? '—'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {!showAll && rows.length > 200 && (
            <p className="mt-2 text-xs text-muted-foreground">{t('sitemapInventory.showing200OfUseShow', { rowsCount: rows.length })}</p>
          )}
        </CardContent>
      )}
    </Card>
  );
}

function ImportEvidenceButton({ assetId, onImported }: { assetId: number; onImported?: () => void }) {
  const { t } = useI18n();
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const onFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setBusy(true);
    setMessage(null);
    let ok = 0;
    let logins = 0;
    let secrets = 0;
    const errors: string[] = [];
    for (const file of Array.from(files)) {
      try {
        const capture = JSON.parse(await file.text());
        const res = await api.importSitemapEvidence({ capture, asset_id: assetId });
        ok += 1;
        logins += res.login_pages || 0;
        secrets += res.secrets || 0;
      } catch (err: any) {
        errors.push(`${file.name}: ${err?.response?.data?.detail || err?.message || 'failed'}`);
      }
    }
    setBusy(false);
    if (input.current) input.current.value = '';
    setMessage(
      [
        ok ? `Imported ${ok} capture${ok === 1 ? '' : 's'} · ${logins} login page${logins === 1 ? '' : 's'} · ${secrets} secret match${secrets === 1 ? '' : 'es'}` : '',
        ...errors,
      ].filter(Boolean).join(' — '),
    );
    if (ok) onImported?.();
  };

  return (
    <div className="flex items-center gap-2">
      <input
        ref={input}
        type="file"
        accept="application/json,.json"
        multiple
        className="hidden"
        onChange={(e) => onFiles(e.target.files)}
      />
      <Button variant="outline" size="sm" className="h-8" disabled={busy} onClick={() => input.current?.click()}>
        {busy ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : <Upload className="mr-1.5 h-3.5 w-3.5" />}
        {t('common.importCapture')}
      </Button>
      {message && <span className="text-xs text-muted-foreground">{message}</span>}
    </div>
  );
}

function mostCommonHost(rows: SitemapNode[]) {
  const counts = new Map<string, number>();
  for (const r of rows) if (r.host) counts.set(r.host, (counts.get(r.host) || 0) + 1);
  let best: string | undefined;
  let n = 0;
  counts.forEach((c, h) => {
    if (c > n) {
      best = h;
      n = c;
    }
  });
  return best;
}

export function SitemapInventory({
  sitemap = [],
  restApi = [],
  external = [],
  filters,
  restSummary,
  apiSpecs,
  assetId,
  onChanged,
}: {
  sitemap?: SitemapNode[];
  restApi?: SitemapNode[];
  external?: SitemapNode[];
  filters?: Record<string, number>;
  restSummary?: Record<string, any>;
  apiSpecs?: Array<Record<string, any>>;
  assetId?: number;
  onChanged?: () => void;
}) {
  const { t } = useI18n();
  const [query, setQuery] = useState('');
  const [active, setActive] = useState<Set<FilterKey>>(new Set());
  const [selected, setSelected] = useState<SitemapNode | null>(null);

  const toggle = (key: FilterKey) => {
    setActive((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const apply = (rows: SitemapNode[]) => {
    const q = query.trim().toLowerCase();
    return rows.filter((row) => {
      if (!matchesFilters(row, active)) return false;
      if (!q) return true;
      return (
        (row.path || '').toLowerCase().includes(q) ||
        (row.url || '').toLowerCase().includes(q) ||
        (row.host || '').toLowerCase().includes(q) ||
        (row.response_title || '').toLowerCase().includes(q)
      );
    });
  };

  const sitemapRows = useMemo(() => apply(sitemap), [sitemap, query, active]); // eslint-disable-line react-hooks/exhaustive-deps
  const externalRows = useMemo(() => apply(external), [external, query, active]); // eslint-disable-line react-hooks/exhaustive-deps
  const primaryHost = useMemo(() => mostCommonHost(sitemap.length ? sitemap : restApi), [sitemap, restApi]);
  const filtering = query.trim().length > 0 || active.size > 0;

  const total = sitemap.length + restApi.length + external.length;
  if (total === 0) {
    if (!assetId) return null;
    return (
      <Card>
        <CardHeader className="py-4">
          <CardTitle className="text-base">{t('common.sitemap')}</CardTitle>
          <CardDescription>
            {t('sitemapInventory.noPathsYetRunA')}{'{"requests": [...]}'}).
          </CardDescription>
        </CardHeader>
        <CardContent className="pt-0">
          <ImportEvidenceButton assetId={assetId} onImported={onChanged} />
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div className="relative max-w-md flex-1">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('sitemapInventory.searchSitemapPaths')}
            className="pl-9"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Filter className="h-4 w-4 text-muted-foreground" />
          {FILTERS.map((f) => (
            <Button
              key={f.key}
              size="sm"
              variant={active.has(f.key) ? 'default' : 'outline'}
              className="h-8"
              onClick={() => toggle(f.key)}
            >
              {f.label}
              {typeof filters?.[f.key] === 'number' && (
                <Badge variant="secondary" className="ml-1.5 h-5 px-1.5 text-[10px]">
                  {filters[f.key]}
                </Badge>
              )}
            </Button>
          ))}
          {assetId && <ImportEvidenceButton assetId={assetId} onImported={onChanged} />}
        </div>
      </div>

      <SitemapTree rows={sitemapRows} onSelect={setSelected} forceExpand={filtering} />
      <RestApiTable
        rows={restApi}
        summary={restSummary}
        specs={apiSpecs}
        assetId={assetId}
        primaryHost={primaryHost}
        onSelect={setSelected}
      />
      <ExternalTable rows={externalRows} onSelect={setSelected} />

      {assetId && (
        <SitemapEntryDetail assetId={assetId} row={selected} onClose={() => setSelected(null)} />
      )}
    </div>
  );
}
