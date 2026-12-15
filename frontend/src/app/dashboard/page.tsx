'use client';

import { useEffect, useState, useMemo, useCallback } from 'react';
import dynamic from 'next/dynamic';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Globe,
  Shield,
  AlertTriangle,
  Camera,
  Activity,
  TrendingUp,
  TrendingDown,
  ArrowRight,
  RefreshCw,
  Network,
  CheckCircle,
  XCircle,
  Clock,
  Target,
  Zap,
  BarChart3,
  AlertCircle,
  Flame,
  Sparkles,
} from 'lucide-react';
import { api } from '@/lib/api';
import { useI18n, useT, type MessageKey } from '@/i18n';
import { severityKey } from '@/i18n/labels';
import { EmptyState } from '@/components/ui/empty-state';
import Link from 'next/link';
import { useToast } from '@/hooks/use-toast';
import { LaunchAssessmentDialog } from '@/components/agent/LaunchAssessmentDialog';
import {
  WhatMattersNow,
  type FeedEngagement,
  type PriorityPath,
} from '@/components/dashboard/WhatMattersNow';

const WorldMap = dynamic(
  () => import('@/components/map/WorldMap').then((m) => m.WorldMap),
  {
    ssr: false,
    loading: () => <MapLoading />,
  }
);

function MapLoading() {
  const t = useT();
  return (
    <div className="flex items-center justify-center h-[420px] text-muted-foreground text-sm">
      {t('dashboard.loadingMap')}
    </div>
  );
}

const ValueFunnelSection = dynamic(
  () => import('@/components/dashboard/ValueFunnelCard').then((m) => m.ValueFunnelSection),
  { ssr: false }
);

type FindingsGroupBy =
  | 'severity'
  | 'status'
  | 'organization'
  | 'country'
  | 'asset_type'
  | 'root_domain';

const FINDINGS_GROUP_OPTIONS: { value: FindingsGroupBy; label: MessageKey }[] = [
  { value: 'severity', label: 'dashboard.breakdown.group.severity' },
  { value: 'status', label: 'dashboard.breakdown.group.status' },
  { value: 'organization', label: 'dashboard.breakdown.group.organization' },
  { value: 'country', label: 'dashboard.breakdown.group.country' },
  { value: 'asset_type', label: 'dashboard.breakdown.group.assetType' },
  { value: 'root_domain', label: 'dashboard.breakdown.group.rootDomain' },
];

const GROUP_BAR_COLORS = [
  'bg-red-600',
  'bg-orange-500',
  'bg-yellow-500',
  'bg-green-500',
  'bg-blue-500',
  'bg-purple-500',
  'bg-cyan-500',
  'bg-pink-500',
];

interface DashboardStats {
  total_assets: number;
  total_vulnerabilities: number;  // Excludes info
  total_all_vulnerabilities: number;  // Includes info
  info_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  total_organizations: number;
  recent_scans: number;
}

interface NetblockStats {
  total_netblocks: number;
  owned_netblocks: number;
  in_scope_netblocks: number;
  total_ips: number;
  owned_ips: number;
  in_scope_ips: number;
  scanned_netblocks: number;
  unscanned_netblocks: number;
}

interface RemediationStats {
  period_days: number;
  new_findings: number;
  resolved_findings: number;
  resolution_rate: number;
  avg_resolution_time_days: number | null;
  mttr_days: number | null;
  open_critical: number;
  open_high: number;
  overdue_count: number;
}

interface DelphiPriorityFinding {
  vulnerability_id: number;
  cve_id: string;
  title: string | null;
  severity: string;
  asset_value: string | null;
  priority: 'critical' | 'high' | 'medium' | 'low' | 'none';
  priority_reason?: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  on_kev: boolean;
  ransomware: boolean;
}

interface DelphiStatus {
  enabled: boolean;
  kev_entries: number;
  epss_entries: number;
  epss_score_date?: string | null;
  refresh_hours: number;
  last_loaded?: string | null;
}

interface ExposureStats {
  total_exposure_score: number;
  assets_with_vulnerabilities: number;
  total_assets: number;
  exposure_percentage: number;
  severity_distribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  top_vulnerable_assets: Array<{
    asset_id: number;
    asset_name: string;
    asset_value: string;
    vulnerability_count: number;
    asset_type: string;
  }>;
  exposure_trend: 'increasing' | 'decreasing' | 'stable';
}

interface PostureDriver {
  finding_id: number;
  title: string;
  severity: string;
  status: string;
  asset_name: string;
  age_days: number;
  overdue: boolean;
  deduction: number;
}

interface PostureGrade {
  enabled: boolean;
  rating_status: 'rated' | 'pending' | 'unrated' | 'disabled';
  score: number | null;
  grade: 'A' | 'B' | 'C' | 'D' | 'F' | null;
  confidence: 'high' | 'medium' | 'low' | null;
  reason_code?: string | null;
  cap_reason?: string | null;
  eligible_finding_count: number;
  active_external_asset_count: number;
  coverage_percentage: number;
  top_drivers: PostureDriver[];
  calculated_at: string;
}

const GRADE_STYLES: Record<string, { text: string; border: string; background: string }> = {
  A: { text: 'text-green-400', border: 'border-green-500/40', background: 'bg-green-500/10' },
  B: { text: 'text-lime-400', border: 'border-lime-500/40', background: 'bg-lime-500/10' },
  C: { text: 'text-yellow-400', border: 'border-yellow-500/40', background: 'bg-yellow-500/10' },
  D: { text: 'text-orange-400', border: 'border-orange-500/40', background: 'bg-orange-500/10' },
  F: { text: 'text-red-400', border: 'border-red-500/40', background: 'bg-red-500/10' },
};

function postureEmptyMessage(reason?: string | null): MessageKey {
  if (reason === 'NO_ACTIVE_ASSETS') return 'dashboard.posture.empty.noActiveAssets';
  if (reason === 'NO_COMPLETED_SCAN') return 'dashboard.posture.empty.noCompletedScan';
  if (reason === 'STALE_SCAN') return 'dashboard.posture.empty.staleScan';
  if (reason === 'SCAN_IN_PROGRESS') return 'dashboard.posture.empty.scanInProgress';
  return 'dashboard.posture.empty.default';
}

function capMessage(reason?: string | null): MessageKey | null {
  if (reason === 'CRITICAL_CAP') return 'dashboard.posture.cap.critical';
  if (reason === 'HIGH_COUNT_CAP') return 'dashboard.posture.cap.highCount';
  if (reason === 'MULTIPLE_CRITICAL_CAP') return 'dashboard.posture.cap.multipleCritical';
  if (reason === 'CRITICAL_HIGH_CAP') return 'dashboard.posture.cap.criticalHigh';
  if (reason === 'SEVERE_CRITICAL_CAP' || reason === 'SEVERE_MIXED_CAP') {
    return 'dashboard.posture.cap.severe';
  }
  return null;
}

const CONFIDENCE_KEYS: Record<'high' | 'medium' | 'low', MessageKey> = {
  high: 'dashboard.posture.confidence.high',
  medium: 'dashboard.posture.confidence.medium',
  low: 'dashboard.posture.confidence.low',
};

const RATING_STATUS_KEYS: Record<PostureGrade['rating_status'], MessageKey> = {
  rated: 'dashboard.posture.status.rated',
  pending: 'dashboard.posture.status.pending',
  unrated: 'dashboard.posture.status.unrated',
  disabled: 'dashboard.posture.status.disabled',
};

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [netblockStats, setNetblockStats] = useState<NetblockStats | null>(null);
  const [remediationStats, setRemediationStats] = useState<RemediationStats | null>(null);
  const [exposureStats, setExposureStats] = useState<ExposureStats | null>(null);
  const [postureGrade, setPostureGrade] = useState<PostureGrade | null>(null);
  const [loading, setLoading] = useState(true);
  const [mapLoading, setMapLoading] = useState(true);
  const [recentVulns, setRecentVulns] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [delphiPriorities, setDelphiPriorities] = useState<DelphiPriorityFinding[]>([]);
  const [delphiStatus, setDelphiStatus] = useState<DelphiStatus | null>(null);
  const [findingsGroupBy, setFindingsGroupBy] = useState<FindingsGroupBy>('severity');
  const [findingsGroups, setFindingsGroups] = useState<Array<{ key: string; label: string; count: number }>>([]);
  const [groupsLoading, setGroupsLoading] = useState(false);
  const [attackPaths, setAttackPaths] = useState<PriorityPath[]>([]);
  const [engagements, setEngagements] = useState<FeedEngagement[]>([]);
  const [pathsLoading, setPathsLoading] = useState(true);
  const { toast } = useToast();
  const { t, formatNumber, formatPercent } = useI18n();
  const severityLabel = (value: string | null | undefined) => {
    const key = severityKey(value);
    return key ? t(key) : value || t('common.unknown');
  };

  const syncFindingsGroups = useCallback((vulnSummary: any, groupBy: FindingsGroupBy) => {
    if (Array.isArray(vulnSummary.groups) && vulnSummary.groups.length > 0) {
      setFindingsGroups(vulnSummary.groups);
      return;
    }
    if (groupBy === 'severity' && vulnSummary.by_severity) {
      setFindingsGroups(
        ['critical', 'high', 'medium', 'low'].map((k) => ({
          key: k,
          label: k.charAt(0).toUpperCase() + k.slice(1),
          count: vulnSummary.by_severity[k] || 0,
        }))
      );
      return;
    }
    setFindingsGroups([]);
  }, []);

  const fetchFindingsGrouped = useCallback(async (groupBy: FindingsGroupBy) => {
    setGroupsLoading(true);
    try {
      const vulnSummary = await api.getVulnerabilitiesSummary(undefined, groupBy);
      setStats((prev) => ({
        total_assets: prev?.total_assets || 0,
        total_organizations: prev?.total_organizations || 0,
        recent_scans: prev?.recent_scans || 0,
        total_vulnerabilities: vulnSummary.total || 0,
        total_all_vulnerabilities: vulnSummary.total_all || vulnSummary.total || 0,
        info_count: vulnSummary.info_count || vulnSummary.by_severity?.info || 0,
        critical_count: vulnSummary.by_severity?.critical || 0,
        high_count: vulnSummary.by_severity?.high || 0,
        medium_count: vulnSummary.by_severity?.medium || 0,
        low_count: vulnSummary.by_severity?.low || 0,
      }));
      syncFindingsGroups(vulnSummary, groupBy);
    } catch (error) {
      console.error('Failed to fetch grouped findings summary:', error);
    } finally {
      setGroupsLoading(false);
    }
  }, [syncFindingsGroups]);

  const fetchDashboardData = useCallback(async () => {
    setLoading(true);
    setMapLoading(true);
    try {
      // Fast path: aggregates first so cards paint without waiting on the map payload
      const [vulnSummary, assetSummary, orgs, vulns, nbSummary, remediationData, exposureData, delphiPrios, delphiStat, postureData] =
        await Promise.all([
          api.getVulnerabilitiesSummary(undefined, findingsGroupBy),
          api.getAssetsSummary(),
          api.getOrganizations({ limit: 100 }),
          api.getVulnerabilities({ limit: 5 }),
          api.getNetblockSummary().catch(() => null),
          api.getRemediationEfficiency(30).catch(() => null),
          api.getVulnerabilityExposure().catch(() => null),
          api.getDelphiPriorities(10, false).catch(() => []),
          api.getDelphiStatus().catch(() => null),
          api.getPostureGrade().catch(() => null),
        ]);

      setStats({
        total_assets: assetSummary.total || 0,
        total_organizations: Array.isArray(orgs) ? orgs.length : 0,
        recent_scans: 0,
        total_vulnerabilities: vulnSummary.total || 0,
        total_all_vulnerabilities: vulnSummary.total_all || vulnSummary.total || 0,
        info_count: vulnSummary.info_count || vulnSummary.by_severity?.info || 0,
        critical_count: vulnSummary.by_severity?.critical || 0,
        high_count: vulnSummary.by_severity?.high || 0,
        medium_count: vulnSummary.by_severity?.medium || 0,
        low_count: vulnSummary.by_severity?.low || 0,
      });
      syncFindingsGroups(vulnSummary, findingsGroupBy);

      if (nbSummary) setNetblockStats(nbSummary);
      if (remediationData) setRemediationStats(remediationData);
      if (exposureData) setExposureStats(exposureData);
      setPostureGrade(postureData?.enabled ? postureData : null);
      setRecentVulns(vulns.items || vulns || []);
      setDelphiPriorities(Array.isArray(delphiPrios) ? delphiPrios : []);
      setDelphiStatus(delphiStat);
      setLoading(false);

      // Attack paths are org-scoped; superusers without an org fall back to the first one.
      (async () => {
        try {
          let ws;
          try {
            ws = await api.getAttackWorkspace();
          } catch {
            const firstOrg = Array.isArray(orgs) ? orgs[0]?.id : undefined;
            ws = firstOrg ? await api.getAttackWorkspace(firstOrg) : null;
          }
          setAttackPaths(Array.isArray(ws?.paths) ? ws.paths : []);
          setEngagements(Array.isArray(ws?.red_team) ? ws.red_team : []);
        } catch (error) {
          console.error('Failed to fetch attack paths:', error);
        } finally {
          setPathsLoading(false);
        }
      })();

      // Slow path: lean geo markers (does not block stats)
      try {
        const geoAssetsData = await api.getGeoAssets({ limit: 5000 });
        setAssets(geoAssetsData.items || []);
      } catch (error) {
        console.error('Failed to fetch geo assets:', error);
        setAssets([]);
      } finally {
        setMapLoading(false);
      }
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
      setLoading(false);
      setMapLoading(false);
      // The attack-path load is started after the aggregates succeed; if they
      // failed it never ran, so clear its spinner too instead of "Loading…" forever.
      setPathsLoading(false);
    }
  }, [syncFindingsGroups, findingsGroupBy]);

  // Transform lean geo assets for WorldMap
  const mapAssets = useMemo(() => {
    return assets
      .filter((a: any) => {
        const lat = a.latitude;
        const lng = a.longitude;
        const hasValidLat = lat !== null && lat !== undefined && lat !== '' && !isNaN(parseFloat(lat));
        const hasValidLng = lng !== null && lng !== undefined && lng !== '' && !isNaN(parseFloat(lng));
        return hasValidLat && hasValidLng;
      })
      .map((a: any) => {
        const maxSeverity: 'critical' | 'high' | 'medium' | 'low' | null =
          (a.critical_vuln_count ?? 0) > 0 ? 'critical' :
          (a.high_vuln_count ?? 0) > 0 ? 'high' :
          (a.medium_vuln_count ?? 0) > 0 ? 'medium' :
          (a.low_vuln_count ?? 0) > 0 ? 'low' : null;

        return {
          id: a.id,
          value: a.name || a.value || '',
          type: a.asset_type?.toLowerCase() || 'subdomain',
          findingsCount: a.vulnerability_count || 0,
          maxSeverity,
          openPortsCount: a.open_ports_count ?? 0,
          riskyPortsCount: a.risky_ports_count ?? 0,
          openPorts: [],
          dnsThreat: a.dns_threat ?? a.metadata_?.dns_threat_listed ?? false,
          urlhausMalicious: a.urlhaus_malicious ?? a.metadata_?.urlhaus_malicious ?? false,
          geoLocation: {
            latitude: parseFloat(a.latitude),
            longitude: parseFloat(a.longitude),
            city: a.city,
            country: a.country,
            countryCode: a.country_code,
          },
        };
      });
  }, [assets]);

  useEffect(() => {
    fetchDashboardData();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- initial load only; refresh button re-runs with current group
  }, []);

  const breakdownItems = useMemo(() => {
    if (findingsGroupBy === 'severity' && (!findingsGroups.length || findingsGroups.every((g) => ['critical', 'high', 'medium', 'low'].includes(g.key)))) {
      return [
        { label: t('severity.critical'), count: stats?.critical_count || 0, color: 'bg-red-600' },
        { label: t('severity.high'), count: stats?.high_count || 0, color: 'bg-orange-500' },
        { label: t('severity.medium'), count: stats?.medium_count || 0, color: 'bg-yellow-500' },
        { label: t('severity.low'), count: stats?.low_count || 0, color: 'bg-green-500' },
      ];
    }
    return findingsGroups.map((g, i) => ({
      label: g.label || g.key,
      count: g.count || 0,
      color: GROUP_BAR_COLORS[i % GROUP_BAR_COLORS.length],
    }));
  }, [findingsGroupBy, findingsGroups, stats, t]);

  const statCards = [
    {
      title: t('dashboard.stat.totalAssets'),
      value: stats?.total_assets || 0,
      icon: Globe,
      color: 'text-blue-500',
      bgColor: 'bg-blue-500/10',
      href: '/assets',
    },
    {
      title: t('dashboard.stat.findings'),
      value: stats?.total_vulnerabilities || 0,
      icon: Shield,
      color: 'text-red-500',
      bgColor: 'bg-red-500/10',
      href: '/findings',
    },
    {
      title: t('dashboard.stat.criticalIssues'),
      value: stats?.critical_count || 0,
      icon: AlertTriangle,
      color: 'text-red-600',
      bgColor: 'bg-red-600/10',
      href: '/findings?severity=critical',
    },
    {
      title: t('dashboard.stat.organizations'),
      value: stats?.total_organizations || 0,
      icon: Activity,
      color: 'text-green-500',
      bgColor: 'bg-green-500/10',
      href: '/organizations',
    },
  ];

  const capKey = postureGrade ? capMessage(postureGrade.cap_reason) : null;

  return (
    <MainLayout>
      <Header
        title={t('dashboard.title')}
        subtitle={t('dashboard.subtitle')}
        actions={<LaunchAssessmentDialog />}
      />

      <div className="p-6 space-y-6">
        {/* Headline numbers: one slim row instead of four large tiles */}
        <div className="grid grid-cols-2 divide-border overflow-hidden rounded-lg border border-border bg-card md:grid-cols-4 md:divide-x">
          {statCards.map((stat) => (
            <Link
              key={stat.href}
              href={stat.href}
              className="group flex items-center gap-3 px-5 py-3 transition-colors hover:bg-muted/40"
            >
              <stat.icon className={`h-4 w-4 shrink-0 ${stat.color}`} />
              <span className="text-sm text-muted-foreground group-hover:text-foreground">{stat.title}</span>
              <span className="ml-auto text-lg font-semibold tabular-nums">
                {loading ? '…' : formatNumber(stat.value)}
              </span>
            </Link>
          ))}
        </div>

        {/* Proof-ranked priorities and live activity, Upwind-style */}
        <WhatMattersNow
          paths={attackPaths}
          findings={recentVulns}
          engagements={engagements}
          counts={{
            critical: stats?.critical_count || 0,
            high: stats?.high_count || 0,
            medium: stats?.medium_count || 0,
            low: stats?.low_count || 0,
          }}
          loading={loading || pathsLoading}
        />

        {/* Value story: alerts -> proof funnel beside the severity re-scoring */}
        <ValueFunnelSection />

        {/* Exposure map */}
        {mapLoading ? (
          <div className="flex min-h-[300px] items-center justify-center rounded-lg border border-border bg-card text-muted-foreground">
            <RefreshCw className="h-6 w-6 animate-spin opacity-50" />
          </div>
        ) : mapAssets.length > 0 ? (
          <WorldMap
            assets={mapAssets}
            onAssetClick={(asset) => {
              toast({
                title: asset.value,
                description: t('dashboard.map.assetSummary', {
                  city: asset.geoLocation?.city || t('common.unknown'),
                  country: asset.geoLocation?.country || t('common.unknown'),
                  count: formatNumber(asset.findingsCount || 0),
                }),
              });
            }}
          />
        ) : (
          <EmptyState
            icon={Globe}
            className="min-h-[200px] rounded-lg border border-border bg-card p-6"
            title={t('dashboard.map.emptyTitle')}
            hint={t('dashboard.map.emptyHint')}
          />
        )}

        {/* External Security Posture Grade */}
        {postureGrade && (
          <Card className={postureGrade.grade ? GRADE_STYLES[postureGrade.grade].border : 'border-blue-500/30'}>
            <CardHeader className="pb-3">
              <div className="flex items-start justify-between gap-4 flex-wrap">
                <div>
                  <CardTitle className="text-lg flex items-center gap-2">
                    <Shield className="h-5 w-5 text-primary" />
                    {t('dashboard.posture.title')}
                  </CardTitle>
                  <p className="text-sm text-muted-foreground mt-1">
                    {t('dashboard.posture.subtitle')}
                  </p>
                </div>
                {postureGrade.confidence && (
                  <Badge variant="outline">
                    {t(CONFIDENCE_KEYS[postureGrade.confidence])} ·{' '}
                    {t('dashboard.posture.coverage', { coverage: formatPercent(postureGrade.coverage_percentage / 100) })}
                  </Badge>
                )}
              </div>
            </CardHeader>
            <CardContent>
              {postureGrade.rating_status === 'rated' && postureGrade.grade && postureGrade.score != null ? (
                <div className="grid gap-6 lg:grid-cols-[220px_1fr]">
                  <div className={`rounded-xl border p-5 ${GRADE_STYLES[postureGrade.grade].border} ${GRADE_STYLES[postureGrade.grade].background}`}>
                    <div className="flex items-end gap-4">
                      <span className={`text-7xl leading-none font-black ${GRADE_STYLES[postureGrade.grade].text}`}>
                        {postureGrade.grade}
                      </span>
                      <div className="pb-1">
                        <p className="text-2xl font-bold tabular-nums">{postureGrade.score}</p>
                        <p className="text-xs text-muted-foreground">{t('dashboard.posture.outOf100')}</p>
                      </div>
                    </div>
                    <p className="text-xs text-muted-foreground mt-4">
                      {t('dashboard.posture.basis', {
                        findings: formatNumber(postureGrade.eligible_finding_count),
                        assets: formatNumber(postureGrade.active_external_asset_count),
                      })}
                    </p>
                  </div>

                  <div className="space-y-3">
                    {capKey && (
                      <div className="flex items-start gap-2 rounded-lg border border-orange-500/30 bg-orange-500/10 p-3 text-sm text-orange-200">
                        <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
                        <span>{t(capKey)}</span>
                      </div>
                    )}
                    <div className="flex items-center justify-between gap-3">
                      <p className="text-sm font-medium">{t('dashboard.posture.drivers')}</p>
                      <Link href="/findings" className="text-xs text-primary hover:underline">
                        {t('dashboard.posture.viewFindings')}
                      </Link>
                    </div>
                    {postureGrade.top_drivers.length > 0 ? (
                      <div className="space-y-2">
                        {postureGrade.top_drivers.map((driver) => (
                          <Link
                            key={driver.finding_id}
                            href="/findings"
                            className="flex items-center justify-between gap-3 rounded-lg bg-muted/50 p-3 hover:bg-muted transition-colors"
                          >
                            <div className="min-w-0">
                              <p className="text-sm font-medium truncate">{driver.title}</p>
                              <p className="text-xs text-muted-foreground truncate">
                                {driver.asset_name} · {t('dashboard.posture.openDays', { days: formatNumber(Math.floor(driver.age_days)) })}
                                {driver.status === 'accepted' ? ` · ${t('dashboard.posture.riskAccepted')}` : ''}
                                {driver.overdue ? ` · ${t('dashboard.posture.overdue')}` : ''}
                              </p>
                            </div>
                            <Badge
                              variant={
                                driver.severity === 'critical' ? 'critical' :
                                driver.severity === 'high' ? 'high' :
                                driver.severity === 'medium' ? 'medium' : 'low'
                              }
                              className="shrink-0"
                            >
                              {severityLabel(driver.severity)}
                            </Badge>
                          </Link>
                        ))}
                      </div>
                    ) : (
                      <div className="flex items-center gap-2 rounded-lg bg-green-500/10 p-4 text-sm text-green-300">
                        <CheckCircle className="h-4 w-4" />
                        {t('dashboard.posture.noDrivers')}
                      </div>
                    )}
                    <p className="text-[11px] text-muted-foreground">
                      {t('dashboard.posture.disclaimer')}
                    </p>
                  </div>
                </div>
              ) : (
                <div className="flex items-center gap-4 rounded-lg bg-muted/40 p-5">
                  {postureGrade.rating_status === 'pending' ? (
                    <RefreshCw className="h-8 w-8 text-blue-400 animate-spin" />
                  ) : (
                    <AlertCircle className="h-8 w-8 text-muted-foreground" />
                  )}
                  <div>
                    <p className="font-semibold">{t(RATING_STATUS_KEYS[postureGrade.rating_status] ?? 'dashboard.posture.status.unrated')}</p>
                    <p className="text-sm text-muted-foreground">{t(postureEmptyMessage(postureGrade.reason_code))}</p>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        )}


        {/* Findings Breakdown */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-3">
              <CardTitle className="text-lg">{t('dashboard.breakdown.title')}</CardTitle>
              <div className="flex items-center gap-2">
                <Select
                  value={findingsGroupBy}
                  onValueChange={(value) => {
                    const next = value as FindingsGroupBy;
                    setFindingsGroupBy(next);
                    fetchFindingsGrouped(next);
                  }}
                >
                  <SelectTrigger className="h-8 w-[150px]">
                    <SelectValue placeholder={t('dashboard.breakdown.groupBy')} />
                  </SelectTrigger>
                  <SelectContent>
                    {FINDINGS_GROUP_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {t(opt.label)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button variant="ghost" size="icon" onClick={fetchDashboardData} aria-label={t('common.refresh')} title={t('common.refresh')}>
                  <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {(loading || groupsLoading) && breakdownItems.length === 0 ? (
                  <p className="text-sm text-muted-foreground text-center py-6">{t('common.loading')}</p>
                ) : (
                  breakdownItems.map((item) => {
                    const total = Math.max(
                      breakdownItems.reduce((sum, row) => sum + row.count, 0),
                      1
                    );
                    const percentage = (item.count / total) * 100;
                    return (
                      <div key={item.label} className="space-y-2">
                        <div className="flex items-center justify-between text-sm">
                          <span className="text-muted-foreground truncate pr-2">{item.label}</span>
                          <span className="font-medium shrink-0">{formatNumber(item.count)}</span>
                        </div>
                        <div className="h-2 bg-muted rounded-full overflow-hidden">
                          <div
                            className={`h-full ${item.color} rounded-full transition-all duration-500`}
                            style={{ width: `${percentage}%` }}
                          />
                        </div>
                      </div>
                    );
                  })
                )}
                {/* Info count shown separately when grouping by severity */}
                {findingsGroupBy === 'severity' && stats?.info_count && stats.info_count > 0 && (
                  <div className="pt-2 border-t border-muted">
                    <div className="flex items-center justify-between text-sm text-muted-foreground">
                      <span>{t('dashboard.breakdown.informational')}</span>
                      <span>{formatNumber(stats.info_count)}</span>
                    </div>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-lg">{t('dashboard.recent.title')}</CardTitle>
              <Link href="/findings">
                <Button variant="ghost" size="sm">
                  {t('common.viewAll')} <ArrowRight className="ml-2 h-4 w-4" />
                </Button>
              </Link>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {recentVulns.length === 0 ? (
                  <EmptyState className="py-8" title={t('dashboard.recent.empty')} />
                ) : (
                  recentVulns.slice(0, 5).map((vuln: any, index: number) => (
                    <div
                      key={vuln.id || index}
                      className="flex items-center justify-between p-3 rounded-lg bg-muted/50"
                    >
                      <div className="flex-1 min-w-0">
                        <p className="text-sm font-medium truncate">
                          {vuln.name || vuln.template_id || t('common.unknown')}
                        </p>
                        <p className="text-xs text-muted-foreground truncate">
                          {vuln.host || vuln.target || t('dashboard.recent.unknownTarget')}
                        </p>
                      </div>
                      <Badge
                        variant={
                          vuln.severity?.toLowerCase() === 'critical'
                            ? 'critical'
                            : vuln.severity?.toLowerCase() === 'high'
                            ? 'high'
                            : vuln.severity?.toLowerCase() === 'medium'
                            ? 'medium'
                            : 'low'
                        }
                      >
                        {severityLabel(vuln.severity)}
                      </Badge>
                    </div>
                  ))
                )}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Delphi Priorities (CISA KEV + FIRST EPSS) */}
        <Card className="border-purple-500/20">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-lg flex items-center gap-2">
                <Sparkles className="h-5 w-5 text-purple-400" />
                {t('dashboard.delphi.title')}
              </CardTitle>
              <p className="text-sm text-muted-foreground mt-1">
                {t('dashboard.delphi.subtitle')}
                {delphiStatus && delphiStatus.kev_entries > 0 && (
                  <>
                    {' '}· {t('dashboard.delphi.kevEntries', { count: formatNumber(delphiStatus.kev_entries) })}
                    {delphiStatus.epss_entries > 0 &&
                      ` · ${t('dashboard.delphi.epssScored', { count: formatNumber(delphiStatus.epss_entries) })}`}
                  </>
                )}
              </p>
            </div>
            <Link href="/findings">
              <Button variant="ghost" size="sm">
                {t('dashboard.delphi.openFindings')} <ArrowRight className="ml-2 h-4 w-4" />
              </Button>
            </Link>
          </CardHeader>
          <CardContent>
            {loading ? (
              <p className="text-sm text-muted-foreground text-center py-6">{t('common.loading')}</p>
            ) : delphiPriorities.length === 0 ? (
              <EmptyState
                icon={Sparkles}
                title={t('dashboard.delphi.emptyTitle')}
                hint={t('dashboard.delphi.emptyHint')}
              />
            ) : (
              <div className="space-y-2">
                {delphiPriorities.slice(0, 8).map((p) => (
                  <Link
                    key={p.vulnerability_id}
                    href={`/findings`}
                    className="flex items-center justify-between gap-3 p-3 rounded-lg bg-muted/40 hover:bg-muted transition-colors"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      {p.ransomware ? (
                        <Flame className="h-4 w-4 text-red-400 shrink-0" />
                      ) : p.on_kev ? (
                        <Flame className="h-4 w-4 text-red-500/80 shrink-0" />
                      ) : (
                        <TrendingUp className="h-4 w-4 text-purple-400 shrink-0" />
                      )}
                      <div className="min-w-0">
                        <p className="text-sm font-medium truncate">
                          <span className="font-mono text-primary">{p.cve_id}</span>
                          {p.title && <span className="text-muted-foreground"> · {p.title}</span>}
                        </p>
                        <p className="text-xs text-muted-foreground truncate">
                          {p.asset_value || t('dashboard.delphi.unknownAsset')}
                          {p.priority_reason && <> — {p.priority_reason}</>}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {p.on_kev && (
                        <Badge
                          variant="outline"
                          className={
                            p.ransomware
                              ? 'bg-red-600/20 text-red-300 border-red-600/40 text-[10px]'
                              : 'bg-red-500/15 text-red-400 border-red-500/30 text-[10px]'
                          }
                        >
                          {p.ransomware ? t('dashboard.delphi.kevRansomware') : 'CISA KEV'}
                        </Badge>
                      )}
                      {p.epss_percentile != null && (
                        <Badge
                          variant="outline"
                          className="bg-purple-500/10 text-purple-300 border-purple-500/30 text-[10px]"
                        >
                          EPSS {formatPercent(p.epss_percentile)}
                        </Badge>
                      )}
                      <Badge
                        variant={
                          p.priority === 'critical'
                            ? 'critical'
                            : p.priority === 'high'
                            ? 'high'
                            : p.priority === 'medium'
                            ? 'medium'
                            : 'low'
                        }
                        className="text-[10px]"
                      >
                        {severityLabel(p.priority)}
                      </Badge>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Remediation Efficiency & Vulnerability Exposure */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Remediation Efficiency */}
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle className="text-lg flex items-center gap-2">
                  <Zap className="h-5 w-5 text-green-500" />
                  {t('dashboard.remediation.title')}
                </CardTitle>
                <p className="text-sm text-muted-foreground mt-1">{t('dashboard.remediation.period')}</p>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 gap-4 mb-4">
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <AlertCircle className="h-4 w-4 text-orange-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.remediation.newFindings')}</span>
                  </div>
                  <p className="text-2xl font-bold">{formatNumber(remediationStats?.new_findings || 0)}</p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <CheckCircle className="h-4 w-4 text-green-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.remediation.resolved')}</span>
                  </div>
                  <p className="text-2xl font-bold">{formatNumber(remediationStats?.resolved_findings || 0)}</p>
                </div>
              </div>
              
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('dashboard.remediation.resolutionRate')}</span>
                  <div className="flex items-center gap-2">
                    <div className="w-24 h-2 bg-muted rounded-full overflow-hidden">
                      <div
                        className="h-full bg-green-500 rounded-full transition-all duration-500"
                        style={{ width: `${Math.min(remediationStats?.resolution_rate || 0, 100)}%` }}
                      />
                    </div>
                    <span className="font-medium text-sm">{formatPercent((remediationStats?.resolution_rate || 0) / 100)}</span>
                  </div>
                </div>
                
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('dashboard.remediation.mttr')}</span>
                  <span className="font-medium">
                    {remediationStats?.mttr_days != null 
                      ? t('dashboard.remediation.days', { days: formatNumber(remediationStats.mttr_days, { maximumFractionDigits: 1 }) })
                      : '—'}
                  </span>
                </div>
                
                <div className="pt-3 border-t border-muted flex items-center justify-between">
                  <div className="flex items-center gap-4">
                    <div className="text-center">
                      <Badge variant="critical" className="mb-1">{t('severity.critical')}</Badge>
                      <p className="text-lg font-bold">{remediationStats?.open_critical || 0}</p>
                    </div>
                    <div className="text-center">
                      <Badge variant="high" className="mb-1">{t('severity.high')}</Badge>
                      <p className="text-lg font-bold">{remediationStats?.open_high || 0}</p>
                    </div>
                  </div>
                  {(remediationStats?.overdue_count || 0) > 0 && (
                    <div className="flex items-center gap-2 text-red-500">
                      <Clock className="h-4 w-4" />
                      <span className="text-sm font-medium">{t('dashboard.remediation.overdue', { count: formatNumber(remediationStats?.overdue_count || 0) })}</span>
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Vulnerability Exposure */}
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle className="text-lg flex items-center gap-2">
                  <Target className="h-5 w-5 text-red-500" />
                  {t('dashboard.exposure.title')}
                </CardTitle>
                <p className="text-sm text-muted-foreground mt-1">{t('dashboard.exposure.subtitle')}</p>
              </div>
              <div className="flex items-center gap-2">
                {exposureStats?.exposure_trend === 'increasing' && (
                  <Badge className="bg-red-500/20 text-red-400 border-red-500/30">
                    <TrendingUp className="h-3 w-3 mr-1" /> {t('dashboard.exposure.increasing')}
                  </Badge>
                )}
                {exposureStats?.exposure_trend === 'decreasing' && (
                  <Badge className="bg-green-500/20 text-green-400 border-green-500/30">
                    <TrendingDown className="h-3 w-3 mr-1" /> {t('dashboard.exposure.decreasing')}
                  </Badge>
                )}
                {exposureStats?.exposure_trend === 'stable' && (
                  <Badge className="bg-blue-500/20 text-blue-400 border-blue-500/30">
                    {t('dashboard.exposure.stable')}
                  </Badge>
                )}
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-3 gap-4 mb-4">
                <div className="p-4 bg-muted/50 rounded-lg text-center">
                  <p className="text-3xl font-bold text-red-500">{exposureStats?.total_exposure_score || 0}</p>
                  <p className="text-xs text-muted-foreground">{t('dashboard.exposure.score')}</p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg text-center">
                  <p className="text-3xl font-bold">{exposureStats?.assets_with_vulnerabilities || 0}</p>
                  <p className="text-xs text-muted-foreground">{t('dashboard.exposure.vulnerableAssets')}</p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg text-center">
                  <p className="text-3xl font-bold">{formatPercent((exposureStats?.exposure_percentage || 0) / 100)}</p>
                  <p className="text-xs text-muted-foreground">{t('dashboard.exposure.assetExposure')}</p>
                </div>
              </div>
              
              {/* Severity Distribution — each label shares flex width with its color segment */}
              <div className="mb-4">
                <p className="text-sm text-muted-foreground mb-2">{t('dashboard.exposure.bySeverity')}</p>
                <div className="flex gap-1.5">
                  {(
                    [
                      {
                        key: 'critical',
                        label: t('severity.critical'),
                        color: 'bg-red-600',
                        count: exposureStats?.severity_distribution?.critical || 0,
                      },
                      {
                        key: 'high',
                        label: t('severity.high'),
                        color: 'bg-orange-500',
                        count: exposureStats?.severity_distribution?.high || 0,
                      },
                      {
                        key: 'medium',
                        label: t('severity.medium'),
                        color: 'bg-yellow-500',
                        count: exposureStats?.severity_distribution?.medium || 0,
                      },
                      {
                        key: 'low',
                        label: t('severity.low'),
                        color: 'bg-green-500',
                        count: exposureStats?.severity_distribution?.low || 0,
                      },
                    ] as const
                  ).map((seg) => (
                    <div
                      key={seg.key}
                      className="min-w-0 flex flex-col gap-1"
                      style={{ flexGrow: Math.max(seg.count, 1), flexBasis: 0 }}
                      title={`${seg.label}: ${formatNumber(seg.count)}`}
                    >
                      <div className={`h-4 rounded ${seg.color}`} />
                      <span className="text-[10px] sm:text-xs text-muted-foreground truncate leading-tight">
                        {seg.label}: {formatNumber(seg.count)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Top Vulnerable Assets */}
              {exposureStats?.top_vulnerable_assets && exposureStats.top_vulnerable_assets.length > 0 && (
                <div>
                  <p className="text-sm text-muted-foreground mb-2">{t('dashboard.exposure.topAssets')}</p>
                  <div className="space-y-2">
                    {exposureStats.top_vulnerable_assets.slice(0, 5).map((asset) => (
                      <Link 
                        key={asset.asset_id} 
                        href={`/assets/${asset.asset_id}`}
                        className="flex items-center justify-between p-2 rounded bg-muted/50 hover:bg-muted transition-colors"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <Globe className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                          <span className="text-sm truncate">{asset.asset_name}</span>
                        </div>
                        <Badge variant="destructive" className="flex-shrink-0">
                          {asset.vulnerability_count}
                        </Badge>
                      </Link>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Scan Coverage */}
        {netblockStats && (netblockStats.total_netblocks > 0 || netblockStats.total_ips > 0) && (
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-lg flex items-center gap-2">
                <Network className="h-5 w-5" />
                {t('dashboard.coverage.title')}
              </CardTitle>
              <Link href="/netblocks">
                <Button variant="ghost" size="sm">
                  {t('dashboard.coverage.manage')} <ArrowRight className="ml-2 h-4 w-4" />
                </Button>
              </Link>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4">
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <Network className="h-4 w-4 text-primary" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.coverage.cidrRanges')}</span>
                  </div>
                  <p className="text-2xl font-bold">{netblockStats.total_netblocks}</p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <CheckCircle className="h-4 w-4 text-green-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.coverage.owned')}</span>
                  </div>
                  <p className="text-2xl font-bold">{netblockStats.owned_netblocks}</p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <Shield className="h-4 w-4 text-blue-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.coverage.inScope')}</span>
                  </div>
                  <p className="text-2xl font-bold">{netblockStats.in_scope_netblocks}</p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <Globe className="h-4 w-4 text-purple-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.coverage.totalIps')}</span>
                  </div>
                  <p className="text-2xl font-bold">
                    {formatNumber(netblockStats.total_ips, { notation: 'compact', maximumFractionDigits: 1 })}
                  </p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <Activity className="h-4 w-4 text-green-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.coverage.scanned')}</span>
                  </div>
                  <p className="text-2xl font-bold">
                    {netblockStats.scanned_netblocks}/{netblockStats.total_netblocks}
                  </p>
                </div>
                <div className="p-4 bg-muted/50 rounded-lg">
                  <div className="flex items-center gap-2 mb-1">
                    <XCircle className="h-4 w-4 text-orange-500" />
                    <span className="text-sm text-muted-foreground">{t('dashboard.coverage.pending')}</span>
                  </div>
                  <p className="text-2xl font-bold">{netblockStats.unscanned_netblocks}</p>
                </div>
              </div>
              
              {/* Scan Progress Bar */}
              {netblockStats.total_netblocks > 0 && (
                <div className="mt-4">
                  <div className="flex items-center justify-between text-sm mb-2">
                    <span className="text-muted-foreground">{t('dashboard.coverage.progress')}</span>
                    <span className="font-medium">
                      {formatPercent(netblockStats.scanned_netblocks / netblockStats.total_netblocks)}
                    </span>
                  </div>
                  <div className="h-2 bg-muted rounded-full overflow-hidden">
                    <div
                      className="h-full bg-primary rounded-full transition-all duration-500"
                      style={{
                        width: `${(netblockStats.scanned_netblocks / netblockStats.total_netblocks) * 100}%`,
                      }}
                    />
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Quick Actions */}
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">{t('dashboard.quick.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Link href="/organizations">
                <Button variant="outline" className="w-full h-auto py-4 flex flex-col gap-2">
                  <Activity className="h-5 w-5" />
                  <span>{t('dashboard.quick.newOrganization')}</span>
                </Button>
              </Link>
              <Link href="/scans">
                <Button variant="outline" className="w-full h-auto py-4 flex flex-col gap-2">
                  <Shield className="h-5 w-5" />
                  <span>{t('dashboard.quick.runScan')}</span>
                </Button>
              </Link>
              <Link href="/discovery">
                <Button variant="outline" className="w-full h-auto py-4 flex flex-col gap-2">
                  <Globe className="h-5 w-5" />
                  <span>{t('dashboard.quick.assetDiscovery')}</span>
                </Button>
              </Link>
              <Link href="/screenshots">
                <Button variant="outline" className="w-full h-auto py-4 flex flex-col gap-2">
                  <Camera className="h-5 w-5" />
                  <span>{t('dashboard.quick.screenshots')}</span>
                </Button>
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}













