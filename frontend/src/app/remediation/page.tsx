'use client';

import { useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Clock,
  AlertTriangle,
  CheckCircle,
  Zap,
  Target,
  BookOpen,
  TrendingDown,
  Calendar,
  Loader2,
  RefreshCw,
  ChevronRight,
  Shield,
  AlertCircle,
} from 'lucide-react';
import { api } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import Link from 'next/link';
import { useI18n } from '@/i18n';

interface WorkloadSummary {
  total_findings: number;
  total_hours: number;
  total_work_weeks: number;
  work_week_hours: number;
  hours_display: string;
  weeks_display: string;
}

interface PlaybookSummary {
  id: string;
  title: string;
  count: number;
  total_hours: number;
  effort: string;
  priority: string;
}

interface FindingItem {
  id: number;
  title: string;
  severity: string;
  effort: string;
  hours: number;
  playbook_id: string | null;
  playbook_title: string;
  asset_value: string | null;
}

interface WorkloadData {
  summary: WorkloadSummary;
  by_severity: {
    hours: Record<string, number>;
    counts: Record<string, number>;
  };
  by_effort: Record<string, number>;
  by_playbook: PlaybookSummary[];
  quick_wins: FindingItem[];
  high_priority: FindingItem[];
}

interface Playbook {
  id: string;
  title: string;
  summary: string;
  priority: string;
  effort: string;
  estimated_time: string;
  tags: string[];
}

export default function RemediationPage() {
  const { t } = useI18n();
  const [workload, setWorkload] = useState<WorkloadData | null>(null);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const { toast } = useToast();

  const fetchData = async () => {
    try {
      const [workloadRes, playbooksRes] = await Promise.all([
        api.get('/remediation/workload'),
        api.get('/remediation/playbooks'),
      ]);
      setWorkload(workloadRes.data);
      setPlaybooks(playbooksRes.data.playbooks || []);
    } catch (error) {
      toast({
        title: t('common.error'),
        description: t('remediation.failedToLoadRemediationData'),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchData();
  };

  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical': return 'bg-red-500';
      case 'high': return 'bg-orange-500';
      case 'medium': return 'bg-yellow-500';
      case 'low': return 'bg-blue-500';
      default: return 'bg-gray-500';
    }
  };

  const getEffortColor = (effort: string) => {
    switch (effort.toLowerCase()) {
      case 'minimal': return 'bg-green-500/20 text-green-400';
      case 'low': return 'bg-blue-500/20 text-blue-400';
      case 'medium': return 'bg-yellow-500/20 text-yellow-400';
      case 'high': return 'bg-orange-500/20 text-orange-400';
      case 'significant': return 'bg-red-500/20 text-red-400';
      default: return 'bg-gray-500/20 text-gray-400';
    }
  };

  const getPriorityColor = (priority: string) => {
    switch (priority.toLowerCase()) {
      case 'critical': return 'text-red-500';
      case 'high': return 'text-orange-500';
      case 'medium': return 'text-yellow-500';
      case 'low': return 'text-blue-500';
      default: return 'text-gray-500';
    }
  };

  if (loading) {
    return (
      <MainLayout>
        <div className="flex items-center justify-center h-64">
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
        </div>
      </MainLayout>
    );
  }

  const summary = workload?.summary;
  const workWeekProgress = summary ? Math.min((summary.total_hours / 40) * 100, 100) : 0;

  return (
    <MainLayout>
      <div className="p-6 space-y-6">
        {/* Header */}
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-bold">{t('common.remediationWorkload')}</h1>
            <p className="text-muted-foreground">
              {t('remediation.planAndPrioritizeYourSecurity')}
            </p>
            <p className="text-xs text-muted-foreground mt-1">
              {t('remediation.informationalFindingsExcludedTheyTypically')}
            </p>
          </div>
          <Button onClick={handleRefresh} disabled={refreshing} variant="outline">
            <RefreshCw className={`h-4 w-4 mr-2 ${refreshing ? 'animate-spin' : ''}`} />
            {t('common.refresh')}
          </Button>
        </div>

        {/* Exposure at a glance (Averlon-style metrics) */}
        <Card className="border-2 border-cyan-600/20 bg-gradient-to-b from-cyan-600/5 to-transparent">
          <CardContent className="p-6">
            <p className="text-sm font-medium text-cyan-400 mb-4">{t('remediation.exposureAtAGlance')}</p>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div>
                <div className="text-3xl font-bold text-foreground">{summary?.total_findings ?? 0}</div>
                <p className="text-sm text-muted-foreground mt-1">{t('remediation.openFindingsToRemediate')}</p>
              </div>
              <div>
                <div className="text-3xl font-bold text-amber-400">
                  {summary?.total_work_weeks != null ? `${summary.total_work_weeks.toFixed(1)}` : '0'}
                </div>
                <p className="text-sm text-muted-foreground mt-1">{t('remediation.workWeeksToCloseVs')}</p>
              </div>
              <div>
                <div className="text-3xl font-bold text-green-500">{workload?.quick_wins?.length ?? 0}</div>
                <p className="text-sm text-muted-foreground mt-1">{t('remediation.quickWinsLowEffortHigh')}</p>
              </div>
            </div>
            <p className="text-xs text-muted-foreground mt-4">
              {t('remediation.findingSpecificCweMitreRemediation')} <a href="https://cwe.mitre.org/data/downloads.html" target="_blank" rel="noopener noreferrer" className="text-cyan-400 hover:underline">CWE</a>.
            </p>
          </CardContent>
        </Card>

        {/* Workload Summary Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {/* Total Workload */}
          <Card className="border-2 border-primary/20">
            <CardContent className="p-6">
              <div className="flex items-center justify-between mb-2">
                <Clock className="h-5 w-5 text-primary" />
                <Badge variant="outline">{t('remediation.vs40hrWeek')}</Badge>
              </div>
              <div className="text-3xl font-bold">{summary?.hours_display || '0h'}</div>
              <p className="text-sm text-muted-foreground mt-1">
                {summary?.weeks_display || t('common.n0Weeks')} {t('common.ofWork')}
              </p>
              <div className="mt-3 h-2 bg-muted rounded-full overflow-hidden">
                <div 
                  className={`h-full rounded-full transition-all ${
                    workWeekProgress > 100 ? 'bg-red-500' : 
                    workWeekProgress > 50 ? 'bg-yellow-500' : 'bg-green-500'
                  }`}
                  style={{ width: `${Math.min(workWeekProgress, 100)}%` }}
                />
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {workWeekProgress > 100 
                  ? t('remediation.xYourWeeklyCapacity', { value: (summary?.total_work_weeks || 0).toFixed(1) })
                  : t('remediation.ofOneWorkWeek', { value: workWeekProgress.toFixed(0) })
                }
              </p>
            </CardContent>
          </Card>

          {/* Total Findings */}
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center justify-between mb-2">
                <AlertTriangle className="h-5 w-5 text-orange-500" />
              </div>
              <div className="text-3xl font-bold">{summary?.total_findings || 0}</div>
              <p className="text-sm text-muted-foreground">{t('dashboard.delphi.openFindings')}</p>
            </CardContent>
          </Card>

          {/* Critical/High */}
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center justify-between mb-2">
                <Shield className="h-5 w-5 text-red-500" />
              </div>
              <div className="text-3xl font-bold text-red-500">
                {(workload?.by_severity?.counts?.critical || 0) + (workload?.by_severity?.counts?.high || 0)}
              </div>
              <p className="text-sm text-muted-foreground">{t('remediation.criticalHighSeverity')}</p>
            </CardContent>
          </Card>

          {/* Quick Wins */}
          <Card>
            <CardContent className="p-6">
              <div className="flex items-center justify-between mb-2">
                <Zap className="h-5 w-5 text-green-500" />
              </div>
              <div className="text-3xl font-bold text-green-500">
                {workload?.quick_wins?.length || 0}
              </div>
              <p className="text-sm text-muted-foreground">{t('remediation.quickWinsAvailable')}</p>
            </CardContent>
          </Card>
        </div>

        {/* Severity & Effort Breakdown */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* By Severity */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2">
                <Target className="h-5 w-5" />
                {t('remediation.hoursBySeverity')}
              </CardTitle>
              <CardDescription>{t('remediation.estimatedRemediationTimeByFinding')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {['critical', 'high', 'medium', 'low'].map((severity) => {
                  const hours = workload?.by_severity?.hours?.[severity] || 0;
                  const count = workload?.by_severity?.counts?.[severity] || 0;
                  const maxHours = Math.max(...Object.values(workload?.by_severity?.hours || { a: 1 }));
                  const percentage = maxHours > 0 ? (hours / maxHours) * 100 : 0;
                  
                  return (
                    <div key={severity}>
                      <div className="flex justify-between mb-1">
                        <span className="text-sm font-medium capitalize flex items-center gap-2">
                          <span className={`w-3 h-3 rounded-full ${getSeverityColor(severity)}`} />
                          {severity}
                        </span>
                        <span className="text-sm text-muted-foreground">
                          {t('remediation.findingsH', { count, value: hours.toFixed(1) })}
                        </span>
                      </div>
                      <div className="h-2 bg-muted rounded-full overflow-hidden">
                        <div 
                          className={`h-full rounded-full ${getSeverityColor(severity)}`}
                          style={{ width: `${percentage}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          {/* By Effort Level */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2">
                <TrendingDown className="h-5 w-5" />
                {t('remediation.findingsByEffortLevel')}
              </CardTitle>
              <CardDescription>{t('remediation.howMuchWorkEachFinding')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {[
                  { key: 'minimal', label: t('remediation.minimal30Min'), time: '0.5h' },
                  { key: 'low', label: t('remediation.low12Hours'), time: '1.5h' },
                  { key: 'medium', label: t('remediation.mediumHalfDay'), time: '4h' },
                  { key: 'high', label: t('remediation.high12Days'), time: '12h' },
                  { key: 'significant', label: t('common.significantWeek'), time: '40h' },
                ].map(({ key, label, time }) => {
                  const count = workload?.by_effort?.[key] || 0;
                  const maxCount = Math.max(...Object.values(workload?.by_effort || { a: 1 }));
                  const percentage = maxCount > 0 ? (count / maxCount) * 100 : 0;
                  
                  return (
                    <div key={key}>
                      <div className="flex justify-between mb-1">
                        <span className="text-sm font-medium">{label}</span>
                        <span className="text-sm text-muted-foreground">
                          {t('remediation.findings', { count })}
                        </span>
                      </div>
                      <div className="h-2 bg-muted rounded-full overflow-hidden">
                        <div 
                          className={`h-full rounded-full ${
                            key === 'minimal' ? 'bg-green-500' :
                            key === 'low' ? 'bg-blue-500' :
                            key === 'medium' ? 'bg-yellow-500' :
                            key === 'high' ? 'bg-orange-500' : 'bg-red-500'
                          }`}
                          style={{ width: `${percentage}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Prioritize fixes that matter (Averlon-style) */}
        <div>
          <h2 className="text-lg font-semibold mb-2 flex items-center gap-2">
            <Target className="h-5 w-5 text-cyan-400" />
            {t('remediation.prioritizeFixesThatMatter')}
          </h2>
          <p className="text-sm text-muted-foreground mb-4">
            {t('remediation.focusOnExploitableExposureOpen')}
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* Quick Wins */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2">
                <Zap className="h-5 w-5 text-green-500" />
                {t('common.quickWins')}
              </CardTitle>
              <CardDescription>{t('remediation.lowEffortHighImpactFixes')}</CardDescription>
            </CardHeader>
            <CardContent>
              {workload?.quick_wins?.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t('remediation.noQuickWinsIdentified')}</p>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {workload?.quick_wins?.slice(0, 10).map((item) => (
                    <Link 
                      key={item.id}
                      href={`/findings?id=${item.id}`}
                      className="flex items-center justify-between p-2 rounded-lg hover:bg-muted/50 transition-colors"
                    >
                      <div className="flex items-center gap-3 flex-1 min-w-0">
                        <Badge className={getSeverityColor(item.severity)}>
                          {item.severity.charAt(0).toUpperCase()}
                        </Badge>
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium truncate">{item.title}</p>
                          <p className="text-xs text-muted-foreground truncate">{item.asset_value}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getEffortColor(item.effort)}>{item.hours}h</Badge>
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          {/* High Priority */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2">
                <AlertCircle className="h-5 w-5 text-red-500" />
                {t('common.highPriority')}
              </CardTitle>
              <CardDescription>{t('remediation.criticalAndHighSeverityFindings')}</CardDescription>
            </CardHeader>
            <CardContent>
              {workload?.high_priority?.length === 0 ? (
                <div className="flex items-center gap-2 text-green-500">
                  <CheckCircle className="h-5 w-5" />
                  <span>{t('remediation.noCriticalHighFindings')}</span>
                </div>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {workload?.high_priority?.slice(0, 10).map((item) => (
                    <Link 
                      key={item.id}
                      href={`/findings?id=${item.id}`}
                      className="flex items-center justify-between p-2 rounded-lg hover:bg-muted/50 transition-colors"
                    >
                      <div className="flex items-center gap-3 flex-1 min-w-0">
                        <Badge className={getSeverityColor(item.severity)}>
                          {item.severity.charAt(0).toUpperCase()}
                        </Badge>
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium truncate">{item.title}</p>
                          <p className="text-xs text-muted-foreground truncate">{item.asset_value}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={getEffortColor(item.effort)}>{item.hours}h</Badge>
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Playbook Library */}
        <Card>
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <BookOpen className="h-5 w-5" />
              {t('common.remediationPlaybooks')}
            </CardTitle>
            <CardDescription>
              {t('remediation.stepByStepGuidesFor')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {/* Playbooks by Finding Count */}
            {workload?.by_playbook && workload.by_playbook.length > 0 && (
              <div className="mb-6">
                <h4 className="text-sm font-medium mb-3">{t('remediation.mostUsedPlaybooks')}</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {workload.by_playbook.slice(0, 6).map((pb) => (
                    <div 
                      key={pb.id}
                      className="p-3 border rounded-lg hover:bg-muted/50 transition-colors"
                    >
                      <div className="flex items-center justify-between mb-2">
                        <Badge className={getPriorityColor(pb.priority)} variant="outline">
                          {pb.priority}
                        </Badge>
                        <span className="text-sm font-bold">{t('remediation.findings', { count: pb.count })}</span>
                      </div>
                      <p className="font-medium text-sm">{pb.title}</p>
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('remediation.hoursTotal', { value: pb.total_hours.toFixed(1) })}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* All Playbooks Table */}
            <div>
              <h4 className="text-sm font-medium mb-3">{t('remediation.allAvailablePlaybooks', { playbooksCount: playbooks.length })}</h4>
              <div className="rounded-lg border overflow-hidden">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('common.playbook')}</TableHead>
                      <TableHead>{t('common.priority')}</TableHead>
                      <TableHead>{t('common.effort')}</TableHead>
                      <TableHead>{t('common.estTime')}</TableHead>
                      <TableHead>{t('common.tags')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {playbooks.slice(0, 15).map((playbook) => (
                      <TableRow key={playbook.id}>
                        <TableCell>
                          <div>
                            <p className="font-medium">{playbook.title}</p>
                            <p className="text-xs text-muted-foreground line-clamp-1">
                              {playbook.summary}
                            </p>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge className={getPriorityColor(playbook.priority)} variant="outline">
                            {playbook.priority}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <Badge className={getEffortColor(playbook.effort)}>
                            {playbook.effort}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-sm">{playbook.estimated_time}</TableCell>
                        <TableCell>
                          <div className="flex gap-1 flex-wrap">
                            {playbook.tags.slice(0, 2).map((tag) => (
                              <Badge key={tag} variant="secondary" className="text-xs">
                                {tag}
                              </Badge>
                            ))}
                            {playbook.tags.length > 2 && (
                              <Badge variant="secondary" className="text-xs">
                                +{playbook.tags.length - 2}
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Weekly Planning Guide */}
        <Card>
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <Calendar className="h-5 w-5" />
              {t('remediation.weeklyPlanningGuide')}
            </CardTitle>
            <CardDescription>
              {t('remediation.suggestedApproachForA40')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
              <div className="p-4 border rounded-lg bg-red-500/10">
                <h4 className="font-medium text-red-400">{t('remediation.day1Critical')}</h4>
                <p className="text-sm text-muted-foreground mt-1">
                  {t('remediation.focusOnCriticalFindings', { value: workload?.by_severity?.counts?.critical || 0 })}
                </p>
                <p className="text-xs text-muted-foreground mt-2">
                  {t('remediation.hEstimated', { value: workload?.by_severity?.hours?.critical?.toFixed(1) || 0 })}
                </p>
              </div>
              <div className="p-4 border rounded-lg bg-orange-500/10">
                <h4 className="font-medium text-orange-400">{t('remediation.day23High')}</h4>
                <p className="text-sm text-muted-foreground mt-1">
                  {t('remediation.addressHighSeverityIssues', { value: workload?.by_severity?.counts?.high || 0 })}
                </p>
                <p className="text-xs text-muted-foreground mt-2">
                  {t('remediation.hEstimated', { value: workload?.by_severity?.hours?.high?.toFixed(1) || 0 })}
                </p>
              </div>
              <div className="p-4 border rounded-lg bg-yellow-500/10">
                <h4 className="font-medium text-yellow-400">{t('remediation.day4Medium')}</h4>
                <p className="text-sm text-muted-foreground mt-1">
                  {t('remediation.workThroughMediumFindings', { value: workload?.by_severity?.counts?.medium || 0 })}
                </p>
                <p className="text-xs text-muted-foreground mt-2">
                  {t('remediation.hEstimated', { value: workload?.by_severity?.hours?.medium?.toFixed(1) || 0 })}
                </p>
              </div>
              <div className="p-4 border rounded-lg bg-blue-500/10">
                <h4 className="font-medium text-blue-400">{t('remediation.day5LowCleanup')}</h4>
                <p className="text-sm text-muted-foreground mt-1">
                  {t('remediation.handleLowPriorityItems', { value: workload?.by_severity?.counts?.low || 0 })}
                </p>
                <p className="text-xs text-muted-foreground mt-2">
                  {t('remediation.hEstimated', { value: workload?.by_severity?.hours?.low?.toFixed(1) || 0 })}
                </p>
              </div>
              <div className="p-4 border rounded-lg bg-green-500/10">
                <h4 className="font-medium text-green-400">{t('common.quickWins')}</h4>
                <p className="text-sm text-muted-foreground mt-1">
                  {t('remediation.sprinkleInEasyFixes', { value: workload?.quick_wins?.length || 0 })}
                </p>
                <p className="text-xs text-muted-foreground mt-2">
                  {t('remediation.greatForMomentum')}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}
