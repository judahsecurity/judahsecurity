'use client';

import { useEffect, useState } from 'react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
  Download,
  ExternalLink,
  FileWarning,
  Globe,
  History,
  Loader2,
  Play,
  Search,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Link,
  FileText,
} from 'lucide-react';
import { api } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

interface DomainResult {
  domain: string;
  success: boolean;
  url_count: number;
  interesting_count: number;
  elapsed_time: number;
  error?: string;
}

interface WaybackResult {
  domain?: string;
  domains_scanned?: number;
  total_urls: number;
  total_interesting?: number;
  interesting_count?: number;
  url_count?: number;
  unique_paths_count?: number;
  file_extensions: Record<string, number>;
  urls: string[];
  interesting_urls: string[];
  unique_paths?: string[];
  domain_results?: DomainResult[];
  elapsed_time?: number;
}

export default function WaybackPage() {
  const { t } = useI18n();
  const [organizations, setOrganizations] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [selectedOrg, setSelectedOrg] = useState<string>('');
  const [domain, setDomain] = useState('');
  const [results, setResults] = useState<WaybackResult | null>(null);
  const [mode, setMode] = useState<'single' | 'organization'>('single');
  const [includeSubdomains, setIncludeSubdomains] = useState(true);
  const [activeTab, setActiveTab] = useState<'all' | 'interesting' | 'extensions'>('interesting');
  const [toolStatus, setToolStatus] = useState<{ installed: boolean } | null>(null);
  const { toast } = useToast();

  const fetchData = async () => {
    setLoading(true);
    try {
      const [orgsData, status] = await Promise.all([
        api.getOrganizations(),
        api.get('/waybackurls/status').then(r => r.data).catch(() => null)
      ]);
      setOrganizations(orgsData);
      setToolStatus(status);
    } catch (error) {
      console.error('Failed to fetch data:', error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleRunWayback = async () => {
    if (mode === 'single' && !domain) {
      toast({
        title: t('common.error'),
        description: t('discovery.pleaseEnterADomain'),
        variant: 'destructive',
      });
      return;
    }

    if (mode === 'organization' && !selectedOrg) {
      toast({
        title: t('common.error'),
        description: t('discovery.pleaseSelectAnOrganization'),
        variant: 'destructive',
      });
      return;
    }

    setRunning(true);
    setResults(null);
    try {
      let result;
      if (mode === 'single') {
        const response = await api.post('/waybackurls/fetch', {
          domain,
          no_subs: !includeSubdomains,
          timeout: 120
        });
        result = response.data;
      } else {
        const response = await api.post('/waybackurls/fetch/organization', {
          organization_id: parseInt(selectedOrg),
          include_subdomains: includeSubdomains,
          timeout_per_domain: 120,
          max_concurrent: 3
        });
        result = response.data;
      }

      setResults(result);
      
      const totalUrls = result.total_urls || result.url_count || 0;
      const interestingCount = result.total_interesting || result.interesting_count || 0;
      
      toast({
        title: t('discovery.waybackScanComplete'),
        description: t('discovery.foundUrlsPotentiallyInteresting', { totalUrls, interestingCount }),
      });
    } catch (error: any) {
      toast({
        title: t('common.error'),
        description: error.response?.data?.detail || t('discovery.failedToRunWaybackScan'),
        variant: 'destructive',
      });
    } finally {
      setRunning(false);
    }
  };

  const downloadResults = () => {
    if (!results) return;
    
    const data = {
      timestamp: new Date().toISOString(),
      mode,
      ...results
    };
    
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `wayback-${mode === 'single' ? domain : `org-${selectedOrg}`}-${Date.now()}.json`;
    a.click();
  };

  const totalUrls = results?.total_urls || results?.url_count || 0;
  const interestingCount = results?.total_interesting || results?.interesting_count || 0;
  const uniquePathsCount = results?.unique_paths_count || results?.unique_paths?.length || 0;

  return (
    <MainLayout>
      <Header title={t('common.waybackUrls')} subtitle={t('wayback.fetchHistoricalUrlsFromThe')} />

      <div className="p-6 space-y-6">
        {/* Tool Status */}
        {toolStatus && !toolStatus.installed && (
          <Card className="border-destructive">
            <CardContent className="p-4">
              <div className="flex items-center gap-2 text-destructive">
                <AlertTriangle className="h-5 w-5" />
                <span>{t('wayback.waybackurlsToolIsNotInstalled')}</span>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Run Wayback Scan */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <History className="h-5 w-5" />
              {t('discovery.waybackUrlScanner')}
            </CardTitle>
            <CardDescription>
              {t('wayback.fetchAllHistoricalUrlsKnown')}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* Mode Selection */}
            <div className="flex gap-4">
              <Button
                variant={mode === 'single' ? 'default' : 'outline'}
                onClick={() => setMode('single')}
              >
                {t('common.singleDomain')}
              </Button>
              <Button
                variant={mode === 'organization' ? 'default' : 'outline'}
                onClick={() => setMode('organization')}
              >
                {t('common.organizationAssets')}
              </Button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {mode === 'single' ? (
                <div className="space-y-2">
                  <Label>{t('common.domain')}</Label>
                  <Input
                    placeholder="example.com"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                  />
                </div>
              ) : (
                <div className="space-y-2">
                  <Label>{t('dashboard.breakdown.group.organization')}</Label>
                  <Select value={selectedOrg} onValueChange={setSelectedOrg}>
                    <SelectTrigger>
                      <SelectValue placeholder={t('settings.org.select')} />
                    </SelectTrigger>
                    <SelectContent>
                      {organizations.map((org) => (
                        <SelectItem key={org.id} value={org.id.toString()}>
                          {org.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}

              <div className="flex items-center gap-2 pt-7">
                <Switch
                  checked={includeSubdomains}
                  onCheckedChange={setIncludeSubdomains}
                />
                <Label>{t('common.includeSubdomains')}</Label>
              </div>

              <div className="flex items-end">
                <Button
                  onClick={handleRunWayback}
                  disabled={running || (mode === 'single' ? !domain : !selectedOrg)}
                  className="w-full"
                >
                  {running ? (
                    <>
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                      Fetching...
                    </>
                  ) : (
                    <>
                      <Play className="h-4 w-4 mr-2" />
                      {t('common.fetchUrls')}
                    </>
                  )}
                </Button>
              </div>
            </div>

            {running && (
              <div className="p-4 bg-muted rounded-lg">
                <div className="flex items-center gap-3">
                  <Loader2 className="h-5 w-5 animate-spin text-primary" />
                  <div>
                    <p className="font-medium">{t('discovery.fetchingHistoricalUrls')}</p>
                    <p className="text-sm text-muted-foreground">
                      {t('wayback.queryingTheWaybackMachineThis')}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Results */}
        {results && (
          <div className="space-y-6">
            {/* Stats */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Card>
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <Link className="h-8 w-8 text-blue-500" />
                    <div>
                      <p className="text-2xl font-bold">{totalUrls.toLocaleString()}</p>
                      <p className="text-sm text-muted-foreground">{t('common.totalUrls')}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <FileWarning className="h-8 w-8 text-orange-500" />
                    <div>
                      <p className="text-2xl font-bold">{interestingCount.toLocaleString()}</p>
                      <p className="text-sm text-muted-foreground">{t('common.interesting')}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <FileText className="h-8 w-8 text-green-500" />
                    <div>
                      <p className="text-2xl font-bold">{uniquePathsCount.toLocaleString()}</p>
                      <p className="text-sm text-muted-foreground">{t('common.uniquePaths')}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-4">
                  <div className="flex items-center gap-3">
                    <Clock className="h-8 w-8 text-gray-500" />
                    <div>
                      <p className="text-2xl font-bold">
                        {(results.elapsed_time || 0).toFixed(1)}s
                      </p>
                      <p className="text-sm text-muted-foreground">{t('common.elapsed')}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Domain Results (for organization mode) */}
            {results.domain_results && results.domain_results.length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle>{t('common.domainResults')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('common.domain')}</TableHead>
                        <TableHead>{t('common.status')}</TableHead>
                        <TableHead className="text-right">{t('common.urls')}</TableHead>
                        <TableHead className="text-right">{t('common.interesting')}</TableHead>
                        <TableHead className="text-right">{t('common.time')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {results.domain_results.map((dr) => (
                        <TableRow key={dr.domain}>
                          <TableCell className="font-mono text-sm">{dr.domain}</TableCell>
                          <TableCell>
                            {dr.success ? (
                              <Badge variant="default" className="bg-green-600">
                                <CheckCircle className="h-3 w-3 mr-1" />
                                {t('common.success')}
                              </Badge>
                            ) : (
                              <Badge variant="destructive">
                                <XCircle className="h-3 w-3 mr-1" />
                                {dr.error?.substring(0, 20) || t('common.failed')}
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-right">{dr.url_count}</TableCell>
                          <TableCell className="text-right">{dr.interesting_count}</TableCell>
                          <TableCell className="text-right">{dr.elapsed_time.toFixed(1)}s</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            )}

            {/* File Extensions */}
            {Object.keys(results.file_extensions).length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle>{t('discoveryAppStructureContent.fileExtensionsFound')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(results.file_extensions).slice(0, 30).map(([ext, count]) => (
                      <Badge key={ext} variant="secondary" className="flex items-center gap-1">
                        {ext}
                        <span className="text-xs bg-muted px-1 rounded">{count}</span>
                      </Badge>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* URLs */}
            <Card>
              <CardHeader>
                <div className="flex justify-between items-center">
                  <CardTitle>{t('common.discoveredUrls')}</CardTitle>
                  <Button variant="outline" size="sm" onClick={downloadResults}>
                    <Download className="h-4 w-4 mr-2" />
                    {t('common.exportJson')}
                  </Button>
                </div>
                <div className="flex gap-2 mt-2">
                  <Button
                    variant={activeTab === 'interesting' ? 'default' : 'outline'}
                    size="sm"
                    onClick={() => setActiveTab('interesting')}
                  >
                    <AlertTriangle className="h-4 w-4 mr-1" />
                    {t('wayback.interesting', { interesting_urlsCount: results.interesting_urls.length })}
                  </Button>
                  <Button
                    variant={activeTab === 'all' ? 'default' : 'outline'}
                    size="sm"
                    onClick={() => setActiveTab('all')}
                  >
                    {t('wayback.allUrls', { urlsCount: results.urls.length })}
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="max-h-96 overflow-y-auto space-y-1">
                  {activeTab === 'interesting' && (
                    results.interesting_urls.length > 0 ? (
                      results.interesting_urls.slice(0, 200).map((url, i) => (
                        <div key={i} className="flex items-center gap-2 p-2 bg-muted/50 rounded text-sm font-mono hover:bg-muted">
                          <a
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex-1 truncate text-primary hover:underline"
                          >
                            {url}
                          </a>
                          <ExternalLink className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                        </div>
                      ))
                    ) : (
                      <p className="text-muted-foreground">{t('discovery.noInterestingUrlsFound')}</p>
                    )
                  )}
                  {activeTab === 'all' && (
                    results.urls.length > 0 ? (
                      results.urls.slice(0, 500).map((url, i) => (
                        <div key={i} className="flex items-center gap-2 p-2 bg-muted/50 rounded text-sm font-mono hover:bg-muted">
                          <a
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex-1 truncate text-primary hover:underline"
                          >
                            {url}
                          </a>
                          <ExternalLink className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                        </div>
                      ))
                    ) : (
                      <p className="text-muted-foreground">{t('discovery.noUrlsFound')}</p>
                    )
                  )}
                  {((activeTab === 'interesting' && results.interesting_urls.length > 200) ||
                    (activeTab === 'all' && results.urls.length > 500)) && (
                    <p className="text-sm text-muted-foreground p-2">
                      {t('common.showingFirst')} {activeTab === 'interesting' ? 200 : 500} {t('discovery.urlsExportJsonForFull')}
                    </p>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        )}

        {/* Help Section */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">{t('discovery.aboutWaybackUrls')}</CardTitle>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground space-y-2">
            <p>
              <strong>{t('discovery.whatIsWaybackurls')}</strong> {t('wayback.aToolBy')}
              <a href="https://github.com/tomnomnom/waybackurls" target="_blank" rel="noopener noreferrer" className="text-primary underline">
                {t('common.tomnomnom')}
              </a>{t('wayback.thatFetchesAllUrlsThe')}
            </p>
            <p>
              <strong>{t('discovery.whyIsThisUseful')}</strong> {t('discovery.historicalUrlsCanReveal')}
            </p>
            <ul className="list-disc pl-6 space-y-1">
              <li>{t('discovery.oldForgottenEndpointsThatMay')}</li>
              <li>{t('discovery.apiEndpointsWithParameters')}</li>
              <li>{t('discovery.backupFilesConfigFilesAnd')}</li>
              <li>{t('discovery.adminPanelsAndLoginPages')}</li>
              <li>{t('wayback.developmentStagingEnvironments')}</li>
            </ul>
            <p>
              <strong>{t('common.interestingPatterns')}</strong> {t('wayback.urlsContainingAdminApiBackup')}
            </p>
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}














