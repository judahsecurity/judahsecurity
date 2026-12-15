'use client';

import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { MainLayout } from '@/components/layout/MainLayout';
import { AppAssetCard, isAppAsset } from '@/components/assets/AppAssetCard';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  ArrowLeft,
  RefreshCw,
  Loader2,
  Globe,
  Server,
  Shield,
  AlertTriangle,
  MapPin,
  Network,
  Clock,
  Eye,
  EyeOff,
  Lock,
  ExternalLink,
  Copy,
  CheckCircle,
  Cpu,
  AlertCircle,
  Tag,
  Camera,
  ImageIcon,
  Activity,
  FileText,
  Settings,
  Monitor,
  Smartphone,
  Wifi,
  Database,
  Calendar,
  Hash,
  Mail,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Search,
  Code,
  Link2,
  FolderSearch,
  ScanLine,
  CheckCircle2,
  MessageSquare,
  ChevronDown,
  Plus,
  FileDown,
  Radar,
} from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { api, getApiErrorMessage } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { ApplicationMap } from '@/components/assets/ApplicationMap';
import { SitemapInventory } from '@/components/assets/SitemapInventory';
import { AppGraphView } from '@/components/assets/AppGraphView';
import { DiscoveryPath } from '@/components/assets/DiscoveryPath';
import { AddFindingDialog } from '@/components/findings/AddFindingDialog';
import { LaunchAssessmentDialog } from '@/components/agent/LaunchAssessmentDialog';
import { useI18n, tr } from '@/i18n';

interface Technology {
  name: string;
  slug: string;
  categories: string[];
  version?: string;
}

interface PortService {
  id: number;
  port: number;
  protocol: string;
  service?: string;
  product?: string;
  version?: string;
  state: string;
  is_ssl: boolean;
  is_risky: boolean;
  port_string: string;
  scanned_ip?: string;  // IP address where port was found
  // Nmap verification fields
  verified?: boolean;
  verified_at?: string;
  verified_state?: string;  // open, filtered, closed from nmap
  verification_scanner?: string;
}

interface DiscoveryStep {
  step: number;
  source: string;
  match_type?: string;
  match_value?: string;
  query_domain?: string;
  timestamp?: string;
  confidence?: number;
}

interface Screenshot {
  id: number;
  url: string;
  status: string;
  file_path?: string;
  thumbnail_path?: string;
  http_status?: number;
  page_title?: string;
  captured_at: string;
  has_changed?: boolean;
  change_percentage?: number;
}

interface Vulnerability {
  id: number;
  title: string;
  name?: string;
  description?: string;
  severity: string;
  cvss_score?: number;
  cvss_vector?: string;
  cve_id?: string;
  cwe_id?: string;
  references?: string[];
  asset_id: number;
  scan_id?: number;
  detected_by?: string;
  template_id?: string;
  matcher_name?: string;
  status: string;
  assigned_to?: string;
  evidence?: string;
  proof_of_concept?: string;
  remediation?: string;
  remediation_deadline?: string;
  first_detected: string;
  last_detected: string;
  resolved_at?: string;
  tags?: string[];
  host?: string;
  matched_at?: string;
}

interface Asset {
  id: number;
  name: string;
  asset_type: string;
  value: string;
  root_domain?: string;
  live_url?: string;
  organization_id: number;
  parent_id?: number;
  status: string;
  description?: string;
  tags: string[];
  metadata_: Record<string, any>;
  discovery_source?: string;
  discovery_chain?: DiscoveryStep[];
  bundle_id?: string | null;
  app_name?: string | null;
  platform?: string | null;
  association_reason?: string;
  association_confidence?: number;
  first_seen: string;
  last_seen: string;
  risk_score: number;
  criticality: string;
  is_monitored: boolean;
  is_live?: boolean;
  http_status?: number;
  http_title?: string;
  dns_records: Record<string, any>;
  ip_address?: string;
  ip_addresses?: string[];
  ip_relationships?: Array<{ ip: string; role: 'cdn_edge' | 'observed'; provider?: string | null }>;
  parent_domain?: string;
  ip_history?: Array<{ip: string; first_seen: string; last_seen: string; removed_at?: string}>;
  latitude?: string;
  longitude?: string;
  city?: string;
  country?: string;
  country_code?: string;
  region?: string;
  isp?: string;
  in_scope: boolean;
  is_owned: boolean;
  netblock_id?: number;
  asn?: string;
  // Hosting classification (for IP assets)
  hosting_type?: string;  // owned, cloud, cdn, third_party, unknown
  hosting_provider?: string;  // azure, aws, gcp, cloudflare, etc.
  is_ephemeral_ip?: boolean;  // True if IP could change
  resolved_from?: string;  // Domain this IP was resolved from
  technologies: Technology[];
  port_services: PortService[];
  open_ports_count: number;
  risky_ports_count: number;
  created_at: string;
  updated_at: string;
  // Risk and Criticality scores
  acs_score?: number;
  acs_drivers?: Record<string, any>;
  ars_score?: number;
  system_type?: string;
  operating_system?: string;
  device_class?: string;
  device_subclass?: string;
  is_public?: boolean;
  is_licensed?: boolean;
  last_scan_id?: string;
  last_scan_name?: string;
  last_scan_date?: string;
  last_scan_target?: string;
  last_authenticated_scan_status?: string;
  vulnerability_count?: number;
  critical_vuln_count?: number;
  high_vuln_count?: number;
  medium_vuln_count?: number;
  low_vuln_count?: number;
  // Discovered endpoints and parameters (from Katana, ParamSpider)
  endpoints?: string[];
  parameters?: string[];
  js_files?: string[];
  // Login portals / discovered paths on this host (from login portal scan)
  login_portals?: Array<{ url: string; type?: string; status?: number; title?: string; verified?: boolean }>;
  rest_endpoints?: Array<{
    method?: string;
    path?: string;
    parameters?: string[];
    param_count?: number;
    access?: string;
    status?: number | null;
  }>;
  api_specs?: Array<{ url?: string; title?: string; version?: string; last_captured?: string }>;
}

const assetTypeIcons: Record<string, any> = {
  domain: Globe,
  subdomain: Globe,
  ip_address: Server,
  url: ExternalLink,
  port: Network,
  service: Cpu,
  certificate: Lock,
  api_endpoint: Database,
  app: Smartphone,
};

const TABS = [
  { id: 'details', get label() { return tr('common.details'); }, icon: FileText },
  { id: 'discovery', get label() { return tr('nav.discovery'); }, icon: Radar },
  { id: 'app-structure', get label() { return tr('common.appStructure'); }, icon: FolderSearch },
  { id: 'findings', get label() { return tr('nav.findings'); }, icon: Shield },
  { id: 'ports', get label() { return tr('common.openPorts'); }, icon: Network },
  { id: 'activity', get label() { return tr('common.activity'); }, icon: Activity },
  { id: 'mitigations', get label() { return tr('common.mitigations'); }, icon: Settings },
];

export default function AssetDetailPage() {
  const { t: tl } = useI18n();
  const params = useParams();
  const router = useRouter();
  const assetId = params.id as string;
  const [asset, setAsset] = useState<Asset | null>(null);
  const [screenshots, setScreenshots] = useState<Screenshot[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [activeTab, setActiveTab] = useState('details');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [copied, setCopied] = useState(false);
  const [capturingScreenshot, setCapturingScreenshot] = useState(false);
  const [lookingUpVT, setLookingUpVT] = useState(false);
  const [enrichingIp, setEnrichingIp] = useState(false);
  const [acsDialogOpen, setAcsDialogOpen] = useState(false);
  const [editingAcs, setEditingAcs] = useState(5);
  const [savingAcs, setSavingAcs] = useState(false);
  const [appStructure, setAppStructure] = useState<{
    summary: {
      total_paths: number;
      total_urls: number;
      total_parameters: number;
      total_js_files: number;
      total_api_endpoints: number;
      total_interesting_urls: number;
      scans_included: number;
      sitemap_count?: number;
      rest_api_count?: number;
      external_count?: number;
      secrets_count?: number;
      login_count?: number;
      sso_count?: number;
      screenshot_count?: number;
    };
    paths: string[];
    urls: string[];
    parameters: string[];
    js_files: string[];
    api_endpoints: string[];
    interesting_urls: string[];
    source_breakdown: Record<string, Record<string, number>>;
    sitemap?: Array<{
      kind: string;
      path: string;
      url: string;
      host?: string | null;
      method?: string | null;
      has_secrets?: boolean;
      has_login?: boolean;
      has_sso?: boolean;
      screenshot_count?: number;
      http_status?: number | null;
    }>;
    rest_api_endpoints?: Array<any>;
    external_urls?: Array<any>;
    sitemap_filters?: Record<string, number>;
    rest_summary?: Record<string, any>;
    api_specs?: Array<Record<string, any>>;
  } | null>(null);
  const [addFindingDialogOpen, setAddFindingDialogOpen] = useState(false);
  const [exportingReport, setExportingReport] = useState(false);
  const [appStructureLoading, setAppStructureLoading] = useState(false);
  const [verifyingPorts, setVerifyingPorts] = useState<Set<number>>(new Set());
  const { toast } = useToast();

  // Handle port verification with nmap
  const handleVerifyPort = async (portId: number) => {
    setVerifyingPorts((prev: Set<number>) => new Set(Array.from(prev).concat(portId)));
    
    try {
      const response = await api.request(`/ports/${portId}/verify`, {
        method: 'POST',
      });
      
      toast({
        title: tl('common.portVerified'),
        description: tl('assetsIdDetail.portIs', { port: response.port, value: response.state?.toUpperCase() || 'UNKNOWN', value2: response.service ? ` (${response.service})` : '' }),
        variant: response.state === 'open' ? 'default' : 'destructive',
      });
      
      // Refresh asset data to show updated verification status
      fetchAsset();
    } catch (error: any) {
      toast({
        title: tl('common.verificationFailed'),
        description: error?.response?.data?.detail || tl('assetsIdDetail.failedToVerifyPortWith'),
        variant: 'destructive',
      });
    } finally {
      setVerifyingPorts((prev: Set<number>) => {
        const newSet = new Set(prev);
        newSet.delete(portId);
        return newSet;
      });
    }
  };

  // Handle verifying all ports on this asset
  const handleVerifyAllPorts = async () => {
    if (!asset?.port_services?.length) return;
    
    const unverifiedPorts = asset.port_services.filter(p => !p.verified && p.state?.toLowerCase() === 'open');
    
    if (unverifiedPorts.length === 0) {
      toast({
        title: tl('assetsIdDetail.allPortsVerified'),
        description: tl('assetsIdDetail.allOpenPortsOnThis'),
      });
      return;
    }
    
    if (unverifiedPorts.length > 20) {
      // For many ports, use bulk verify
      try {
        const response = await api.request('/ports/verify-bulk', {
          method: 'POST',
          body: JSON.stringify(unverifiedPorts.map(p => p.id)),
        });
        
        toast({
          title: tl('assetsIdDetail.bulkVerificationQueued'),
          description: tl('assetsIdDetail.backgroundScanCreatedToVerify', { unverifiedPortsCount: unverifiedPorts.length }),
        });
      } catch (error: any) {
        toast({
          title: tl('assetsIdDetail.bulkVerificationFailed'),
          description: error?.response?.data?.detail || tl('assetsIdDetail.failedToQueueBulkVerification'),
          variant: 'destructive',
        });
      }
    } else {
      // Verify ports one by one for smaller counts
      for (const port of unverifiedPorts) {
        await handleVerifyPort(port.id);
      }
    }
  };

  const handleVirusTotalLookup = async () => {
    if (!asset) return;
    
    setLookingUpVT(true);
    try {
      const result = await api.lookupVirusTotal(asset.id);
      toast({ 
        title: tl('assetsIdDetail.virustotalLookupComplete'),
        description: result.message || tl('assetsIdDetail.reputationDataRetrieved')
      });
      fetchAsset(); // Refresh to show new VT data
    } catch (error: any) {
      toast({
        title: tl('assetsIdDetail.virustotalLookupFailed'),
        description: error?.response?.data?.detail || tl('assetsIdDetail.failedToLookupReputation'),
        variant: 'destructive',
      });
    } finally {
      setLookingUpVT(false);
    }
  };

  const handleIpIntelligenceLookup = async () => {
    if (!asset) return;

    setEnrichingIp(true);
    try {
      const enriched = await api.enrichAssetGeolocation(asset.id, {
        provider: 'ipinfo',
        includeHostedDomains: true,
      });
      setAsset(enriched);
      const hostedCount = enriched.metadata_?.ip_intelligence?.hosted_domain_count || 0;
      toast({
        title: tl('assetsIdDetail.ipIntelligenceUpdated'),
        description: hostedCount
          ? tl('assetsIdDetail.networkAndLocationEnrichedCo', { hostedCount })
          : tl('assetsIdDetail.networkAndLocationEnrichmentCompleted'),
      });
    } catch (error: any) {
      toast({
        title: tl('assetsIdDetail.ipIntelligenceLookupFailed'),
        description: error?.response?.data?.detail || tl('assetsIdDetail.couldNotEnrichThisAsset'),
        variant: 'destructive',
      });
    } finally {
      setEnrichingIp(false);
    }
  };

  const fetchAsset = async () => {
    try {
      const [assetData, screenshotData, vulnData] = await Promise.all([
        api.getAsset(parseInt(assetId)),
        api.getAssetScreenshots(parseInt(assetId)).catch(() => ({ screenshots: [] })),
        api.getVulnerabilitiesForAsset(parseInt(assetId), { limit: 50 }).catch(() => [])
      ]);
      setAsset(assetData);
      setScreenshots(screenshotData.screenshots || []);
      
      // Sort vulnerabilities by severity: critical, high, medium, low, info
      const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      const sortedVulns = (Array.isArray(vulnData) ? vulnData : []).sort((a: Vulnerability, b: Vulnerability) => {
        const orderA = severityOrder[a.severity?.toLowerCase()] ?? 5;
        const orderB = severityOrder[b.severity?.toLowerCase()] ?? 5;
        return orderA - orderB;
      });
      setVulnerabilities(sortedVulns);
    } catch (error) {
      toast({
        title: tl('common.error'),
        description: tl('assetsIdDetail.failedToFetchAssetDetails'),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  const fetchAppStructure = async () => {
    if (appStructureLoading || appStructure) return;
    
    setAppStructureLoading(true);
    try {
      const data = await api.getAppStructureByAsset(parseInt(assetId));
      setAppStructure(data);
    } catch (error) {
      console.error('Failed to fetch app structure:', error);
      // Set empty structure if API fails
      setAppStructure({
        summary: { total_paths: 0, total_urls: 0, total_parameters: 0, total_js_files: 0, total_api_endpoints: 0, total_interesting_urls: 0, scans_included: 0 },
        paths: [],
        urls: [],
        parameters: [],
        js_files: [],
        api_endpoints: [],
        interesting_urls: [],
        source_breakdown: {},
        sitemap: [],
        rest_api_endpoints: [],
        external_urls: [],
        sitemap_filters: {},
      });
    } finally {
      setAppStructureLoading(false);
    }
  };

  const handleCaptureScreenshot = async () => {
    if (!asset) return;
    
    setCapturingScreenshot(true);
    try {
      await api.captureScreenshot(asset.id);
      toast({ title: tl('assetsIdDetail.screenshotCapturedSuccessfully') });
      fetchAsset();
    } catch (error) {
      toast({
        title: tl('common.error'),
        description: tl('assetsIdDetail.failedToCaptureScreenshot'),
        variant: 'destructive',
      });
    } finally {
      setCapturingScreenshot(false);
    }
  };

  const handleOpenAcsDialog = () => {
    if (asset) {
      setEditingAcs(asset.acs_score || 5);
      setAcsDialogOpen(true);
    }
  };

  const handleSaveAcs = async () => {
    if (!asset) return;
    
    setSavingAcs(true);
    try {
      await api.updateAsset(asset.id, { acs_score: editingAcs } as any);
      toast({ title: tl('assetsIdDetail.acsScoreUpdatedSuccessfully') });
      setAcsDialogOpen(false);
      fetchAsset();
    } catch (error) {
      toast({
        title: tl('common.error'),
        description: tl('assetsIdDetail.failedToUpdateAcsScore'),
        variant: 'destructive',
      });
    } finally {
      setSavingAcs(false);
    }
  };

  const handleCalculateRiskDrivers = async () => {
    if (!asset) return;
    
    setSavingAcs(true);
    try {
      const result = await api.post(`/assets/${asset.id}/calculate-risk-drivers`);
      toast({ 
        title: tl('assetsIdDetail.riskDriversCalculated'),
        description: `Risk level: ${result.data?.risk_drivers?.overall_risk?.level || 'unknown'}`
      });
      setAcsDialogOpen(false);
      fetchAsset();
    } catch (error) {
      toast({
        title: tl('common.error'),
        description: tl('assetsIdDetail.failedToCalculateRiskDrivers'),
        variant: 'destructive',
      });
    } finally {
      setSavingAcs(false);
    }
  };

  useEffect(() => {
    fetchAsset();
  }, [assetId]);

  // Fetch app structure when tab is selected
  useEffect(() => {
    if (activeTab === 'app-structure' && !appStructure && !appStructureLoading) {
      fetchAppStructure();
    }
  }, [activeTab]);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchAsset();
  };

  const handleExportReport = async (format: 'pdf' | 'docx' = 'pdf') => {
    if (!asset) return;
    const label = format === 'docx' ? 'Word' : 'PDF';
    const mime = format === 'docx'
      ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
      : 'application/pdf';

    setExportingReport(true);
    try {
      const response = await api.generateAssetReport(parseInt(assetId), { format, include_info: false });

      const blob = new Blob([response], { type: mime });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `findings_report_${asset.value.replace(/[^a-zA-Z0-9.-]/g, '_')}.${format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      
      toast({
        title: tl('common.reportDownloaded'),
        description: tl('assetsIdDetail.reportHasBeenDownloadedSuccessfully', { label }),
      });
    } catch (error) {
      toast({
        title: tl('common.exportFailed2'),
        description: getApiErrorMessage(error, `Failed to generate ${label} report`),
        variant: 'destructive',
      });
    } finally {
      setExportingReport(false);
    }
  };

  const handleFindingAdded = () => {
    fetchAsset();
  };

  const handleCopyValue = (value: string) => {
    navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      toast({ title: tl('assetsIdDetail.copiedToClipboard') });
  };

  const getSeverityColor = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case 'critical': return 'bg-red-600 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-green-500 text-white';
      case 'info': return 'bg-blue-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  const getVulnStatusColor = (status: string) => {
    switch (status?.toLowerCase()) {
      case 'open': return 'bg-red-500/20 text-red-400 border-red-500/30';
      case 'in_progress': return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30';
      case 'resolved': return 'bg-green-500/20 text-green-400 border-green-500/30';
      default: return 'bg-gray-500/20 text-gray-400 border-gray-500/30';
    }
  };

  const formatVulnAge = (firstDetected: string) => {
    const start = new Date(firstDetected);
    const now = new Date();
    const diffDays = Math.floor((now.getTime() - start.getTime()) / (1000 * 60 * 60 * 24));
    if (diffDays === 0) return 'Today';
    if (diffDays === 1) return '1 day';
    if (diffDays < 30) return `${diffDays} days`;
    return `${Math.floor(diffDays / 30)} months`;
  };

  const getACSColor = (score: number) => {
    if (score >= 8) return 'text-red-500';
    if (score >= 6) return 'text-orange-500';
    if (score >= 4) return 'text-yellow-500';
    return 'text-green-500';
  };

  const getARSColor = (score: number) => {
    if (score >= 80) return 'text-red-500';
    if (score >= 60) return 'text-orange-500';
    if (score >= 40) return 'text-yellow-500';
    if (score >= 20) return 'text-blue-500';
    return 'text-green-500';
  };

  if (loading) {
    return (
      <MainLayout>
        <div className="flex items-center justify-center h-96">
          <Loader2 className="h-8 w-8 animate-spin" />
        </div>
      </MainLayout>
    );
  }

  if (!asset) {
    return (
      <MainLayout>
        <div className="flex flex-col items-center justify-center h-96 gap-4">
          <AlertTriangle className="h-12 w-12 text-muted-foreground" />
          <p className="text-muted-foreground">{tl('assetsIdDetail.assetNotFound')}</p>
          <Button variant="outline" onClick={() => router.push('/assets')}>
            <ArrowLeft className="h-4 w-4 mr-2" />
            {tl('assetsIdDetail.backToAssets')}
          </Button>
        </div>
      </MainLayout>
    );
  }

  const AssetIcon = assetTypeIcons[(asset.asset_type || '').toLowerCase()] || Monitor;
  const acsScore = asset.acs_score || 5;
  const arsScore = asset.ars_score || asset.risk_score || 0;
  const vulnCount = asset.vulnerability_count || vulnerabilities.length;
  const ipIntelligence = asset.metadata_?.ip_intelligence || {};
  const assessmentFingerprint = asset.metadata_?.assessment_api_fingerprint as {
    captured_sample_count?: number;
    observed_api_metadata_count?: number;
    observed_at?: string;
    technology_indicators?: Array<{ tech: string; confidence?: string }>;
  } | undefined;
  const jsReviews = (Array.isArray(asset.metadata_?.assessment_js_reviews)
    ? asset.metadata_.assessment_js_reviews : []) as Array<{
      url: string;
      status: string;
      counts?: { gitleaks?: number; regex?: number; client_signing?: number };
      observed_at?: string;
    }>;

  return (
    <MainLayout>
      {/* Header with Asset Name and ID */}
      <div className="border-b bg-card">
        <div className="p-6">
        <div className="flex items-center justify-between">
            <div className="flex items-center gap-4">
              <Button variant="ghost" size="icon" onClick={() => router.push('/assets')}>
                <ArrowLeft className="h-5 w-5" />
          </Button>
              <div className="flex items-center gap-3">
                <AssetIcon className="h-8 w-8 text-primary" />
                <div>
                  <h1 className="text-2xl font-bold font-mono">{asset.value}</h1>
                  <div className="flex items-center gap-2 text-sm text-muted-foreground">
                    <span>{tl('assetsIdDetail.assetId', { id: asset.id })}</span>
                    <Button variant="ghost" size="icon" className="h-5 w-5" onClick={() => handleCopyValue(String(asset.id))}>
                      <Copy className="h-3 w-3" />
            </Button>
                  </div>
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Badge variant="outline" className="gap-1">
                <Database className="h-3 w-3" />
                {tl('common.dataSources')}
              </Badge>
              <LaunchAssessmentDialog
                defaultTarget={asset.value}
                trigger={
                  <Button variant="default">
                    <MessageSquare className="h-4 w-4 mr-2" />
                    {tl('assetsIdDetail.runAgentAssessment')}
                  </Button>
                }
              />
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline">
                    {tl('common.runScan')}
                    <ChevronDown className="h-4 w-4 ml-2" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem
                    onClick={async () => {
                      try {
                        await api.createScan({
                          name: `Login portal - ${asset.value}`,
                          organization_id: asset.organization_id,
                          scan_type: 'login_portal',
                          targets: [asset.value],
                        });
                        toast({ title: tl('common.scanStarted'), description: tl('assetsIdDetail.loginPortalScanQueuedResults') });
                      } catch (e: unknown) {
                        toast({ variant: 'destructive', title: tl('assetsIdDetail.failedToStartScan'), description: getApiErrorMessage(e) });
                      }
                    }}
                  >
                    {tl('common.loginPortal')}
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onClick={async () => {
                      try {
                        await api.createScan({
                          name: `Technology - ${asset.value}`,
                          organization_id: asset.organization_id,
                          scan_type: 'technology',
                          targets: [asset.value],
                        });
                        toast({ title: tl('common.scanStarted'), description: tl('assetsIdDetail.technologyScanQueuedResultsWill') });
                      } catch (e: unknown) {
                        toast({ variant: 'destructive', title: tl('assetsIdDetail.failedToStartScan'), description: getApiErrorMessage(e) });
                      }
                    }}
                  >
                    {tl('common.technology')}
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onClick={async () => {
                      try {
                        await api.createScan({
                          name: `Port scan - ${asset.value}`,
                          organization_id: asset.organization_id,
                          scan_type: 'port_scan',
                          targets: [asset.value],
                        });
                        toast({ title: tl('common.scanStarted'), description: tl('assetsIdDetail.portScanQueuedResultsWill') });
                      } catch (e: unknown) {
                        toast({ variant: 'destructive', title: tl('assetsIdDetail.failedToStartScan'), description: getApiErrorMessage(e) });
                      }
                    }}
                  >
                    {tl('common.portScan')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            <Button variant="outline" onClick={handleRefresh} disabled={refreshing}>
              <RefreshCw className={`h-4 w-4 mr-2 ${refreshing ? 'animate-spin' : ''}`} />
              {tl('common.refresh')}
            </Button>
          </div>
        </div>

          {/* Score Cards */}
          <div className="grid grid-cols-4 gap-4 mt-6">
            {/* ARS Score - Asset Risk Score */}
            <Card className="border-2">
              <CardContent className="p-4">
                <div className="text-sm text-muted-foreground mb-1">ARS</div>
                <div className="flex items-baseline gap-1">
                  <span className={`text-3xl font-bold ${getARSColor(arsScore)}`}>
                    {arsScore}
                  </span>
                  <span className="text-muted-foreground">/100</span>
              </div>
                <div className="h-2 bg-muted rounded-full mt-2 overflow-hidden">
                  <div 
                    className={`h-full rounded-full ${arsScore >= 80 ? 'bg-red-500' : arsScore >= 60 ? 'bg-orange-500' : arsScore >= 40 ? 'bg-yellow-500' : arsScore >= 20 ? 'bg-blue-500' : 'bg-green-500'}`}
                    style={{ width: `${arsScore}%` }}
                  />
            </div>
          </CardContent>
        </Card>

            {/* ACS Score - Asset Criticality Score */}
            <Card className="border-2">
              <CardContent className="p-4">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-sm text-muted-foreground">ACS</span>
                  <Button variant="ghost" size="icon" className="h-5 w-5" onClick={handleOpenAcsDialog} title={tl('assetsIdDetail.editAcsScore')}>
                    <Settings className="h-3 w-3" />
                  </Button>
                </div>
                <div className="flex items-baseline gap-1">
                  <span className={`text-3xl font-bold ${getACSColor(acsScore)}`}>{acsScore}</span>
                  <span className="text-muted-foreground">/10</span>
                </div>
                <div className="h-2 bg-muted rounded-full mt-2 overflow-hidden">
                  <div 
                    className={`h-full rounded-full ${acsScore >= 8 ? 'bg-red-500' : acsScore >= 6 ? 'bg-orange-500' : acsScore >= 4 ? 'bg-yellow-500' : 'bg-green-500'}`}
                    style={{ width: `${(acsScore / 10) * 100}%` }}
                  />
              </div>
            </CardContent>
          </Card>

            {/* Risk Drivers */}
            <Card className="border-2">
              <CardContent className="p-4">
                <div className="text-sm text-muted-foreground mb-2">{tl('common.riskDrivers')}</div>
                <div className="flex flex-wrap gap-1">
                  {/* System type profile — data sensitivity classification */}
                  {asset.acs_drivers?.system_type_profile && (
                    <Badge
                      className={`text-xs ${
                        asset.acs_drivers.system_type_profile.risk === 'critical'
                          ? 'bg-purple-600/20 text-purple-300 border-purple-600/40'
                          : 'bg-orange-500/20 text-orange-300 border-orange-500/40'
                      }`}
                      title={[
                        asset.acs_drivers.system_type_profile.reason,
                        asset.acs_drivers.system_type_profile.data_labels?.join(', '),
                        `ACS floor: ${asset.acs_drivers.system_type_profile.acs_floor}`,
                      ].join(' · ')}
                    >
                      {asset.acs_drivers.system_type_profile.system_type?.replace(/_/g, ' ')}
                    </Badge>
                  )}
                  {/* Login Portal */}
                  {asset.acs_drivers?.login_portal && (
                    <Badge className="text-xs bg-red-500/20 text-red-400 border-red-500/30">
                      {tl('common.loginPortal2')}
                    </Badge>
                  )}
                  {/* High-risk Technologies */}
                  {asset.acs_drivers?.technologies?.count > 0 && (
                    <Badge className={`text-xs ${
                      asset.acs_drivers?.technologies?.risk === 'critical' ? 'bg-red-500/20 text-red-400 border-red-500/30' :
                      asset.acs_drivers?.technologies?.risk === 'high' ? 'bg-orange-500/20 text-orange-400 border-orange-500/30' :
                      'bg-yellow-500/20 text-yellow-400 border-yellow-500/30'
                    }`}>
                      {asset.acs_drivers?.technologies?.items?.[0]?.reason || tl('common.highRiskTech')}
                    </Badge>
                  )}
                  {/* Risky Ports */}
                  {asset.acs_drivers?.risky_ports?.count > 0 && (
                    <Badge className={`text-xs ${
                      asset.acs_drivers?.risky_ports?.risk === 'critical' ? 'bg-red-500/20 text-red-400 border-red-500/30' :
                      'bg-orange-500/20 text-orange-400 border-orange-500/30'
                    }`}>
                      {asset.acs_drivers?.risky_ports?.count} {tl('common.riskyPortS')}
                    </Badge>
                  )}
                  {/* Vulnerabilities */}
                  {asset.acs_drivers?.vulnerabilities?.critical > 0 && (
                    <Badge className="text-xs bg-red-500/20 text-red-400 border-red-500/30">
                      {asset.acs_drivers?.vulnerabilities?.critical} {tl('common.criticalVulnS')}
                    </Badge>
                  )}
                  {/* Public Facing */}
                  {asset.acs_drivers?.public_facing && (
                    <Badge variant="secondary" className="text-xs">
                      {tl('common.public')}
                    </Badge>
                  )}
                  {/* Owned Infrastructure */}
                  {asset.acs_drivers?.owned_infrastructure && (
                    <Badge variant="secondary" className="text-xs">
                      {tl('common.ownedInfra')}
                    </Badge>
                  )}
                  {/* Device Class fallback if no drivers */}
                  {(!asset.acs_drivers || Object.keys(asset.acs_drivers).length === 0) && asset.device_class && (
                    <Badge variant="secondary" className="text-xs">{asset.device_class}</Badge>
                  )}
                  {/* No drivers message */}
                  {(!asset.acs_drivers || Object.keys(asset.acs_drivers).length === 0) && !asset.device_class && (
                    <span className="text-xs text-muted-foreground">{tl('assetsIdDetail.runRiskAnalysisToPopulate')}</span>
                  )}
              </div>
            </CardContent>
          </Card>

            {/* Vulnerabilities Count */}
            <Card className="border-2">
              <CardContent className="p-4">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-sm text-muted-foreground">{tl('common.vulnerabilities')}</span>
                  <AlertCircle className="h-4 w-4 text-muted-foreground" />
                </div>
                <div className="text-3xl font-bold">{vulnCount}</div>
                <div className="h-2 bg-muted rounded-full mt-2 overflow-hidden">
                  <div className="h-full bg-primary rounded-full" style={{ width: vulnCount > 0 ? '100%' : '0%' }} />
              </div>
            </CardContent>
          </Card>
          </div>

          {/* Tab Navigation */}
          <div className="flex gap-1 mt-6 border-b">
            {TABS.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 px-4 py-3 text-sm font-medium border-b-2 transition-colors ${
                  activeTab === tab.id 
                    ? 'border-primary text-primary bg-primary/5' 
                    : 'border-transparent text-muted-foreground hover:text-foreground hover:bg-muted/50'
                }`}
              >
                <tab.icon className="h-4 w-4" />
                {tab.label}
              </button>
            ))}
                </div>
              </div>
        </div>

      {/* Tab Content */}
      <div className="p-6 space-y-6">
        {/* Details Tab */}
        {activeTab === 'details' && (
          <>
            {isAppAsset(asset) && <AppAssetCard asset={asset} />}
            {/* Asset Information */}
        <Card>
          <CardHeader>
                <div className="flex items-center gap-2">
                  <Monitor className="h-5 w-5" />
                  <CardTitle>{tl('common.asset')}</CardTitle>
                </div>
                <CardDescription>{tl('assetsIdDetail.generalInformationAndProperties')}</CardDescription>
          </CardHeader>
          <CardContent>
                <div className="grid grid-cols-2 gap-x-8 gap-y-4">
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.systemType')}</span>
                    <span className="font-medium">{asset.system_type || asset.asset_type?.replace(/_/g, ' ')}</span>
                  </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.operatingSystem')}</span>
                    <span className="font-medium">{asset.operating_system || '—'}</span>
                  </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.public')}</span>
                    <span className="font-medium">{asset.is_public !== false ? tl('common.yes') : tl('common.no')}</span>
                  </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('assetsIdDetail.observedIpAddresses')}</span>
                    <span className="font-mono text-sm">
                      {(asset.ip_relationships?.length ?? 0) > 0
                        ? asset.ip_relationships!.map(link => `${link.ip}${link.role === 'cdn_edge' ? ' (CDN edge)' : ''}`).join(', ')
                        : (asset.ip_addresses?.length ?? 0) > 0
                        ? asset.ip_addresses!.join(', ')
                        : asset.ip_address 
                          ? asset.ip_address 
                          : asset.asset_type === 'ip_address' 
                            ? asset.value 
                            : '—'}
                    </span>
                  </div>
                  {asset.ip_relationships?.some(link => link.role === 'cdn_edge') && (
                    <div className="col-span-2 text-xs text-muted-foreground">{tl('assetsIdDetail.originIpIsUnverifiedA')}</div>
                  )}
                  {asset.acs_drivers?.overall_risk && (
                    <div className="col-span-2 flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('common.riskLevel')}</span>
                      <Badge className={`${
                        asset.acs_drivers?.overall_risk?.level === 'critical' ? 'bg-red-500' :
                        asset.acs_drivers?.overall_risk?.level === 'high' ? 'bg-orange-500' :
                        asset.acs_drivers?.overall_risk?.level === 'medium' ? 'bg-yellow-500' :
                        'bg-green-500'
                      }`}>
                        {asset.acs_drivers?.overall_risk?.level?.toUpperCase()}
                      </Badge>
                    </div>
                  )}
                  {asset.acs_drivers?.overall_risk?.factors?.length > 0 && (
                    <div className="col-span-2 py-2 border-b">
                      <span className="text-muted-foreground block mb-2">{tl('common.riskFactors')}</span>
                      <div className="flex flex-wrap gap-1">
                        {asset.acs_drivers?.overall_risk?.factors?.map((factor: string, idx: number) => (
                          <Badge key={idx} variant="outline" className="text-xs">
                            {factor}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.deviceClass')}</span>
                    <span className="font-medium">{asset.device_class || '—'}</span>
                  </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.deviceSubclasses')}</span>
                    <span className="font-medium">{asset.device_subclass || '—'}</span>
                  </div>
                </div>
          </CardContent>
        </Card>

            {/* Last Seen Information */}
          <Card>
            <CardHeader>
                <div className="flex items-center gap-2">
                  <Clock className="h-5 w-5" />
                  <CardTitle>{tl('common.lastSeen')}</CardTitle>
                </div>
                <CardDescription>{tl('assetsIdDetail.generalInformationAndProperties')}</CardDescription>
            </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-x-8 gap-y-4">
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.scanName')}</span>
                    <span className="font-medium">{asset.last_scan_name || asset.discovery_source || '—'}</span>
              </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('assetsIdDetail.lastScanId')}</span>
                    <span className="font-mono text-xs">{asset.last_scan_id || '—'}</span>
              </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('common.lastSeen')}</span>
                    <span className="font-medium">{formatDate(asset.last_seen)}</span>
              </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('assetsIdDetail.lastLicensedScan')}</span>
                    <span className="font-medium">{asset.last_scan_date ? formatDate(asset.last_scan_date) : formatDate(asset.last_seen)}</span>
                  </div>
                  <div className="flex justify-between py-2 border-b">
                <span className="text-muted-foreground">{tl('common.firstSeen')}</span>
                    <span className="font-medium">{formatDate(asset.first_seen)}</span>
              </div>
                  <div className="flex justify-between py-2 border-b">
                    <span className="text-muted-foreground">{tl('assetsIdDetail.lastScanTarget')}</span>
                    <span className="font-mono text-sm">{asset.last_scan_target || asset.value}</span>
              </div>
              </div>
              </CardContent>
            </Card>

            {/* Tags */}
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Tag className="h-5 w-5" />
                  <CardTitle>{tl('common.tags')}</CardTitle>
              </div>
              </CardHeader>
              <CardContent>
                {asset.tags && asset.tags.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {asset.tags.map((tag, idx) => (
                      <Badge key={idx} variant="secondary">{tag}</Badge>
                    ))}
                </div>
                ) : (
                  <p className="text-muted-foreground text-sm">{tl('assetsIdDetail.noTagsAssigned')}</p>
              )}
            </CardContent>
          </Card>

            {/* Network & Location */}
          <Card>
            <CardHeader>
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2">
                    <MapPin className="h-5 w-5" />
                    <CardTitle>{tl('assetsIdDetail.networkLocation')}</CardTitle>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={handleIpIntelligenceLookup}
                    disabled={enrichingIp}
                  >
                    {enrichingIp ? (
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    ) : (
                      <RefreshCw className="h-4 w-4 mr-2" />
                    )}
                    {tl('assetsIdDetail.enrichWithIpinfo')}
                  </Button>
                </div>
            </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-x-8 gap-y-4">
                  {/* Always show IP addresses - including for IP address type assets */}
                  {(() => {
                    // Determine which IPs to show
                    const ips: string[] = [];
                    if (asset.ip_relationships && asset.ip_relationships.length > 0) {
                      ips.push(...asset.ip_relationships.map(link => link.ip));
                    } else if (asset.ip_addresses && asset.ip_addresses.length > 0) {
                      ips.push(...asset.ip_addresses);
                    } else if (asset.ip_address) {
                      ips.push(asset.ip_address);
                    } else if (asset.asset_type === 'ip_address' && asset.value) {
                      ips.push(asset.value);
                    }
                    
                    return ips.length > 0 ? (
                      <div className="col-span-2 flex justify-between py-2 border-b">
                        <span className="text-muted-foreground">{tl('assetsIdDetail.observedIpAddress', { count: ips.length })}</span>
                        <div className="flex flex-wrap gap-1 justify-end">
                          {ips.filter(Boolean).map((ip, idx) => (
                            <Badge key={idx} variant="outline" className="font-mono text-xs">
                              {ip}{asset.ip_relationships?.find(link => link.ip === ip)?.role === 'cdn_edge' ? ' ' + tl('assetsIdDetail.cdnEdge') : ''}
                            </Badge>
                    ))}
                  </div>
                </div>
                    ) : null;
                  })()}
                  
                  {/* Show netblock link if asset is linked to a netblock */}
                  {asset.netblock_id && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('common.netblock')}</span>
                      <a href={`/netblocks/${asset.netblock_id}`} className="text-primary hover:underline font-mono text-sm">
                        {tl('assetsIdDetail.viewCidrBlock')}
                      </a>
                </div>
                  )}
                  
              {asset.asn && (
                    <div className="flex justify-between py-2 border-b">
                  <span className="text-muted-foreground">ASN</span>
                  <span className="font-mono">{asset.asn}</span>
                </div>
              )}
              {asset.isp && (
                    <div className="flex justify-between py-2 border-b">
                  <span className="text-muted-foreground">ISP</span>
                      <span className="font-medium">{asset.isp}</span>
                </div>
              )}
                  {ipIntelligence.as_type && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('common.networkType')}</span>
                      <span className="font-medium capitalize">{ipIntelligence.as_type}</span>
                    </div>
                  )}
                  {ipIntelligence.accuracy_radius && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('assetsIdDetail.geoAccuracyRadius')}</span>
                      <span className="font-medium">{ipIntelligence.accuracy_radius} {tl('common.km')}</span>
                    </div>
                  )}
                  {asset.city && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('common.city')}</span>
                      <span className="font-medium">{asset.city}</span>
                </div>
              )}
                  {asset.country && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('dashboard.breakdown.group.country')}</span>
                      <span className="font-medium">{asset.country} {asset.country_code && `(${asset.country_code})`}</span>
                </div>
              )}
                  {asset.region && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('common.region')}</span>
                      <span className="font-medium">{asset.region}</span>
                    </div>
                  )}
                  {ipIntelligence.provider && (
                    <div className="flex justify-between py-2 border-b">
                      <span className="text-muted-foreground">{tl('common.intelligenceSource')}</span>
                      <span className="font-medium capitalize">{ipIntelligence.provider}</span>
                    </div>
                  )}
                  {(['is_anonymous', 'is_hosting', 'is_anycast', 'is_mobile', 'is_satellite'] as const)
                    .some((flag) => ipIntelligence[flag]) && (
                    <div className="col-span-2 py-2 border-b">
                      <span className="text-muted-foreground block mb-2">{tl('common.networkSignals')}</span>
                      <div className="flex flex-wrap gap-2">
                        {ipIntelligence.is_anonymous && <Badge variant="destructive">{tl('common.anonymous')}</Badge>}
                        {ipIntelligence.is_hosting && <Badge variant="secondary">{tl('common.hosting')}</Badge>}
                        {ipIntelligence.is_anycast && <Badge variant="secondary">{tl('common.anycast')}</Badge>}
                        {ipIntelligence.is_mobile && <Badge variant="secondary">{tl('common.mobile')}</Badge>}
                        {ipIntelligence.is_satellite && <Badge variant="secondary">{tl('common.satellite')}</Badge>}
                      </div>
                    </div>
                  )}
                  {ipIntelligence.hosted_domains?.length > 0 && (
                    <div className="col-span-2 py-3 border-b">
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-muted-foreground">{tl('assetsIdDetail.coHostedDomainCandidates')}</span>
                        <Badge variant="outline">{ipIntelligence.hosted_domain_count || ipIntelligence.hosted_domains.length}</Badge>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {ipIntelligence.hosted_domains.map((domain: string) => (
                          <Badge key={domain} variant="secondary" className="font-mono text-xs">
                            {domain}
                          </Badge>
                        ))}
                      </div>
                      <p className="text-xs text-muted-foreground mt-2">
                        {tl('assetsIdDetail.domainsSharingThisIpAre')}
                      </p>
                    </div>
                  )}
                  
                  {/* Show message only if truly no network info and not an IP asset */}
                  {asset.asset_type !== 'ip_address' && 
                   !asset.ip_address && (!asset.ip_addresses || asset.ip_addresses.length === 0) && 
                   !asset.asn && !asset.isp && !asset.city && !asset.country && !asset.netblock_id && (
                    <div className="col-span-2 text-center py-4 text-muted-foreground">
                      {tl('assetsIdDetail.noNetworkInformationAvailableRun')}
                    </div>
              )}
                </div>
            </CardContent>
          </Card>

            {/* DNS Records */}
            {asset.asset_type === 'domain' && asset.metadata_?.dns_records && (
          <Card>
            <CardHeader>
                  <div className="flex items-center gap-2">
                    <Globe className="h-5 w-5" />
                    <CardTitle>{tl('common.dnsRecords')}</CardTitle>
                  </div>
                  <CardDescription>
                    {asset.metadata_?.dns_fetched_at 
                      ? tl('assetsIdDetail.lastFetched', { dns_fetched_at: formatDate(asset.metadata_.dns_fetched_at) })
                      : tl('assetsIdDetail.dnsInformationForThisDomain')}
                  </CardDescription>
            </CardHeader>
                <CardContent className="space-y-4">
                  {/* Summary badges */}
                  {asset.metadata_?.dns_analysis && (
              <div className="flex flex-wrap gap-2">
                      {asset.metadata_.dns_summary?.has_mail && (
                        <Badge className="bg-blue-500/20 text-blue-600">
                          <Mail className="h-3 w-3 mr-1" />
                          {asset.metadata_.dns_summary?.mail_providers?.join(', ') || tl('common.emailEnabled')}
                        </Badge>
                      )}
                      {asset.metadata_.dns_analysis?.uses_cdn && (
                        <Badge className="bg-purple-500/20 text-purple-600">
                          CDN: {asset.metadata_.dns_analysis.uses_cdn}
                        </Badge>
                      )}
                      {asset.metadata_.dns_analysis?.security_features?.map((feature: string) => (
                        <Badge key={feature} className="bg-green-500/20 text-green-600">
                          {feature}
                  </Badge>
                ))}
              </div>
                  )}
                  
                  {/* A Records */}
                  {asset.metadata_.dns_records?.A?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('assetsIdDetail.aRecordsIpv4')}</h4>
                      <div className="flex flex-wrap gap-2">
                        {asset.metadata_.dns_records.A.map((record: any, idx: number) => (
                          <Badge key={idx} variant="outline" className="font-mono">
                            {record.address}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                  
                  {/* AAAA Records */}
                  {asset.metadata_.dns_records?.AAAA?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('assetsIdDetail.aaaaRecordsIpv6')}</h4>
                      <div className="flex flex-wrap gap-2">
                        {asset.metadata_.dns_records.AAAA.map((record: any, idx: number) => (
                          <Badge key={idx} variant="outline" className="font-mono text-xs">
                            {record.address}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                  
                  {/* MX Records */}
                  {asset.metadata_.dns_records?.MX?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('assetsIdDetail.mxRecordsMail')}</h4>
                      <div className="space-y-1">
                        {asset.metadata_.dns_records.MX
                          .sort((a: any, b: any) => a.priority - b.priority)
                          .map((record: any, idx: number) => (
                          <div key={idx} className="flex items-center gap-2 text-sm">
                            <span className="text-muted-foreground w-8">{record.priority}</span>
                            <span className="font-mono">{record.target}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  
                  {/* NS Records */}
                  {asset.metadata_.dns_records?.NS?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('assetsIdDetail.nsRecordsNameservers')}</h4>
                      <div className="flex flex-wrap gap-2">
                        {asset.metadata_.dns_records.NS.map((record: any, idx: number) => (
                          <Badge key={idx} variant="outline" className="font-mono">
                            {record.target}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                  
                  {/* TXT Records */}
                  {asset.metadata_.dns_records?.TXT?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('assetsIdDetail.txtRecords')}{asset.metadata_.dns_records.TXT.length})</h4>
                      <div className="space-y-2 max-h-40 overflow-y-auto">
                        {asset.metadata_.dns_records.TXT.slice(0, 10).map((record: any, idx: number) => (
                          <div key={idx} className="p-2 bg-muted/50 rounded text-xs font-mono break-all">
                            {record.value?.substring(0, 100)}{record.value?.length > 100 ? '...' : ''}
                          </div>
                        ))}
                        {asset.metadata_.dns_records.TXT.length > 10 && (
                          <p className="text-xs text-muted-foreground">
                            {tl('assetsIdDetail.moreRecords', { value: asset.metadata_.dns_records.TXT.length - 10 })}
                          </p>
                        )}
                      </div>
                    </div>
                  )}
                  
                  {/* TXT Verifications Summary */}
                  {asset.metadata_.dns_summary?.txt_verifications?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('common.detectedServices')}</h4>
                      <div className="flex flex-wrap gap-2">
                        {asset.metadata_.dns_summary.txt_verifications.map((svc: string, idx: number) => (
                          <Badge key={idx} variant="secondary" className="text-xs">
                            {svc}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
            </CardContent>
          </Card>
        )}

        {/* VirusTotal Reputation */}
        {(asset.asset_type === 'domain' || asset.asset_type === 'subdomain' || asset.asset_type === 'ip_address') && (
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Shield className="h-5 w-5" />
                  <CardTitle>{tl('common.virustotalReputation')}</CardTitle>
                </div>
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={handleVirusTotalLookup} 
                  disabled={lookingUpVT}
                >
                  {lookingUpVT ? (
                    <Loader2 className="h-4 w-4 animate-spin mr-2" />
                  ) : (
                    <Search className="h-4 w-4 mr-2" />
                  )}
                  {lookingUpVT ? tl('common.lookingUp') : tl('common.lookupVt')}
                </Button>
              </div>
              <CardDescription>
                {tl('assetsIdDetail.malwareDetectionAndSecurityCategorization')}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {asset.metadata_?.virustotal ? (
                <div className="space-y-4">
                  {/* Detection Ratio */}
                  <div className="flex items-center gap-4">
                    {asset.metadata_.virustotal.is_malicious ? (
                      <div className="p-3 rounded-full bg-red-500/10">
                        <ShieldX className="h-8 w-8 text-red-500" />
                      </div>
                    ) : asset.metadata_.virustotal.malicious > 0 || asset.metadata_.virustotal.suspicious > 0 ? (
                      <div className="p-3 rounded-full bg-yellow-500/10">
                        <ShieldAlert className="h-8 w-8 text-yellow-500" />
                      </div>
                    ) : (
                      <div className="p-3 rounded-full bg-green-500/10">
                        <ShieldCheck className="h-8 w-8 text-green-500" />
                      </div>
                    )}
                    <div>
                      <div className="text-2xl font-bold">
                        {asset.metadata_.virustotal.detection_ratio}
                      </div>
                      <div className="text-sm text-muted-foreground">
                        {tl('common.detectionRatio')}
                      </div>
                    </div>
                    <div className="ml-auto text-right">
                      <div className="text-sm">
                        <span className="text-red-500 font-medium">{asset.metadata_.virustotal.malicious}</span> {tl('common.malicious')}
                        {asset.metadata_.virustotal.suspicious > 0 && (
                          <>, <span className="text-yellow-500 font-medium">{asset.metadata_.virustotal.suspicious}</span> {tl('common.suspicious')}</>
                        )}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {asset.metadata_.virustotal.harmless} {tl('common.harmless')} {asset.metadata_.virustotal.undetected} {tl('common.undetected')}
                      </div>
                    </div>
                  </div>

                  {/* Reputation Score */}
                  {asset.metadata_.virustotal.reputation_score !== undefined && (
                    <div className="flex items-center gap-2">
                      <span className="text-sm text-muted-foreground">{tl('common.reputationScore')}</span>
                      <Badge 
                        variant="outline"
                        className={
                          asset.metadata_.virustotal.reputation_score < 0 
                            ? 'text-red-500 border-red-500/30' 
                            : asset.metadata_.virustotal.reputation_score > 0 
                            ? 'text-green-500 border-green-500/30'
                            : ''
                        }
                      >
                        {asset.metadata_.virustotal.reputation_score}
                      </Badge>
                      <span className="text-xs text-muted-foreground">
                        {tl('assetsIdDetail.negativeBadPositiveGood')}
                      </span>
                    </div>
                  )}

                  {/* Categories */}
                  {asset.metadata_.virustotal.categories?.length > 0 && (
                    <div>
                      <h4 className="text-sm font-medium mb-2">{tl('common.categories')}</h4>
                      <div className="flex flex-wrap gap-2">
                        {asset.metadata_.virustotal.categories.map((cat: string, idx: number) => (
                          <Badge key={idx} variant="secondary" className="text-xs">
                            {cat}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Community Votes */}
                  {(asset.metadata_.virustotal.community_votes?.harmless > 0 || 
                    asset.metadata_.virustotal.community_votes?.malicious > 0) && (
                    <div className="flex items-center gap-4 text-sm">
                      <span className="text-muted-foreground">{tl('common.communityVotes')}</span>
                      <span className="text-green-500">
                        👍 {asset.metadata_.virustotal.community_votes.harmless} {tl('common.harmless2')}
                      </span>
                      <span className="text-red-500">
                        👎 {asset.metadata_.virustotal.community_votes.malicious} {tl('common.malicious')}
                      </span>
                    </div>
                  )}

                  {/* Last Analysis */}
                  {asset.metadata_.virustotal.last_analysis_date && (
                    <div className="text-xs text-muted-foreground">
                      {tl('assetsIdDetail.lastAnalyzed', { last_analysis_date: formatDate(asset.metadata_.virustotal.last_analysis_date) })}
                      {asset.metadata_.virustotal.lookup_date && (
                        <> {tl('assetsIdDetail.fetched', { lookup_date: formatDate(asset.metadata_.virustotal.lookup_date) })}</>
                      )}
                    </div>
                  )}
                </div>
              ) : asset.metadata_?.virustotal?.error ? (
                <div className="flex items-center gap-2 text-yellow-500">
                  <AlertTriangle className="h-5 w-5" />
                  <span>{asset.metadata_.virustotal.error}</span>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center py-6 text-center">
                  <Shield className="h-10 w-10 text-muted-foreground mb-3" />
                  <p className="text-muted-foreground">{tl('assetsIdDetail.noVirustotalDataAvailable')}</p>
                  <p className="text-xs text-muted-foreground mt-1">
                    {tl('assetsIdDetail.clickLookupVtToCheck')}
                  </p>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Technologies */}
        {asset.technologies && asset.technologies.length > 0 && (
          <Card>
            <CardHeader>
                  <div className="flex items-center gap-2">
                <Cpu className="h-5 w-5" />
                    <CardTitle>{tl('assetsIdDetail.technologies', { technologiesCount: asset.technologies.length })}</CardTitle>
                  </div>
                  <CardDescription>{tl('assetsIdDetail.detectedTechnologiesAndFrameworks')}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                    {asset.technologies.map((tech: Technology, idx: number) => (
                      <Badge key={idx} variant="outline" className="py-1.5">
                    <span className="font-medium">{tech.name}</span>
                        {tech.version && <span className="text-muted-foreground ml-1">v{tech.version}</span>}
                  </Badge>
                ))}
              </div>
            </CardContent>
          </Card>
        )}

        {/* Site map & App Structure - endpoints, parameters, JS files on this asset */}
        {((asset.endpoints && asset.endpoints.length > 0) || 
          (asset.parameters && asset.parameters.length > 0) || 
          (asset.js_files && asset.js_files.length > 0) ||
          (asset.technologies && asset.technologies.length > 0)) && (
          <Card 
            className="cursor-pointer hover:border-primary/50 transition-colors"
            onClick={() => setActiveTab('app-structure')}
          >
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FolderSearch className="h-5 w-5" />
                  <CardTitle>{tl('assetsIdDetail.siteMapAppStructure')}</CardTitle>
                </div>
                <Badge variant="outline" className="text-xs">
                  {tl('assetsIdDetail.clickToViewDetails')}
                </Badge>
              </div>
              <CardDescription>
                {tl('assetsIdDetail.discoveredTechnologiesEndpointsParametersAnd')}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="text-center p-3 bg-muted/30 rounded-lg">
                  <p className="text-2xl font-bold text-purple-500">{asset.technologies?.length || 0}</p>
                  <p className="text-xs text-muted-foreground">{tl('common.technologies')}</p>
                </div>
                <div className="text-center p-3 bg-muted/30 rounded-lg">
                  <p className="text-2xl font-bold text-blue-500">{asset.endpoints?.length || 0}</p>
                  <p className="text-xs text-muted-foreground">{tl('common.endpoints')}</p>
                </div>
                <div className="text-center p-3 bg-muted/30 rounded-lg">
                  <p className="text-2xl font-bold text-orange-500">{asset.parameters?.length || 0}</p>
                  <p className="text-xs text-muted-foreground">{tl('common.parameters')}</p>
                </div>
                <div className="text-center p-3 bg-muted/30 rounded-lg">
                  <p className="text-2xl font-bold text-yellow-500">{asset.js_files?.length || 0}</p>
                  <p className="text-xs text-muted-foreground">{tl('common.jsFiles')}</p>
                </div>
              </div>
              {/* Show first few JS files on the asset site map */}
              {asset.js_files && asset.js_files.length > 0 && (
                <div className="rounded-lg border bg-muted/20 p-3">
                  <p className="text-sm font-medium text-muted-foreground mb-2">{tl('assetsIdDetail.jsFilesOnThisSite')}</p>
                  <ul className="text-sm space-y-1 break-all">
                    {(typeof asset.js_files[0] === 'string' ? asset.js_files : asset.js_files.map(String))
                      .slice(0, 10)
                      .map((url: string, i: number) => (
                        <li key={i}>
                          <a href={url} target="_blank" rel="noopener noreferrer" className="text-primary hover:underline" onClick={(e) => e.stopPropagation()}>
                            {url}
                          </a>
                        </li>
                      ))}
                  </ul>
                  {asset.js_files.length > 10 && (
                    <p className="text-xs text-muted-foreground mt-2">{tl('assetsIdDetail.moreInAppStructureTab', { value: asset.js_files.length - 10 })}</p>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        )}

            {/* Screenshot */}
            {(asset.asset_type === 'domain' || asset.asset_type === 'subdomain' || asset.asset_type === 'url') && (
              <Card>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Camera className="h-5 w-5" />
                      <CardTitle>{tl('common.screenshot')}</CardTitle>
                    </div>
                    <Button variant="outline" size="sm" onClick={handleCaptureScreenshot} disabled={capturingScreenshot}>
                      {capturingScreenshot ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Camera className="h-4 w-4 mr-2" />}
                      {capturingScreenshot ? 'Capturing...' : tl('common.captureNew')}
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  {screenshots.length > 0 ? (
                    <a href={api.getScreenshotImageUrl(screenshots[0].id)} target="_blank" rel="noopener noreferrer">
                      <img
                        src={api.getScreenshotImageUrl(screenshots[0].id)}
                        alt={tl('assetsIdDetail.screenshotOf', { value: asset.value })}
                        className="w-full max-h-96 object-contain rounded-lg border"
                      />
                    </a>
                  ) : (
                    <div className="flex flex-col items-center justify-center py-8">
                      <ImageIcon className="h-12 w-12 text-muted-foreground mb-3" />
                      <p className="text-muted-foreground">{tl('assetsIdDetail.noScreenshotsCapturedYet')}</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            )}

          </>
        )}

        {/* Discovery Tab */}
        {activeTab === 'discovery' && (
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Radar className="h-5 w-5 text-primary" />
                <CardTitle>{tl('assetsIdDetail.howThisAssetWasDiscovered')}</CardTitle>
              </div>
              <CardDescription>
                {tl('assetsIdDetail.theAttributionPathTracingThis')}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <DiscoveryPath
                value={asset.value}
                assetType={asset.asset_type}
                rootDomain={asset.root_domain}
                liveUrl={asset.live_url}
                discoverySource={asset.discovery_source}
                discoveryChain={asset.discovery_chain}
                associationReason={asset.association_reason}
                associationConfidence={asset.association_confidence}
                hostingType={asset.hosting_type}
                hostingProvider={asset.hosting_provider}
                isEphemeralIp={asset.is_ephemeral_ip}
                resolvedFrom={asset.resolved_from}
              />
            </CardContent>
          </Card>
        )}

        {/* Findings Tab */}
        {activeTab === 'findings' && (
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5" />
                  {tl('assetsIdDetail.securityFindings', { vulnerabilitiesCount: vulnerabilities.length })}
                </CardTitle>
                <div className="flex items-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setAddFindingDialogOpen(true)}
                  >
                    <Plus className="h-4 w-4 mr-1" />
                    {tl('common.addFinding')}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handleExportReport('pdf')}
                    disabled={exportingReport || vulnerabilities.length === 0}
                  >
                    {exportingReport ? (
                      <Loader2 className="h-4 w-4 mr-1 animate-spin" />
                    ) : (
                      <FileDown className="h-4 w-4 mr-1" />
                    )}
                    {tl('common.exportPdf')}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handleExportReport('docx')}
                    disabled={exportingReport || vulnerabilities.length === 0}
                  >
                    <FileDown className="h-4 w-4 mr-1" />
                    {tl('common.exportWord')}
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {vulnerabilities.length > 0 ? (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* Vulnerability List */}
                  <div className="space-y-2 max-h-[600px] overflow-y-auto pr-2">
                    {vulnerabilities.map((vuln) => (
                      <div
                        key={vuln.id}
                        onClick={() => setSelectedVuln(vuln)}
                        className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                          selectedVuln?.id === vuln.id ? 'border-primary bg-primary/5' : 'border-border hover:border-primary/50'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2 mb-1">
                              <Badge className={getSeverityColor(vuln.severity)}>{vuln.severity?.toUpperCase()}</Badge>
                              <Badge className={getVulnStatusColor(vuln.status)}>{vuln.status?.replace('_', ' ').toUpperCase()}</Badge>
                            </div>
                            <p className="font-medium text-sm truncate">{vuln.title || vuln.name || vuln.template_id}</p>
                            {vuln.template_id && <p className="text-xs text-muted-foreground font-mono mt-1">{vuln.template_id}</p>}
                          </div>
                          {vuln.cvss_score && (
                            <div className="text-right flex-shrink-0">
                              <div className={`text-lg font-bold ${vuln.cvss_score >= 9 ? 'text-red-500' : vuln.cvss_score >= 7 ? 'text-orange-500' : 'text-yellow-500'}`}>
                                {vuln.cvss_score}
                              </div>
                              <div className="text-xs text-muted-foreground">CVSS</div>
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Vulnerability Detail */}
                  <div className="border rounded-lg p-4 bg-muted/20 max-h-[600px] overflow-y-auto">
                    {selectedVuln ? (
                      <div className="space-y-4">
                        <div>
                          <h3 className="font-semibold text-lg">{selectedVuln.title || selectedVuln.name}</h3>
                          <div className="flex flex-wrap gap-2 mt-2">
                            <Badge className={getSeverityColor(selectedVuln.severity)}>{selectedVuln.severity?.toUpperCase()}</Badge>
                            <Badge className={getVulnStatusColor(selectedVuln.status)}>{selectedVuln.status?.replace('_', ' ').toUpperCase()}</Badge>
                          </div>
                        </div>

                        {selectedVuln.description && (
                          <div>
                            <h4 className="text-sm font-medium text-muted-foreground mb-1">{tl('common.description')}</h4>
                            <p className="text-sm">{selectedVuln.description}</p>
                          </div>
                        )}

                        <div className="space-y-2 pt-2 border-t">
                          <h4 className="text-sm font-medium text-muted-foreground">{tl('assetsIdDetail.vulnerabilityInformation')}</h4>
                          <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
                            {selectedVuln.cvss_score && (
                              <>
                                <span className="text-muted-foreground">{tl('common.cvssScore')}</span>
                                <span className="font-bold">{selectedVuln.cvss_score}/10</span>
                              </>
                            )}
                            {selectedVuln.cve_id && (
                              <>
                                <span className="text-muted-foreground">{tl('common.cveId')}</span>
                                <a href={`https://nvd.nist.gov/vuln/detail/${selectedVuln.cve_id}`} target="_blank" className="text-primary hover:underline font-mono">{selectedVuln.cve_id}</a>
                              </>
                            )}
                            <span className="text-muted-foreground">{tl('common.firstSeen')}</span>
                            <span>{formatDate(selectedVuln.first_detected)}</span>
                            <span className="text-muted-foreground">{tl('common.lastSeen')}</span>
                            <span>{formatDate(selectedVuln.last_detected)}</span>
                            <span className="text-muted-foreground">{tl('common.age')}</span>
                            <span>{formatVulnAge(selectedVuln.first_detected)}</span>
                          </div>
                        </div>

                        {selectedVuln.remediation && (
                          <div className="pt-2 border-t">
                            <h4 className="text-sm font-medium text-muted-foreground mb-1">{tl('common.solution')}</h4>
                            <p className="text-sm">{selectedVuln.remediation}</p>
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="flex flex-col items-center justify-center h-full py-12">
                        <Shield className="h-12 w-12 text-muted-foreground mb-3" />
                        <p className="text-muted-foreground">{tl('assetsIdDetail.selectAFindingToView')}</p>
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="text-center py-12">
                  <CheckCircle className="h-12 w-12 text-green-500 mx-auto mb-4" />
                  <p className="text-muted-foreground">{tl('assetsIdDetail.noSecurityFindingsDetectedFor')}</p>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* App Structure Tab */}
        {activeTab === 'app-structure' && (
          <div className="space-y-6">
            {appStructureLoading ? (
              <div className="flex items-center justify-center py-12">
                <Loader2 className="h-8 w-8 animate-spin" />
                <span className="ml-2 text-muted-foreground">{tl('assetsIdDetail.loadingAppStructureData')}</span>
              </div>
            ) : (
              <>
                {/* Application structure includes scan and scoped engagement observations. */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm flex items-center gap-2">
                      <FolderSearch className="h-4 w-4" />
                      {tl('common.applicationStructure')}
                    </CardTitle>
                    <CardDescription>
                      {tl('assetsIdDetail.savedPathsRestApisAnd')} <code className="text-primary">{asset.value}</code>
                      {tl('assetsIdDetail.completedScansIncluded', { value: ' · ', value2: appStructure?.summary?.scans_included || 0 })}
                    </CardDescription>
                  </CardHeader>
                </Card>

                {(assessmentFingerprint || jsReviews.length > 0) && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-sm flex items-center gap-2">
                        <Shield className="h-4 w-4" />
                        {tl('common.engagementObservations')}
                      </CardTitle>
                      <CardDescription>{tl('assetsIdDetail.passiveApiSignalsAndJavascript')}</CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-4 text-sm">
                      {assessmentFingerprint && (
                        <div className="space-y-2">
                          <p className="font-medium">{tl('common.apiFingerprint')}</p>
                          <p className="text-muted-foreground">
                            {tl('assetsIdDetail.observedApiRowsCapturedSamples', { value: assessmentFingerprint.observed_api_metadata_count || 0, value2: ' · ', value3: assessmentFingerprint.captured_sample_count || 0 })}
                          </p>
                          {assessmentFingerprint.technology_indicators?.length ? (
                            <div className="flex flex-wrap gap-2">
                              {assessmentFingerprint.technology_indicators.map((indicator, index) => (
                                <Badge key={`${indicator.tech}-${index}`} variant="outline">
                                  {indicator.tech}{indicator.confidence ? ` (${indicator.confidence})` : ''}
                                </Badge>
                              ))}
                            </div>
                          ) : null}
                        </div>
                      )}
                      {jsReviews.length > 0 && (
                        <div className="space-y-2">
                          <p className="font-medium">{tl('assetsIdDetail.javascriptReviews', { jsReviewsCount: jsReviews.length })}</p>
                          <div className="max-h-64 overflow-y-auto space-y-2">
                            {jsReviews.slice(-20).reverse().map((review, index) => (
                              <div key={`${review.url}-${index}`} className="rounded-md border p-2">
                                <p className="font-mono text-xs break-all">{review.url}</p>
                                <p className="text-xs text-muted-foreground mt-1">
                                  {review.status === 'in_focus' ? tl('common.needsReview') :
                                   review.status === 'tested_clean' ? tl('common.testedClean') : tl('common.inconclusive')}
                                  {tl('assetsIdDetail.candidateSignals', { value: ' · ', value2: (review.counts?.gitleaks || 0) + (review.counts?.regex || 0) +
                                    (review.counts?.client_signing || 0) })}
                                </p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                )}

                <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
                  <Card>
                    <CardContent className="p-4">
                      <div className="flex items-center gap-3">
                        <Link2 className="h-6 w-6 text-blue-500" />
                        <div>
                          <p className="text-2xl font-bold">{appStructure?.summary?.total_paths || 0}</p>
                          <p className="text-xs text-muted-foreground">{tl('common.paths')}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="p-4">
                      <div className="flex items-center gap-3">
                        <Globe className="h-6 w-6 text-green-500" />
                        <div>
                          <p className="text-2xl font-bold">{appStructure?.summary?.total_urls || 0}</p>
                          <p className="text-xs text-muted-foreground">{tl('common.urls')}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="p-4">
                      <div className="flex items-center gap-3">
                        <Hash className="h-6 w-6 text-orange-500" />
                        <div>
                          <p className="text-2xl font-bold">{appStructure?.summary?.total_parameters || 0}</p>
                          <p className="text-xs text-muted-foreground">{tl('common.parameters')}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="p-4">
                      <div className="flex items-center gap-3">
                        <Code className="h-6 w-6 text-yellow-500" />
                        <div>
                          <p className="text-2xl font-bold">{appStructure?.summary?.total_js_files || 0}</p>
                          <p className="text-xs text-muted-foreground">{tl('common.jsFiles2')}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="p-4">
                      <div className="flex items-center gap-3">
                        <Server className="h-6 w-6 text-cyan-500" />
                        <div>
                          <p className="text-2xl font-bold">{appStructure?.summary?.total_api_endpoints || 0}</p>
                          <p className="text-xs text-muted-foreground">{tl('common.apiEndpoints')}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="p-4">
                      <div className="flex items-center gap-3">
                        <AlertTriangle className="h-6 w-6 text-red-500" />
                        <div>
                          <p className="text-2xl font-bold">{appStructure?.summary?.total_interesting_urls || 0}</p>
                          <p className="text-xs text-muted-foreground">{tl('common.interesting')}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                </div>

                <SitemapInventory
                  sitemap={appStructure?.sitemap || []}
                  restApi={appStructure?.rest_api_endpoints || []}
                  external={appStructure?.external_urls || []}
                  restSummary={appStructure?.rest_summary}
                  apiSpecs={appStructure?.api_specs}
                  assetId={asset.id}
                  onChanged={() => {
                    api.getAppStructureByAsset(asset.id).then(setAppStructure).catch(() => {});
                  }}
                  filters={{
                    secrets: appStructure?.summary?.secrets_count || 0,
                    login: appStructure?.summary?.login_count || 0,
                    sso: appStructure?.summary?.sso_count || 0,
                    screenshots: appStructure?.summary?.screenshot_count || 0,
                    response: appStructure?.sitemap_filters?.with_response || 0,
                  }}
                />

                <AppGraphView assetId={asset.id} />

                {/* Technologies (from asset) */}
                {asset.technologies && asset.technologies.length > 0 && (
                  <Card>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <Cpu className="h-5 w-5" />
                        <CardTitle>{tl('assetsIdDetail.technologies', { technologiesCount: asset.technologies.length })}</CardTitle>
                      </div>
                      <CardDescription>{tl('assetsIdDetail.detectedTechnologiesFrameworksAndLibraries')}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="flex flex-wrap gap-2">
                        {asset.technologies.map((tech: Technology, idx: number) => (
                          <Badge key={idx} variant="outline" className="py-1.5 px-3">
                            <span className="font-medium">{tech.name}</span>
                            {tech.version && <span className="text-muted-foreground ml-1">v{tech.version}</span>}
                            {tech.categories && tech.categories.length > 0 && (
                              <span className="text-xs text-muted-foreground ml-2">({tech.categories[0]})</span>
                            )}
                          </Badge>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}

                {/* URLs (Full URLs from scans) */}
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <Globe className="h-5 w-5 text-green-500" />
                      <CardTitle>{tl('assetsIdDetail.urls', { value: appStructure?.urls?.length || 0 })}</CardTitle>
                    </div>
                    <CardDescription>{tl('assetsIdDetail.fullUrlsDiscoveredFromWeb')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    {appStructure?.urls && appStructure.urls.length > 0 ? (
                      <div className="max-h-80 overflow-y-auto space-y-1 bg-muted/30 rounded-lg p-3">
                        {appStructure.urls.slice(0, 100).map((url: string, idx: number) => (
                          <a
                            key={idx}
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-center gap-2 font-mono text-xs text-muted-foreground hover:text-blue-500 transition-colors py-1 border-b border-border/50 last:border-0"
                          >
                            <ExternalLink className="h-3 w-3 flex-shrink-0" />
                            <span className="truncate">{url}</span>
                          </a>
                        ))}
                        {appStructure.urls.length > 100 && (
                          <div className="text-xs text-muted-foreground pt-2 border-t">
                            {tl('assetsIdDetail.moreUrls', { value: appStructure.urls.length - 100 })}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="text-center py-8">
                        <Globe className="h-10 w-10 text-muted-foreground mx-auto mb-3" />
                        <p className="text-muted-foreground">{tl('assetsIdDetail.noUrlsDiscoveredYet')}</p>
                        <p className="text-xs text-muted-foreground mt-1">{tl('assetsIdDetail.runKatanaOrWaybackurlsScan')}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* Paths/Endpoints */}
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <Link2 className="h-5 w-5 text-blue-500" />
                      <CardTitle>{tl('assetsIdDetail.paths', { value: appStructure?.paths?.length || 0 })}</CardTitle>
                    </div>
                    <CardDescription>{tl('assetsIdDetail.discoveredUrlPathsAndRoutes')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    {appStructure?.paths && appStructure.paths.length > 0 ? (
                      <div className="max-h-80 overflow-y-auto space-y-1 bg-muted/30 rounded-lg p-3">
                        {appStructure.paths.slice(0, 100).map((path: string, idx: number) => (
                          <div key={idx} className="font-mono text-xs text-muted-foreground hover:text-foreground transition-colors py-1 border-b border-border/50 last:border-0">
                            {path}
                          </div>
                        ))}
                        {appStructure.paths.length > 100 && (
                          <div className="text-xs text-muted-foreground pt-2 border-t">
                            {tl('assetsIdDetail.morePaths', { value: appStructure.paths.length - 100 })}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="text-center py-8">
                        <Link2 className="h-10 w-10 text-muted-foreground mx-auto mb-3" />
                        <p className="text-muted-foreground">{tl('assetsIdDetail.noPathsDiscoveredYet')}</p>
                        <p className="text-xs text-muted-foreground mt-1">{tl('assetsIdDetail.runAKatanaScanTo')}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* Parameters */}
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <Hash className="h-5 w-5 text-orange-500" />
                      <CardTitle>{tl('assetsIdDetail.urlParameters', { value: appStructure?.parameters?.length || 0 })}</CardTitle>
                    </div>
                    <CardDescription>{tl('assetsIdDetail.queryParametersThatMayBe')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    {appStructure?.parameters && appStructure.parameters.length > 0 ? (
                      <div className="space-y-4">
                        <div className="flex flex-wrap gap-2">
                          {appStructure.parameters.slice(0, 150).map((param: string, idx: number) => (
                            <Badge 
                              key={idx} 
                              variant="outline" 
                              className="font-mono text-xs bg-orange-500/10 text-orange-600 border-orange-500/30"
                            >
                              {param}
                            </Badge>
                          ))}
                          {appStructure.parameters.length > 150 && (
                            <Badge variant="outline" className="text-xs">
                              {tl('assetsIdDetail.more', { value: appStructure.parameters.length - 150 })}
                            </Badge>
                          )}
                        </div>
                        <p className="text-xs text-muted-foreground">
                          {tl('assetsIdDetail.testForXssSqliSsrf')}
                        </p>
                      </div>
                    ) : (
                      <div className="text-center py-8">
                        <Hash className="h-10 w-10 text-muted-foreground mx-auto mb-3" />
                        <p className="text-muted-foreground">{tl('assetsIdDetail.noParametersDiscoveredYet')}</p>
                        <p className="text-xs text-muted-foreground mt-1">{tl('assetsIdDetail.runParamspiderOrKatanaTo')}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* JavaScript Files */}
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <Code className="h-5 w-5 text-yellow-500" />
                      <CardTitle>{tl('assetsIdDetail.javascriptFiles', { value: appStructure?.js_files?.length || 0 })}</CardTitle>
                    </div>
                    <CardDescription>{tl('assetsIdDetail.jsFilesThatMayContain')}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    {appStructure?.js_files && appStructure.js_files.length > 0 ? (
                      <div className="max-h-80 overflow-y-auto space-y-1 bg-muted/30 rounded-lg p-3">
                        {appStructure.js_files.slice(0, 50).map((jsFile: string, idx: number) => (
                          <a
                            key={idx}
                            href={jsFile.startsWith('http') ? jsFile : `https://${asset.value}${jsFile}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-center gap-2 font-mono text-xs text-muted-foreground hover:text-blue-500 transition-colors py-1 border-b border-border/50 last:border-0"
                          >
                            <ExternalLink className="h-3 w-3 flex-shrink-0" />
                            <span className="truncate">{jsFile}</span>
                          </a>
                        ))}
                        {appStructure.js_files.length > 50 && (
                          <div className="text-xs text-muted-foreground pt-2 border-t">
                            {tl('assetsIdDetail.moreJsFiles', { value: appStructure.js_files.length - 50 })}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="text-center py-8">
                        <Code className="h-10 w-10 text-muted-foreground mx-auto mb-3" />
                        <p className="text-muted-foreground">{tl('assetsIdDetail.noJavascriptFilesDiscoveredYet')}</p>
                        <p className="text-xs text-muted-foreground mt-1">{tl('assetsIdDetail.runAKatanaScanTo2')}</p>
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* Interesting URLs (from Wayback) */}
                {appStructure?.interesting_urls && appStructure.interesting_urls.length > 0 && (
                  <Card>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <AlertTriangle className="h-5 w-5 text-red-500" />
                        <CardTitle>{tl('assetsIdDetail.interestingUrls', { interesting_urlsCount: appStructure.interesting_urls.length })}</CardTitle>
                      </div>
                      <CardDescription>{tl('assetsIdDetail.potentiallySensitiveUrlsDiscoveredFrom')}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="max-h-80 overflow-y-auto space-y-1 bg-muted/30 rounded-lg p-3">
                        {appStructure.interesting_urls.slice(0, 50).map((url: string, idx: number) => (
                          <a
                            key={idx}
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-center gap-2 font-mono text-xs text-red-400 hover:text-red-300 transition-colors py-1 border-b border-border/50 last:border-0"
                          >
                            <ExternalLink className="h-3 w-3 flex-shrink-0" />
                            <span className="truncate">{url}</span>
                          </a>
                        ))}
                        {appStructure.interesting_urls.length > 50 && (
                          <div className="text-xs text-muted-foreground pt-2 border-t">
                            {tl('assetsIdDetail.moreInterestingUrls', { value: appStructure.interesting_urls.length - 50 })}
                          </div>
                        )}
                      </div>
                    </CardContent>
                  </Card>
                )}

                {/* Source Breakdown */}
                {appStructure?.source_breakdown && Object.keys(appStructure.source_breakdown).length > 0 && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-sm">{tl('common.sourceBreakdown')}</CardTitle>
                      <CardDescription>{tl('assetsIdDetail.whereThisDataWasDiscovered')}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        {Object.entries(appStructure.source_breakdown).map(([source, counts]: [string, any]) => (
                          <div key={source} className="p-4 bg-muted/30 rounded-lg">
                            <h4 className="font-medium capitalize mb-2">{source}</h4>
                            <div className="flex flex-wrap gap-1">
                              {Object.entries(counts).filter(([_, v]) => (v as number) > 0).map(([key, value]) => (
                                <Badge key={key} variant="secondary" className="text-xs">
                                  {key.replace(/_/g, ' ')}: {value as number}
                                </Badge>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}

                {/* Testing Recommendations */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{tl('common.testingRecommendations')}</CardTitle>
                  </CardHeader>
                  <CardContent className="text-sm text-muted-foreground space-y-2">
                    <p>{tl('assetsIdDetail.basedOnTheDiscoveredApplication')}</p>
                    <ul className="list-disc pl-6 space-y-1">
                      {(appStructure?.parameters?.length || 0) > 0 && (
                        <li><strong>{tl('common.parameterTesting')}</strong> {tl('assetsIdDetail.parametersFoundTestForXss', { parametersCount: appStructure?.parameters?.length })}</li>
                      )}
                      {(appStructure?.js_files?.length || 0) > 0 && (
                        <li><strong>{tl('common.jsAnalysis')}</strong> {tl('assetsIdDetail.jsFilesSearchForHardcoded', { js_filesCount: appStructure?.js_files?.length })}</li>
                      )}
                      {(appStructure?.paths?.length || 0) > 0 && (
                        <li><strong>{tl('common.endpointFuzzing')}</strong> {tl('assetsIdDetail.pathsTestForAuthenticationBypass', { pathsCount: appStructure?.paths?.length })}</li>
                      )}
                      {asset.technologies && asset.technologies.length > 0 && (
                        <li><strong>Technology-specific:</strong> {tl('assetsIdDetail.checkForKnownCvesIn', { value: asset.technologies.slice(0, 3).map((t: Technology) => t.name).join(', ') })}</li>
                      )}
                      {(appStructure?.interesting_urls?.length || 0) > 0 && (
                        <li><strong>{tl('common.historicalUrls')}</strong> {tl('assetsIdDetail.interestingUrlsFromWaybackCheck', { interesting_urlsCount: appStructure?.interesting_urls?.length })}</li>
                      )}
                    </ul>
                  </CardContent>
                </Card>
              </>
            )}
          </div>
        )}

        {/* Open Ports Tab */}
        {activeTab === 'ports' && (
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Network className="h-5 w-5" />
                  {tl('assetsIdDetail.openPorts', { value: asset.port_services?.length || 0 })}
                </CardTitle>
                {asset.port_services && asset.port_services.length > 0 && (
                  <Button 
                    variant="outline" 
                    size="sm"
                    onClick={handleVerifyAllPorts}
                    disabled={asset.port_services.every(p => p.verified)}
                  >
                    <ScanLine className="h-4 w-4 mr-2" />
                    {tl('assetsIdDetail.verifyAllWithNmap')}
                  </Button>
                )}
              </div>
              <CardDescription>
                {tl('assetsIdDetail.ofPortsVerifiedWithNmap', { value: asset.port_services?.filter(p => p.verified).length || 0, value2: asset.port_services?.length || 0 })}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {asset.port_services && asset.port_services.length > 0 ? (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{tl('common.port')}</TableHead>
                    <TableHead>{tl('common.protocol')}</TableHead>
                    <TableHead>{tl('common.service')}</TableHead>
                    <TableHead>{tl('assetsIdDetail.foundAtIp')}</TableHead>
                    <TableHead>{tl('common.product')}</TableHead>
                    <TableHead>{tl('common.state')}</TableHead>
                    <TableHead>{tl('common.verified')}</TableHead>
                    <TableHead>{tl('common.risk')}</TableHead>
                    <TableHead>{tl('common.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {asset.port_services.map((port) => (
                    <TableRow key={port.id}>
                      <TableCell className="font-mono font-bold">{port.port}</TableCell>
                      <TableCell className="uppercase text-muted-foreground">{port.protocol}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          {port.service || '—'}
                          {port.is_ssl && <Lock className="h-3 w-3 text-green-400" />}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-sm text-blue-400">
                        {port.scanned_ip || asset.ip_address || '—'}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col">
                          <span>{port.product || '—'}</span>
                          {port.version && <span className="text-xs text-muted-foreground font-mono">{port.version}</span>}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge className={port.state === 'open' ? 'bg-green-500/20 text-green-400' : 'bg-yellow-500/20 text-yellow-400'}>
                          {port.state}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {port.verified ? (
                          <div className="flex items-center gap-1">
                            <CheckCircle2 className="h-4 w-4 text-green-500" />
                            <div className="flex flex-col">
                              <Badge className={
                                port.verified_state === 'open' ? 'bg-green-500/20 text-green-400' :
                                port.verified_state === 'filtered' ? 'bg-yellow-500/20 text-yellow-400' :
                                port.verified_state === 'closed' ? 'bg-red-500/20 text-red-400' :
                                'bg-gray-500/20 text-gray-400'
                              }>
                                {port.verified_state || tl('common.verified2')}
                              </Badge>
                            </div>
                          </div>
                        ) : (
                          <span className="text-muted-foreground text-xs">{tl('common.notVerified')}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        {port.is_risky ? (
                          <Badge className="bg-red-500/20 text-red-400">
                            <AlertTriangle className="h-3 w-3 mr-1" />
                            {tl('common.risky')}
                          </Badge>
                        ) : '—'}
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 text-xs"
                          onClick={() => handleVerifyPort(port.id)}
                          disabled={verifyingPorts.has(port.id)}
                          title={port.verified ? tl('assetsIdDetail.reVerifyWithNmap') : tl('assetsIdDetail.verifyWithNmap')}
                        >
                          {verifyingPorts.has(port.id) ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <>
                              <ScanLine className="h-3 w-3 mr-1" />
                              {port.verified ? tl('common.reVerify') : tl('common.verify')}
                            </>
                          )}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              ) : (
                <div className="text-center py-12">
                  <Network className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <p className="text-muted-foreground">{tl('assetsIdDetail.noOpenPortsDetectedFor')}</p>
                  <p className="text-xs text-muted-foreground mt-2">{tl('assetsIdDetail.runAPortScanTo')}</p>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Activity Tab */}
        {activeTab === 'activity' && (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Activity className="h-5 w-5" />
                {tl('common.activityTimeline')}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {asset.last_scan_date && (
                  <div className="flex items-start gap-4 p-4 border rounded-lg">
                    <div className="p-2 rounded-full bg-primary/10">
                      <Shield className="h-4 w-4 text-primary" />
                    </div>
                    <div>
                      <p className="font-medium">{tl('common.lastScan')}</p>
                      <p className="text-sm text-muted-foreground">{asset.last_scan_name || tl('common.securityScan')}</p>
                      <p className="text-xs text-muted-foreground mt-1">{formatDate(asset.last_scan_date)}</p>
                    </div>
                  </div>
                )}
                <div className="flex items-start gap-4 p-4 border rounded-lg">
                  <div className="p-2 rounded-full bg-blue-500/10">
                    <Eye className="h-4 w-4 text-blue-500" />
                    </div>
                  <div>
                    <p className="font-medium">{tl('common.lastSeen')}</p>
                    <p className="text-sm text-muted-foreground">{tl('assetsIdDetail.assetWasLastObserved')}</p>
                    <p className="text-xs text-muted-foreground mt-1">{formatDate(asset.last_seen)}</p>
                  </div>
                </div>
                <div className="flex items-start gap-4 p-4 border rounded-lg">
                  <div className="p-2 rounded-full bg-green-500/10">
                    <Calendar className="h-4 w-4 text-green-500" />
                  </div>
                  <div>
                    <p className="font-medium">{tl('common.firstDiscovered')}</p>
                    <p className="text-sm text-muted-foreground">{tl('assetsIdDetail.assetWasFirstDiscoveredVia')} {asset.discovery_source || tl('common.externalDiscovery')}</p>
                    <p className="text-xs text-muted-foreground mt-1">{formatDate(asset.first_seen)}</p>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Mitigations Tab */}
        {activeTab === 'mitigations' && (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Settings className="h-5 w-5" />
                {tl('common.mitigations')}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-center py-12">
                <Settings className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                <p className="text-muted-foreground">{tl('assetsIdDetail.noMitigationsConfiguredForThis')}</p>
                <p className="text-sm text-muted-foreground mt-2">{tl('assetsIdDetail.mitigationsCanBeAddedTo')}</p>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Application Stack Map */}
        <ApplicationMap
          assetValue={asset.value}
          assetType={asset.asset_type}
          portServices={asset.port_services || []}
          technologies={asset.technologies || []}
          loginPortals={asset.login_portals || []}
          httpStatus={asset.http_status}
          httpTitle={asset.http_title}
        />
      </div>

      {/* ACS Edit Dialog */}
      <Dialog open={acsDialogOpen} onOpenChange={setAcsDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{tl('assetsIdDetail.editAssetCriticalityScoreAcs')}</DialogTitle>
            <DialogDescription>
              {tl('assetsIdDetail.setTheCriticalityScoreFor')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            <div className="space-y-2">
              <Label htmlFor="acs-score">{tl('common.acsScore')}</Label>
              <div className="flex items-center gap-4">
                <Input
                  id="acs-score"
                  type="number"
                  min={0}
                  max={10}
                  value={editingAcs}
                  onChange={(e) => setEditingAcs(Math.min(10, Math.max(0, parseInt(e.target.value) || 0)))}
                  className="w-24"
                />
                <div className="flex-1">
                  <input
                    type="range"
                    min={0}
                    max={10}
                    value={editingAcs}
                    onChange={(e) => setEditingAcs(parseInt(e.target.value))}
                    className="w-full"
                  />
                </div>
                <span className={`text-lg font-bold ${
                  editingAcs >= 8 ? 'text-red-500' : 
                  editingAcs >= 6 ? 'text-orange-500' : 
                  editingAcs >= 4 ? 'text-yellow-500' : 
                  'text-green-500'
                }`}>
                  {editingAcs}/10
                </span>
              </div>
            </div>
            <div className="text-xs text-muted-foreground space-y-1">
              <p><strong>0-3:</strong> {tl('assetsIdDetail.lowCriticalityStaticPagesDev')}</p>
              <p><strong>4-5:</strong> {tl('assetsIdDetail.mediumCriticalityStandardBusinessSystems')}</p>
              <p><strong>6-7:</strong> {tl('assetsIdDetail.highCriticalityLoginPortalsCustomer')}</p>
              <p><strong>8-10:</strong> {tl('assetsIdDetail.criticalPaymentSystemsAdminPanels')}</p>
            </div>
          </div>
          <DialogFooter className="flex-col sm:flex-row gap-2">
            <Button variant="outline" onClick={handleCalculateRiskDrivers} disabled={savingAcs}>
              {savingAcs ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <RefreshCw className="h-4 w-4 mr-2" />}
              {tl('common.autoCalculate')}
            </Button>
            <Button onClick={handleSaveAcs} disabled={savingAcs}>
              {savingAcs ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
              {tl('common.saveScore')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Add Finding Dialog */}
      {asset && (
        <AddFindingDialog
          assetId={parseInt(assetId)}
          assetValue={asset.value}
          open={addFindingDialogOpen}
          onOpenChange={setAddFindingDialogOpen}
          onFindingAdded={handleFindingAdded}
        />
      )}
    </MainLayout>
  );
}
