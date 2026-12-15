'use client';

import { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Label } from '@/components/ui/label';
import {
  ArrowLeft,
  Network,
  Globe,
  Building2,
  Shield,
  CheckCircle,
  XCircle,
  MapPin,
  Mail,
  Phone,
  Server,
  Calendar,
  Hash,
  ExternalLink,
  AlertCircle,
  Loader2,
  Copy,
  RefreshCw,
} from 'lucide-react';
import { api } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { useI18n } from '@/i18n';

interface NetblockDetail {
  id: number;
  organization_id: number;
  inetnum: string;
  start_ip: string;
  end_ip: string;
  cidr_notation: string;
  ip_count: number;
  ip_version: string;
  is_owned: boolean;
  in_scope: boolean;
  ownership_confidence: number;
  
  // ASN Info
  asn?: string;
  as_name?: string;
  as_type?: string;
  route?: string;
  as_domain?: string;
  
  // Network details
  netname?: string;
  nethandle?: string;
  description?: string;
  
  // Geographic
  country?: string;
  city?: string;
  address?: string;
  
  // Org details from WHOIS
  org_name?: string;
  org_email?: string;
  org_phone?: string;
  org_country?: string;
  org_city?: string;
  org_postal_code?: string;
  
  // Discovery
  discovery_source?: string;
  discovered_at: string;
  last_verified?: string;
  
  // Scan tracking
  last_scanned?: string;
  scan_count: number;
  
  tags: string[];
  created_at: string;
  updated_at: string;
}

function InfoRow({ label, value, icon: Icon, copyable = false }: { 
  label: string; 
  value: string | number | null | undefined; 
  icon?: any;
  copyable?: boolean;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  
  if (!value && value !== 0) return null;
  
  const handleCopy = () => {
    navigator.clipboard.writeText(String(value));
    toast({ title: t('assetsIdDetail.copiedToClipboard') });
  };
  
  return (
    <div className="flex items-start py-2 border-b border-gray-100 dark:border-gray-800 last:border-0">
      <div className="flex items-center min-w-[180px] text-gray-500 dark:text-gray-400">
        {Icon && <Icon className="h-4 w-4 mr-2" />}
        <span className="text-sm font-medium">{label}</span>
      </div>
      <div className="flex-1 text-sm text-gray-900 dark:text-gray-100 whitespace-pre-wrap break-all">
        {value}
        {copyable && (
          <Button
            variant="ghost"
            size="sm"
            className="ml-2 h-6 w-6 p-0"
            onClick={handleCopy}
          >
            <Copy className="h-3 w-3" />
          </Button>
        )}
      </div>
    </div>
  );
}

function SectionCard({ title, description, children, icon: Icon }: {
  title: string;
  description?: string;
  children: React.ReactNode;
  icon?: any;
}) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center gap-2">
          {Icon && <Icon className="h-5 w-5 text-primary" />}
          <CardTitle className="text-lg">{title}</CardTitle>
        </div>
        {description && (
          <CardDescription>{description}</CardDescription>
        )}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

export default function NetblockDetailPage() {
  const { t } = useI18n();
  const params = useParams();
  const router = useRouter();
  const { toast } = useToast();
  const [netblock, setNetblock] = useState<NetblockDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [updating, setUpdating] = useState(false);

  const netblockId = Number(params.id);

  useEffect(() => {
    fetchNetblock();
  }, [netblockId]);

  const fetchNetblock = async () => {
    try {
      setLoading(true);
      const data = await api.getNetblock(netblockId);
      setNetblock(data);
    } catch (error) {
      console.error('Failed to fetch netblock:', error);
      toast({
        title: t('common.error'),
        description: t('netblocksIdDetail.failedToLoadNetblockDetails'),
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  const handleToggleScope = async () => {
    if (!netblock) return;
    try {
      setUpdating(true);
      await api.toggleNetblockScope(netblock.id);
      setNetblock({ ...netblock, in_scope: !netblock.in_scope });
      toast({ title: `Netblock ${netblock.in_scope ? 'removed from' : 'added to'} scope` });
    } catch (error) {
      toast({ title: t('inventoryNetblocksContent.failedToUpdateScope'), variant: 'destructive' });
    } finally {
      setUpdating(false);
    }
  };

  const handleToggleOwnership = async () => {
    if (!netblock) return;
    try {
      setUpdating(true);
      await api.toggleNetblockOwnership(netblock.id);
      setNetblock({ ...netblock, is_owned: !netblock.is_owned });
      toast({ title: `Ownership ${netblock.is_owned ? 'removed' : 'confirmed'}` });
    } catch (error) {
      toast({ title: t('inventoryNetblocksContent.failedToUpdateOwnership'), variant: 'destructive' });
    } finally {
      setUpdating(false);
    }
  };

  const formatIPCount = (count: number) => {
    if (count >= 1e18) return '> 1 quintillion';
    if (count >= 1e15) return `${(count / 1e15).toFixed(1)} quadrillion`;
    if (count >= 1e12) return `${(count / 1e12).toFixed(1)} trillion`;
    if (count >= 1e9) return `${(count / 1e9).toFixed(1)} billion`;
    if (count >= 1e6) return `${(count / 1e6).toFixed(1)} million`;
    if (count >= 1e3) return `${(count / 1e3).toFixed(1)}K`;
    return count.toLocaleString();
  };

  if (loading) {
    return (
      <MainLayout>
        <div className="flex items-center justify-center h-96">
          <Loader2 className="h-8 w-8 animate-spin text-primary" />
        </div>
      </MainLayout>
    );
  }

  if (!netblock) {
    return (
      <MainLayout>
        <div className="flex flex-col items-center justify-center h-96 gap-4">
          <AlertCircle className="h-12 w-12 text-destructive" />
          <p className="text-lg text-muted-foreground">{t('netblocksIdDetail.netblockNotFound')}</p>
          <Button onClick={() => router.push('/netblocks')}>
            <ArrowLeft className="h-4 w-4 mr-2" />
            {t('netblocksIdDetail.backToCidrBlocks')}
          </Button>
        </div>
      </MainLayout>
    );
  }

  return (
    <MainLayout>
      <Header 
        title={netblock.cidr_notation || netblock.inetnum} 
        subtitle={t('netblocksIdDetail.subtitle', { org: netblock.org_name || t('netblocksIdDetail.unknownOrganization') })} 
      />

      <div className="p-6 space-y-6">
        {/* Back Button & Actions */}
        <div className="flex items-center justify-between">
          <Button variant="outline" onClick={() => router.push('/netblocks')}>
            <ArrowLeft className="h-4 w-4 mr-2" />
            {t('netblocksIdDetail.backToCidrBlocks')}
          </Button>
          <div className="flex items-center gap-4">
            <Button variant="outline" onClick={fetchNetblock} disabled={loading}>
              <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
              {t('common.refresh')}
            </Button>
          </div>
        </div>

        {/* Status Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">{t('common.ipVersion')}</p>
                  <p className="text-2xl font-bold uppercase">{netblock.ip_version}</p>
                </div>
                <Network className="h-8 w-8 text-blue-500" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">{t('common.ipCount')}</p>
                  <p className="text-2xl font-bold">{formatIPCount(netblock.ip_count)}</p>
                </div>
                <Hash className="h-8 w-8 text-purple-500" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">{t('common.ownershipConfidence')}</p>
                  <p className="text-2xl font-bold">{netblock.ownership_confidence}%</p>
                </div>
                <Shield className="h-8 w-8 text-green-500" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">{t('common.scansCompleted')}</p>
                  <p className="text-2xl font-bold">{netblock.scan_count}</p>
                </div>
                <Globe className="h-8 w-8 text-orange-500" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Scope & Ownership Controls */}
        <Card>
          <CardHeader>
            <CardTitle>{t('netblocksIdDetail.scopeOwnershipStatus')}</CardTitle>
            <CardDescription>
              {t('netblocksIdDetail.controlWhetherThisCidrBlock')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex flex-wrap gap-8">
              <div className="flex items-center space-x-4">
                <Switch
                  id="in-scope"
                  checked={netblock.in_scope}
                  onCheckedChange={handleToggleScope}
                  disabled={updating}
                />
                <Label htmlFor="in-scope" className="flex items-center gap-2">
                  {netblock.in_scope ? (
                    <Badge className="bg-green-500">{t('dashboard.coverage.inScope')}</Badge>
                  ) : (
                    <Badge variant="secondary">{t('inventoryDomainsContent.outOfScope')}</Badge>
                  )}
                  <span className="text-sm text-muted-foreground">
                    {t('netblocksIdDetail.includeInVulnerabilityScans')}
                  </span>
                </Label>
              </div>

              <div className="flex items-center space-x-4">
                <Switch
                  id="is-owned"
                  checked={netblock.is_owned}
                  onCheckedChange={handleToggleOwnership}
                  disabled={updating}
                />
                <Label htmlFor="is-owned" className="flex items-center gap-2">
                  {netblock.is_owned ? (
                    <Badge className="bg-blue-500">{t('dashboard.coverage.owned')}</Badge>
                  ) : (
                    <Badge variant="outline">{t('common.notOwned')}</Badge>
                  )}
                  <span className="text-sm text-muted-foreground">
                    {t('netblocksIdDetail.confirmedOwnershipByOrganization')}
                  </span>
                </Label>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Main Content Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* IP Range Information */}
          <SectionCard title={t('netblocksIdDetail.ipRangeInformation')} icon={Network}>
            <InfoRow label={t('common.cidrNotation')} value={netblock.cidr_notation} copyable />
            <InfoRow label={t('common.ipRange')} value={netblock.inetnum} copyable />
            <InfoRow label={t('common.startIp')} value={netblock.start_ip} copyable />
            <InfoRow label={t('common.endIp')} value={netblock.end_ip} copyable />
            <InfoRow label={t('dashboard.coverage.totalIps')} value={formatIPCount(netblock.ip_count)} />
            <InfoRow label={t('common.ipVersion')} value={netblock.ip_version?.toUpperCase()} />
          </SectionCard>

          {/* ASN Information */}
          <SectionCard title={t('netblocksIdDetail.asnNetworkInformation')} icon={Server}>
            <InfoRow label="ASN" value={netblock.asn ? `AS${netblock.asn}` : null} copyable />
            <InfoRow label={t('common.asName')} value={netblock.as_name} />
            <InfoRow label={t('common.asType')} value={netblock.as_type} />
            <InfoRow label={t('common.bgpRoute')} value={netblock.route} />
            <InfoRow label={t('common.asDomain')} value={netblock.as_domain} />
            <InfoRow label={t('common.networkName')} value={netblock.netname} />
            <InfoRow label={t('common.networkHandle')} value={netblock.nethandle} copyable />
          </SectionCard>

          {/* WHOIS Organization Details */}
          <SectionCard title={t('netblocksIdDetail.whoisOrganizationDetails')} icon={Building2} description={t('netblocksIdDetail.organizationInformationFromWhoisRecords')}>
            <InfoRow label={t('common.organizationName')} value={netblock.org_name} icon={Building2} />
            <InfoRow label={t('common.organizationCountry')} value={netblock.org_country} icon={Globe} />
            <InfoRow label={t('common.organizationCity')} value={netblock.org_city} icon={MapPin} />
            <InfoRow label={t('common.postalCode')} value={netblock.org_postal_code} />
            <InfoRow label={t('common.emailContactS')} value={netblock.org_email} icon={Mail} />
            <InfoRow label={t('common.phoneContactS')} value={netblock.org_phone} icon={Phone} />
          </SectionCard>

          {/* Geographic Information */}
          <SectionCard title={t('common.networkLocation')} icon={MapPin} description={t('netblocksIdDetail.geographicLocationFromWhois')}>
            <InfoRow label={t('dashboard.breakdown.group.country')} value={netblock.country} icon={Globe} />
            <InfoRow label={t('common.city')} value={netblock.city} icon={MapPin} />
            <InfoRow label={t('common.address')} value={netblock.address} icon={MapPin} />
          </SectionCard>

          {/* Discovery Information */}
          <SectionCard title={t('netblocksIdDetail.discoveryTracking')} icon={Calendar}>
            <InfoRow label={t('common.discoverySource2')} value={netblock.discovery_source} />
            <InfoRow label={t('common.discoveredAt')} value={formatDate(netblock.discovered_at)} icon={Calendar} />
            <InfoRow label={t('common.lastVerified')} value={netblock.last_verified ? formatDate(netblock.last_verified) : 'Never'} />
            <InfoRow label={t('common.lastScanned')} value={netblock.last_scanned ? formatDate(netblock.last_scanned) : 'Never'} />
            <InfoRow label={t('common.scanCount')} value={netblock.scan_count} />
            <InfoRow label={t('common.created')} value={formatDate(netblock.created_at)} />
            <InfoRow label={t('common.updated')} value={formatDate(netblock.updated_at)} />
          </SectionCard>

          {/* Description & Notes */}
          {netblock.description && (
            <SectionCard title={t('common.description')} icon={AlertCircle}>
              <p className="text-sm text-gray-700 dark:text-gray-300 whitespace-pre-wrap">
                {netblock.description}
              </p>
            </SectionCard>
          )}
        </div>

        {/* Accuracy Assessment Panel */}
        <Card className="border-yellow-500/50 bg-yellow-50/50 dark:bg-yellow-950/20">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-yellow-700 dark:text-yellow-400">
              <AlertCircle className="h-5 w-5" />
              {t('common.accuracyAssessment')}
            </CardTitle>
            <CardDescription>
              {t('netblocksIdDetail.useThisInformationToVerify')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="p-4 bg-white dark:bg-gray-900 rounded-lg border">
                  <h4 className="font-medium mb-2">{t('common.organizationMatch')}</h4>
                  <p className="text-sm text-muted-foreground mb-2">
                    {t('common.does')}{netblock.org_name || t('common.unknown')}{t('netblocksIdDetail.matchYourTarget')}
                  </p>
                  <div className="flex gap-2">
                    <Badge variant={netblock.ownership_confidence >= 80 ? 'default' : 'secondary'}>
                      {t('netblocksIdDetail.confidence', { ownership_confidence: netblock.ownership_confidence })}
                    </Badge>
                  </div>
                </div>

                <div className="p-4 bg-white dark:bg-gray-900 rounded-lg border">
                  <h4 className="font-medium mb-2">{t('common.asnProvider')}</h4>
                  <p className="text-sm text-muted-foreground">
                    {netblock.as_name ? (
                      <>{t('netblocksIdDetail.networkProvidedBy')} <strong>{netblock.as_name}</strong></>
                    ) : (
                      t('netblocksIdDetail.asnInformationNotAvailable')
                    )}
                  </p>
                </div>

                <div className="p-4 bg-white dark:bg-gray-900 rounded-lg border">
                  <h4 className="font-medium mb-2">{t('common.location')}</h4>
                  <p className="text-sm text-muted-foreground">
                    {[netblock.city, netblock.country].filter(Boolean).join(', ') || t('common.locationUnknown')}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-4 pt-4 border-t">
                <span className="text-sm font-medium">{t('netblocksIdDetail.isThisDataAccurate')}</span>
                <Button
                  variant={netblock.is_owned ? 'default' : 'outline'}
                  size="sm"
                  onClick={handleToggleOwnership}
                  disabled={updating}
                >
                  <CheckCircle className="h-4 w-4 mr-2" />
                  {t('netblocksIdDetail.yesThisIsCorrect')}
                </Button>
                <Button
                  variant={!netblock.in_scope ? 'destructive' : 'outline'}
                  size="sm"
                  onClick={handleToggleScope}
                  disabled={updating}
                >
                  <XCircle className="h-4 w-4 mr-2" />
                  {t('netblocksIdDetail.noRemoveFromScope')}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </MainLayout>
  );
}



