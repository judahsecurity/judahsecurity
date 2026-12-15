'use client';

import { Smartphone } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useI18n } from '@/i18n';

/** Fields of a mobile application asset (asset_type APP, parity T56). */
export interface AppAssetLike {
  asset_type?: string;
  type?: string;
  value?: string;
  name?: string;
  bundle_id?: string | null;
  app_name?: string | null;
  platform?: string | null;
  metadata_?: Record<string, any> | null;
}

export function isAppAsset(asset: AppAssetLike | null | undefined): boolean {
  return (asset?.asset_type || asset?.type || '').toLowerCase() === 'app';
}

/** Bundle id, platform and name from the columns, falling back to metadata. */
export function appAssetInfo(asset: AppAssetLike) {
  const meta = (asset.metadata_?.app || {}) as Record<string, any>;
  const [valuePlatform, valueBundle] = (asset.value || '').split(':', 2);
  return {
    bundleId: asset.bundle_id || meta.bundle_id || valueBundle || '',
    platform: asset.platform || meta.platform || valuePlatform || '',
    appName: asset.app_name || meta.app_name || asset.name || '',
  };
}

function Row({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex justify-between gap-4 py-2 border-b">
      <span className="text-muted-foreground">{label}</span>
      <span className={`font-medium text-right break-all ${mono ? 'font-mono text-xs' : ''}`}>{value}</span>
    </div>
  );
}

/** Mobile app details: identity, last static surface ingest, coverage-only scope note. */
export function AppAssetCard({ asset }: { asset: AppAssetLike }) {
  const { t } = useI18n();
  const info = appAssetInfo(asset);
  const surface = (asset.metadata_?.android_surface || {}) as Record<string, any>;
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <Smartphone className="h-5 w-5" />
          <CardTitle>{t('common.mobileApplication')}</CardTitle>
          <Badge variant="outline" className="ml-auto">{t('common.coverageOnly')}</Badge>
        </div>
        <CardDescription>
          {t('appAssetCard.aScopeRootForStatic')}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-1 text-sm">
          <Row label={t('common.appName')} value={info.appName || '—'} />
          <Row label={t('common.bundleId')} value={info.bundleId || '—'} mono />
          <Row label={t('login.platform')} value={info.platform || '—'} />
          <Row label={t('settings.system.version')} value={[surface.version_name, surface.version_code && `(${surface.version_code})`]
            .filter(Boolean).join(' ') || '—'} />
          <Row label={t('appAssetCard.minTargetSdk')} value={
            surface.min_sdk || surface.target_sdk ? `${surface.min_sdk ?? '?'} / ${surface.target_sdk ?? '?'}` : '—'} />
          <Row label={t('common.packageSha256')} value={surface.sha256 ? `${String(surface.sha256).slice(0, 16)}…` : '—'} mono />
        </div>
      </CardContent>
    </Card>
  );
}

export default AppAssetCard;
