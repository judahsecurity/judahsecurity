'use client';

import { useState, useEffect, Suspense } from 'react';
import { useSearchParams, useRouter } from 'next/navigation';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Network, Globe, Loader2, Building2 } from 'lucide-react';
import dynamic from 'next/dynamic';
import { useI18n } from '@/i18n';

// Dynamically import content components
const NetblocksContent = dynamic(() => import('./NetblocksContent'), {
  loading: () => <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin" /></div>,
});

const DomainsContent = dynamic(() => import('./DomainsContent'), {
  loading: () => <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin" /></div>,
});

const AcquisitionsContent = dynamic(() => import('./AcquisitionsContent'), {
  loading: () => <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin" /></div>,
});

function InventoryPageContent() {
  const { t } = useI18n();
  const router = useRouter();
  const searchParams = useSearchParams();
  const requestedTab = searchParams.get('tab');
  // App Structure moved to the Discovery page — redirect old links there.
  const initialTab = requestedTab && requestedTab !== 'app-structure' ? requestedTab : 'netblocks';
  const [activeTab, setActiveTab] = useState(initialTab);

  useEffect(() => {
    if (requestedTab === 'app-structure') {
      router.replace('/discovery?tab=app-structure');
    }
  }, [requestedTab, router]);

  const handleTabChange = (value: string) => {
    setActiveTab(value);
    router.push(`/inventory?tab=${value}`, { scroll: false });
  };

  return (
    <MainLayout>
      <Header 
        title={t('common.assetInventory')} 
        subtitle={t('inventory.manageCidrBlocksDomainsAnd')}
      />

      <div className="p-6">
        <Tabs value={activeTab} onValueChange={handleTabChange} className="space-y-6">
          <TabsList className="grid w-full max-w-2xl grid-cols-3">
            <TabsTrigger value="netblocks" className="flex items-center gap-2">
              <Network className="h-4 w-4" />
              {t('common.cidrBlocks')}
            </TabsTrigger>
            <TabsTrigger value="domains" className="flex items-center gap-2">
              <Globe className="h-4 w-4" />
              {t('common.domains')}
            </TabsTrigger>
            <TabsTrigger value="acquisitions" className="flex items-center gap-2">
              <Building2 className="h-4 w-4" />
              M&A
            </TabsTrigger>
          </TabsList>

          <TabsContent value="netblocks" className="space-y-6">
            <NetblocksContent />
          </TabsContent>

          <TabsContent value="domains" className="space-y-6">
            <DomainsContent />
          </TabsContent>

          <TabsContent value="acquisitions" className="space-y-6">
            <AcquisitionsContent />
          </TabsContent>
        </Tabs>
      </div>
    </MainLayout>
  );
}

export default function InventoryPage() {
  return (
    <Suspense fallback={<div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin" /></div>}>
      <InventoryPageContent />
    </Suspense>
  );
}
