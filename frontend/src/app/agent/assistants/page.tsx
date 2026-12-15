'use client';

import Link from 'next/link';
import { ArrowLeft } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { CustomAssistantsPanel } from '@/components/agent/CustomAssistantsPanel';
import { useAuth } from '@/store/auth';
import { useT } from '@/i18n';

export default function AssistantsPage() {
  const t = useT();
  const { user } = useAuth();
  return (
    <MainLayout>
      <Header title={t('assistants.pageTitle')} subtitle={t('assistants.pageSubtitle')} />
      <div className="p-6 space-y-6">
        <Link href="/agent" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {t('assistants.back')}
        </Link>
        <CustomAssistantsPanel isAdmin={Boolean(user?.role === 'admin' || user?.is_superuser)} />
      </div>
    </MainLayout>
  );
}
