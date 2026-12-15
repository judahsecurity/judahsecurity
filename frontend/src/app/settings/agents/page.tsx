'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowLeft } from 'lucide-react';
import { MainLayout } from '@/components/layout/MainLayout';
import { Header } from '@/components/layout/Header';
import { AgentDefinitionsPanel } from '@/components/agent/AgentDefinitionsPanel';
import { ReporterSettingsCard, ToolOverridesPanel } from '@/components/agent/ToolOverridesPanel';
import { api } from '@/lib/api';
import { useT } from '@/i18n';

export default function AgentsSettingsPage() {
  const t = useT();
  const [tools, setTools] = useState<string[]>([]);

  useEffect(() => {
    api.getAgentDefinitionMeta().then((meta) => setTools(meta.tools)).catch(() => undefined);
  }, []);

  return (
    <MainLayout>
      <Header title={t('agentDefs.pageTitle')} subtitle={t('agentDefs.pageSubtitle')} />
      <div className="p-6 space-y-6">
        <Link href="/settings" className="text-sm text-muted-foreground inline-flex items-center gap-1 hover:underline">
          <ArrowLeft className="h-4 w-4" /> {t('agentDefs.backToSettings')}
        </Link>
        <AgentDefinitionsPanel />
        <ToolOverridesPanel tools={tools} />
        <ReporterSettingsCard />
      </div>
    </MainLayout>
  );
}
