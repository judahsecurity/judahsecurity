'use client';

import { Button } from '@/components/ui/button';
import type { WorkflowArtifact, WorkflowNodeRun } from './types';
import { api } from '@/lib/api';
import { useI18n } from '@/i18n';

interface Props {
  nodeRun?: WorkflowNodeRun | null;
  artifacts: WorkflowArtifact[];
}

export function NodeIOPanel({ nodeRun, artifacts }: Props) {
  const { t } = useI18n();
  if (!nodeRun) {
    return (
      <div className="h-40 border-t border-border px-4 py-3 text-sm text-muted-foreground bg-card/40">
        {t('nodeIOPanel.selectANodeAndA')}
      </div>
    );
  }

  const nodeArts = artifacts.filter((a) => a.node_id === nodeRun.node_id);

  return (
    <div className="h-48 border-t border-border bg-card/50 flex flex-col">
      <div className="px-4 py-2 border-b border-border flex items-center justify-between">
        <div>
          <div className="text-sm font-medium">{nodeRun.node_label || nodeRun.node_id}</div>
          <div className="text-[11px] text-muted-foreground capitalize">
            {nodeRun.status}
            {nodeRun.error_message ? ` · ${nodeRun.error_message}` : ''}
          </div>
        </div>
      </div>
      <div className="flex-1 overflow-auto grid grid-cols-3 gap-3 p-3 text-xs">
        <div>
          <div className="font-medium mb-1">{t('common.inputs')}</div>
          <pre className="whitespace-pre-wrap break-all text-muted-foreground bg-background/50 rounded p-2 max-h-28 overflow-auto">
            {JSON.stringify(nodeRun.inputs || {}, null, 2)}
          </pre>
        </div>
        <div>
          <div className="font-medium mb-1">{t('common.outputs')}</div>
          <pre className="whitespace-pre-wrap break-all text-muted-foreground bg-background/50 rounded p-2 max-h-28 overflow-auto">
            {JSON.stringify(nodeRun.outputs || {}, null, 2)}
          </pre>
          <div className="mt-2 space-y-1">
            {nodeArts.map((a) => (
              <a
                key={a.id}
                href={api.getWorkflowArtifactContentUrl(a.id)}
                target="_blank"
                rel="noreferrer"
                className="block"
              >
                <Button variant="outline" size="sm" className="h-7 text-[11px] w-full justify-start">
                  {t('nodeIOPanel.download', { port: a.port })}{a.filename || t('common.file')})
                </Button>
              </a>
            ))}
          </div>
        </div>
        <div>
          <div className="font-medium mb-1">{t('common.logs')}</div>
          <pre className="whitespace-pre-wrap break-all text-muted-foreground bg-background/50 rounded p-2 max-h-28 overflow-auto">
            {nodeRun.logs || '—'}
          </pre>
        </div>
      </div>
    </div>
  );
}
