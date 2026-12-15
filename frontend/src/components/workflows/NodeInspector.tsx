'use client';

import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Button } from '@/components/ui/button';
import type { Node } from '@xyflow/react';
import { useI18n } from '@/i18n';

interface Props {
  node: Node | null;
  onChange: (nodeId: string, data: Record<string, any>) => void;
  onDelete: (nodeId: string) => void;
}

export function NodeInspector({ node, onChange, onDelete }: Props) {
  const { t } = useI18n();
  if (!node) {
    return (
      <div className="p-4 text-sm text-muted-foreground border-l border-border h-full">
        {t('nodeInspector.selectANodeToInspect')}
      </div>
    );
  }
  const d = node.data as any;
  const params = (d.params || {}) as Record<string, any>;

  return (
    <div className="p-4 border-l border-border h-full overflow-y-auto space-y-4 bg-card/30">
      <div>
        <div className="text-sm font-medium">{t('common.inspector')}</div>
        <div className="text-xs text-muted-foreground">{node.id}</div>
      </div>
      <div className="space-y-2">
        <Label>{t('common.label')}</Label>
        <Input
          value={d.label || ''}
          onChange={(e) => onChange(node.id, { ...d, label: e.target.value })}
        />
      </div>
      {d.nodeKind === 'primitive' && (
        <div className="space-y-2">
          <Label>{t('common.inputKey')}</Label>
          <Input
            value={d.value_key || d.port?.name || ''}
            onChange={(e) =>
              onChange(node.id, {
                ...d,
                value_key: e.target.value,
                port: { ...(d.port || {}), name: e.target.value, type: d.port?.type || 'STRING', required: true },
                inputPorts: [],
                outputPorts: [{ name: e.target.value || 'domain', type: d.port?.type || 'STRING' }],
              })
            }
          />
        </div>
      )}
      {d.nodeKind === 'tool' && d.paramSchema?.length > 0 && (
        <div className="space-y-3">
          <div className="text-xs uppercase text-muted-foreground">{t('common.params')}</div>
          {d.paramSchema.map((p: any) => (
            <div key={p.name} className="space-y-1">
              <Label>{p.name}</Label>
              <Input
                value={params[p.name] ?? p.default ?? ''}
                onChange={(e) =>
                  onChange(node.id, {
                    ...d,
                    params: { ...params, [p.name]: e.target.value },
                  })
                }
              />
            </div>
          ))}
        </div>
      )}
      {(d.description || d.role) && (
        <div className="space-y-1">
          <div className="text-xs uppercase text-muted-foreground">
            {t('nodeInspector.agentPlan', { value: d.role ? ` · ${d.role}` : '' })}
          </div>
          {d.description && <p className="text-xs text-muted-foreground leading-relaxed">{d.description}</p>}
        </div>
      )}
      {d.nodeKind === 'manual' && (
        <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-2 text-xs text-amber-200/90 space-y-1">
          <div>{t('nodeInspector.manualStepTheRunnerRecords')}</div>
          {d.tools?.length > 0 && <div>Tools: {d.tools.join(', ')}</div>}
          {d.action && <div>Action: {d.action}</div>}
        </div>
      )}
      {d.nodeKind === 'module' && (
        <div className="text-xs text-muted-foreground">{t('nodeInspector.moduleWorkflow')}{d.workflow_id}</div>
      )}
      {d.nodeKind === 'script' && (
        <div className="text-xs text-muted-foreground">{t('common.script')}{d.script_id}</div>
      )}
      <Button variant="destructive" size="sm" onClick={() => onDelete(node.id)}>
        {t('common.deleteNode')}
      </Button>
    </div>
  );
}
