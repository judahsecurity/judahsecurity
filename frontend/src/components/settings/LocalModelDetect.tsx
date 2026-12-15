'use client';

import { useState } from 'react';
import { Loader2, Search } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { api, getApiErrorMessage, type LocalModelPreset } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';

/**
 * "Detect local models": asks the backend to probe operator-allowlisted hosts
 * (LOCAL_MODEL_DISCOVERY_HOSTS) for Ollama, LM Studio, vLLM, llama.cpp,
 * LiteLLM and other OpenAI-compatible servers, then lets an admin pick one.
 * Picking saves the preset on this organization's Ollama entry; the backend
 * still routes local calls through OLLAMA_BASE_URL / OLLAMA_MODEL, shown below.
 */
export function LocalModelDetect({ orgId, onSaved }: { orgId: number | null; onSaved?: () => void }) {
  const { toast } = useToast();
  const [detecting, setDetecting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [presets, setPresets] = useState<LocalModelPreset[] | null>(null);
  const [hosts, setHosts] = useState<string[]>([]);
  const [presetId, setPresetId] = useState('');
  const [model, setModel] = useState('');

  const selected = presets?.find((p) => p.id === presetId) || null;

  const detect = async () => {
    setDetecting(true);
    try {
      const result = await api.detectLocalModels();
      setPresets(result.presets || []);
      setHosts(result.hosts || []);
      const first = result.presets?.[0];
      setPresetId(first?.id || '');
      setModel(first?.models?.[0] || '');
      if (!result.enabled) {
        toast({ title: 'Detection disabled', description: 'LOCAL_MODEL_DISCOVERY_ENABLED is off on the server.' });
      }
    } catch (error) {
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Detection failed'), variant: 'destructive' });
    } finally {
      setDetecting(false);
    }
  };

  const choose = (id: string) => {
    setPresetId(id);
    setModel(presets?.find((p) => p.id === id)?.models?.[0] || '');
  };

  const save = async () => {
    if (!orgId || !selected) return;
    setSaving(true);
    try {
      await api.saveApiConfig(orgId, {
        service_name: 'ollama',
        api_key: 'ollama',
        config: {
          local_preset: {
            gateway: selected.gateway,
            provider: selected.provider,
            base_url: selected.base_url,
            model: model || null,
          },
        },
      });
      toast({ title: 'Saved', description: `Local model preset ${selected.name} saved` });
      onSaved?.();
    } catch (error) {
      toast({ title: 'Error', description: getApiErrorMessage(error, 'Failed to save preset'), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-3 border-t pt-3">
      <div className="flex items-center gap-2">
        <Button type="button" variant="outline" size="sm" onClick={detect} disabled={detecting}>
          {detecting ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Search className="h-4 w-4 mr-2" />}
          Detect local models
        </Button>
        {presets !== null && (
          <span className="text-xs text-muted-foreground">
            {presets.length} found on {hosts.join(', ') || 'no allowed hosts'}
          </span>
        )}
      </div>

      {presets !== null && presets.length === 0 && (
        <p className="text-sm text-muted-foreground">
          No local model server answered. Only hosts in LOCAL_MODEL_DISCOVERY_HOSTS are checked.
        </p>
      )}

      {presets && presets.length > 0 && (
        <div className="space-y-2">
          <div className="flex flex-wrap gap-2">
            <Select value={presetId} onValueChange={choose}>
              <SelectTrigger className="w-[320px]">
                <SelectValue placeholder="Pick a server" />
              </SelectTrigger>
              <SelectContent>
                {presets.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name} — {p.host}:{p.port} ({p.auth_required ? 'needs key' : `${p.model_count} models`})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {selected && selected.models.length > 0 && (
              <Select value={model} onValueChange={setModel}>
                <SelectTrigger className="w-[260px]">
                  <SelectValue placeholder="Pick a model" />
                </SelectTrigger>
                <SelectContent>
                  {selected.models.map((m) => (
                    <SelectItem key={m} value={m}>{m}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            <Button type="button" size="sm" onClick={save} disabled={!selected || !orgId || saving}>
              {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : 'Use this preset'}
            </Button>
          </div>
          {selected && (
            <div className="text-xs text-muted-foreground space-y-1">
              <div className="flex items-center gap-2">
                <Badge variant="outline">{selected.provider}</Badge>
                <code className="bg-muted px-1 rounded">{selected.base_url}</code>
              </div>
              <div>
                Server routing reads{' '}
                <code className="bg-muted px-1 rounded">OLLAMA_BASE_URL={selected.base_url}</code>
                {model && (
                  <>
                    {' '}and <code className="bg-muted px-1 rounded">OLLAMA_MODEL={model}</code>
                  </>
                )}
                ; set them on the backend to send local calls here.
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
