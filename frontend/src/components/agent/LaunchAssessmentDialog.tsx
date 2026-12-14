'use client';

import * as React from 'react';
import { useRouter } from 'next/navigation';
import { ArrowDown, ArrowUp, Rocket } from 'lucide-react';

import { api, type LlmProfile, type RunTemplate } from '@/lib/api';
import { Checkbox } from '@/components/ui/checkbox';
import { Switch } from '@/components/ui/switch';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

type Playbook = { id: string; name: string; description: string };

interface LaunchAssessmentDialogProps {
  /** Prefill the target field (e.g. from an asset row). */
  defaultTarget?: string;
  /** Prefill the playbook selection. Use "custom" for a free-form objective. */
  defaultPlaybookId?: string;
  /** Custom trigger element. Defaults to a "Launch assessment" button. */
  trigger?: React.ReactNode;
}

const CUSTOM = 'custom';

/**
 * Reusable launcher for an Aegis engagement. Collects a playbook (or a
 * free-form objective), a target, and a run mode, then deep-links to the
 * agent chat with `autostart=1` so the run begins and streams immediately.
 */
export function LaunchAssessmentDialog({
  defaultTarget = '',
  defaultPlaybookId = CUSTOM,
  trigger,
}: LaunchAssessmentDialogProps) {
  const router = useRouter();
  const [open, setOpen] = React.useState(false);
  const [playbooks, setPlaybooks] = React.useState<Playbook[]>([]);
  const [playbookId, setPlaybookId] = React.useState(defaultPlaybookId);
  const [target, setTarget] = React.useState(defaultTarget);
  const [question, setQuestion] = React.useState('');
  const [mode, setMode] = React.useState<'assist' | 'agent'>('agent');
  const [profiles, setProfiles] = React.useState<LlmProfile[]>([]);
  // Ordered per-run model chain (profile ids); empty = org default routing.
  const [chain, setChain] = React.useState<number[]>([]);
  const [rotate, setRotate] = React.useState(false);
  // Per-call order inside the chain: chain order, or round robin among equal profile priorities.
  const [roundRobin, setRoundRobin] = React.useState(false);
  const [templates, setTemplates] = React.useState<RunTemplate[]>([]);
  const [templateId, setTemplateId] = React.useState<string>('none');
  const [targetless, setTargetless] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setTarget(defaultTarget);
    setPlaybookId(defaultPlaybookId);
    api.getAgentPlaybooks().then(setPlaybooks).catch(() => setPlaybooks([]));
    api
      .getLlmProfiles()
      .then((res) => setProfiles(res.profiles.filter((p) => p.enabled)))
      .catch(() => setProfiles([]));
    api.getRunTemplates().then(setTemplates).catch(() => setTemplates([]));
    setTemplateId('none');
    setTargetless(false);
  }, [open, defaultTarget, defaultPlaybookId]);

  // A saved template fills every field; the operator can still edit them.
  const applyTemplate = (value: string) => {
    setTemplateId(value);
    const tpl = templates.find((t) => String(t.id) === value);
    if (!tpl) return;
    const chosenTarget = target.trim() || tpl.targets[0] || '';
    setTarget(chosenTarget);
    if (tpl.playbook_id) {
      setPlaybookId(tpl.playbook_id);
    } else {
      setPlaybookId(CUSTOM);
      setQuestion(tpl.objective_template.split('{target}').join(chosenTarget || 'the target'));
    }
    setMode(tpl.mode === 'assist' ? 'assist' : 'agent');
    setChain(tpl.llm_profile_ids || []);
    setRotate(Boolean(tpl.llm_rotate));
    setTargetless(Boolean(tpl.flags?.targetless));
  };

  const toggleProfile = (id: number, on: boolean) =>
    setChain((prev) => (on ? (prev.includes(id) ? prev : [...prev, id]) : prev.filter((x) => x !== id)));
  const moveProfile = (id: number, delta: number) =>
    setChain((prev) => {
      const i = prev.indexOf(id);
      const j = i + delta;
      if (i < 0 || j < 0 || j >= prev.length) return prev;
      const next = [...prev];
      [next[i], next[j]] = [next[j], next[i]];
      return next;
    });
  const orderedProfiles = [
    ...chain.map((id) => profiles.find((p) => p.id === id)).filter((p): p is LlmProfile => Boolean(p)),
    ...profiles.filter((p) => !chain.includes(p.id)),
  ];

  const isCustom = playbookId === CUSTOM;
  const selected = playbooks.find((p) => p.id === playbookId);
  const canLaunch = isCustom
    ? question.trim().length > 0 || target.trim().length > 0
    : target.trim().length > 0 || Boolean(selected);

  const launch = () => {
    const params = new URLSearchParams();
    if (target.trim()) params.set('target', target.trim());
    if (!isCustom) params.set('playbook', playbookId);
    if (isCustom && question.trim()) params.set('question', question.trim());
    params.set('mode', mode);
    if (chain.length) {
      params.set('llm', chain.join(','));
      if (rotate && chain.length > 1) params.set('llm_rotate', '1');
      if (roundRobin && chain.length > 1) params.set('llm_rotation', 'round_robin');
    }
    if (templateId !== 'none') params.set('template', templateId);
    if (targetless) params.set('targetless', '1');
    params.set('autostart', '1');
    setOpen(false);
    router.push(`/agent?${params.toString()}`);
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        {trigger ?? (
          <Button>
            <Rocket className="mr-2 h-4 w-4" />
            Launch assessment
          </Button>
        )}
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Launch assessment</DialogTitle>
          <DialogDescription>
            Point Aegis at a target. Pick a playbook for a structured run, or choose
            &quot;Custom objective&quot; to let the agent decide everything.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          {templates.length > 0 && (
            <div className="space-y-2">
              <Label htmlFor="launch-template">Template</Label>
              <Select value={templateId} onValueChange={applyTemplate}>
                <SelectTrigger id="launch-template">
                  <SelectValue placeholder="No template" />
                </SelectTrigger>
                <SelectContent className="max-h-72">
                  <SelectItem value="none">No template</SelectItem>
                  {templates.map((t) => (
                    <SelectItem key={t.id} value={String(t.id)}>{t.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {templateId !== 'none' && (
                <p className="text-xs text-muted-foreground">
                  {templates.find((t) => String(t.id) === templateId)?.description
                    || 'Fields below come from the template. Its interception rules and category apply to the new run.'}
                </p>
              )}
            </div>
          )}

          <div className="space-y-2">
            <Label htmlFor="launch-playbook">Playbook</Label>
            <Select value={playbookId} onValueChange={setPlaybookId}>
              <SelectTrigger id="launch-playbook">
                <SelectValue placeholder="Choose a playbook" />
              </SelectTrigger>
              <SelectContent className="max-h-72">
                <SelectItem value={CUSTOM}>Custom objective (agent decides)</SelectItem>
                {playbooks.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {!isCustom && selected?.description && (
              <p className="text-xs text-muted-foreground">{selected.description}</p>
            )}
          </div>

          <div className="space-y-2">
            <Label htmlFor="launch-target">Target</Label>
            <Input
              id="launch-target"
              placeholder="https://app.example.com  ·  host  ·  repo path"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            />
          </div>

          {isCustom && (
            <div className="space-y-2">
              <Label htmlFor="launch-objective">Objective</Label>
              <Textarea
                id="launch-objective"
                placeholder="e.g. Find IDORs and broken object-level auth in the /api/orders endpoints."
                rows={3}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
              />
            </div>
          )}

          <div className="space-y-2">
            <Label htmlFor="launch-mode">Mode</Label>
            <Select value={mode} onValueChange={(v) => setMode(v as 'assist' | 'agent')}>
              <SelectTrigger id="launch-mode">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="agent">Autonomous (agent)</SelectItem>
                <SelectItem value="assist">Step-by-step (assist)</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {mode === 'agent' && !target.trim() && (
            <div className="flex items-center gap-2">
              <Checkbox id="launch-targetless" checked={targetless} onCheckedChange={(v) => setTargetless(v === true)} />
              <Label htmlFor="launch-targetless" className="text-xs font-normal">
                This run has no target (analysis only). Autonomous runs otherwise need a URL, host, IP or asset id.
              </Label>
            </div>
          )}

          {profiles.length > 0 && (
            <div className="space-y-2">
              <Label>Model chain</Label>
              <p className="text-xs text-muted-foreground">
                Optional. Tick LLM profiles in the order to use them; later ones take over when an
                earlier one is out of quota or failing. Leave empty for the organization default.
              </p>
              <div className="max-h-44 space-y-1 overflow-y-auto rounded-md border border-border/60 p-2">
                {orderedProfiles.map((p) => {
                  const pos = chain.indexOf(p.id);
                  return (
                    <div key={p.id} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        id={`chain-${p.id}`}
                        checked={pos >= 0}
                        onCheckedChange={(v) => toggleProfile(p.id, v === true)}
                      />
                      <label htmlFor={`chain-${p.id}`} className="flex-1 truncate">
                        {pos >= 0 && <span className="mr-1 text-xs text-muted-foreground">{pos + 1}.</span>}
                        {p.name} <span className="text-xs text-muted-foreground">· {p.model}</span>
                      </label>
                      {pos >= 0 && (
                        <>
                          <Button type="button" variant="ghost" size="icon" className="h-6 w-6"
                            disabled={pos === 0} onClick={() => moveProfile(p.id, -1)} aria-label="Move up">
                            <ArrowUp className="h-3 w-3" />
                          </Button>
                          <Button type="button" variant="ghost" size="icon" className="h-6 w-6"
                            disabled={pos === chain.length - 1} onClick={() => moveProfile(p.id, 1)} aria-label="Move down">
                            <ArrowDown className="h-3 w-3" />
                          </Button>
                        </>
                      )}
                    </div>
                  );
                })}
              </div>
              {chain.length > 1 && (
                <div className="flex items-center gap-2">
                  <Switch id="chain-rotate" checked={rotate} onCheckedChange={setRotate} />
                  <Label htmlFor="chain-rotate" className="text-xs font-normal">
                    Rotate: successive specialist runs start on the next model in the chain
                  </Label>
                </div>
              )}
              {chain.length > 1 && (
                <div className="flex items-center gap-2">
                  <Switch id="chain-round-robin" checked={roundRobin} onCheckedChange={setRoundRobin} />
                  <Label htmlFor="chain-round-robin" className="text-xs font-normal">
                    Round robin: spread calls over profiles of equal priority (least recently used first);
                    profiles whose context window cannot hold a request are skipped either way
                  </Label>
                </div>
              )}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            Cancel
          </Button>
          <Button onClick={launch} disabled={!canLaunch}>
            <Rocket className="mr-2 h-4 w-4" />
            Launch
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default LaunchAssessmentDialog;
