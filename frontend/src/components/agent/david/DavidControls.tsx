'use client';

import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { api, getApiErrorMessage } from '@/lib/api';
import { type DavidGraphNode, type DavidGraphResponse, nodeTitle } from './davidGraph';
import { DavidLiveBrowser } from './DavidLiveBrowser';

const LIVE = new Set(['open', 'running', 'paused']);
const TERMINAL = new Set(['done', 'blocked', 'exhausted', 'stopped']);

interface ControlReply {
  ok: boolean;
  message: string;
  resume_required?: boolean;
}

/**
 * Operator controls for a David run: answer a paused worker's question, steer,
 * kill or rerun an intent, deepen or retest a finding, and pause, resume,
 * cancel or extend the run. Every action edits the run's graph; the engine
 * picks it up at its next step.
 */
export function DavidControls({
  sessionId,
  graph,
  selected,
  onChanged,
  onResume,
}: {
  sessionId: string;
  graph: DavidGraphResponse;
  selected: DavidGraphNode | null;
  onChanged: () => void;
  onResume?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; error?: boolean; resume?: boolean } | null>(null);
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [text, setText] = useState('');
  const [runText, setRunText] = useState('');
  const [showBrowser, setShowBrowser] = useState(false);

  const status = graph.run?.status || '';
  const questions = graph.nodes.filter((n) => n.kind === 'intent' && n.state === 'paused'
    && (n.payload as Record<string, unknown> | undefined)?.paused_by !== 'operator');
  const blockedCount = graph.nodes.filter((n) => n.kind === 'intent' && n.state === 'blocked').length;
  const awaiting = graph.nodes.filter((n) => n.kind === 'intent'
    && Boolean((n.payload as Record<string, unknown> | undefined)?.awaiting_approval));
  // Hosts added to scope during the run (planner discoveries or the operator),
  // minus any the operator removed since.
  const scopeEvents = graph.nodes.filter((n) => n.kind === 'hint'
    && ['scope_added', 'scope_removed'].includes(String((n.payload as Record<string, unknown> | undefined)?.action)));
  const addedHosts = new Map<string, string>();
  for (const n of scopeEvents) {
    const p = (n.payload || {}) as Record<string, unknown>;
    const host = String(p.target_id || '');
    if (p.action === 'scope_added') addedHosts.set(host, String(n.origin || ''));
    else addedHosts.delete(host);
  }

  const act = async (fn: () => Promise<ControlReply>) => {
    setBusy(true);
    try {
      const res = await fn();
      setNote({ text: res.message, resume: Boolean(res.resume_required) });
      setText('');
      onChanged();
    } catch (err) {
      setNote({ text: getApiErrorMessage(err, 'That control is not available right now.'), error: true });
    } finally {
      setBusy(false);
    }
  };

  const payload = (selected?.payload || {}) as Record<string, unknown>;
  const retest = payload.retest as { verdict?: string } | undefined;

  return (
    <div className="space-y-2 rounded-md border p-2 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-medium">Run controls</span>
        <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]"
          onClick={() => setShowBrowser((v) => !v)}>{showBrowser ? 'Hide browser' : 'Live browser'}</Button>
        {status === 'running' ? (
          <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
            onClick={() => act(() => api.controlDavidRun(sessionId, 'pause'))}>Pause</Button>
        ) : null}
        {status && !['running', 'stopped', 'error'].includes(status) ? (
          <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
            onClick={() => act(() => api.controlDavidRun(sessionId, 'resume'))}>Resume</Button>
        ) : null}
        {status && !['stopped', 'done', 'error'].includes(status) ? (
          <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
            onClick={() => act(() => api.controlDavidRun(sessionId, 'cancel'))}>Cancel</Button>
        ) : null}
        {status === 'running' || (status === 'needs_attention' && graph.run?.reason === 'time limit reached') ? (
          <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
            onClick={() => act(async () => {
              const r = await api.extendDavidRun(sessionId, 1800);
              return { ok: true, message: 'Time limit extended by 30 minutes.', resume_required: r.resume_required };
            })}>+30 min</Button>
        ) : null}
        {blockedCount > 0 && status !== 'error' ? (
          <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
            onClick={() => act(() => api.controlDavidRun(sessionId, 'rerun-blocked'))}>
            Rerun blocked ({blockedCount})
          </Button>
        ) : null}
      </div>

      {status && !['stopped', 'error'].includes(status) ? (
        <div className="space-y-1">
          <Textarea rows={2} className="text-xs" value={runText}
            placeholder="A new goal, a rule to follow, or a hint for the planner"
            onChange={(e) => setRunText(e.target.value)} />
          <div className="flex flex-wrap gap-1.5">
            <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy || !runText.trim()}
              onClick={() => act(async () => { const r = await api.addDavidGoal(sessionId, runText); setRunText(''); return r; })}>
              Add goal
            </Button>
            <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy || !runText.trim()}
              onClick={() => act(async () => { const r = await api.addDavidConstraint(sessionId, runText); setRunText(''); return r; })}>
              Add rule
            </Button>
            <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy || !runText.trim()}
              onClick={() => act(async () => { const r = await api.addDavidHint(sessionId, runText); setRunText(''); return r; })}>
              Add hint
            </Button>
            <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]"
              disabled={busy || !/^https?:\/\//i.test(runText.trim())}
              title="Add an absolute http(s) URL you are authorized to test to this run's scope"
              onClick={() => act(async () => { const r = await api.addDavidScope(sessionId, runText.trim()); setRunText(''); return r; })}>
              Add host to scope
            </Button>
          </div>
        </div>
      ) : null}

      {addedHosts.size ? (
        <div className="space-y-1">
          <div className="text-[11px] text-muted-foreground">Hosts added to scope during this run</div>
          {[...addedHosts.entries()].map(([host, by]) => (
            <div key={`scope-${host}`} className="flex items-center justify-between gap-2 rounded border border-border/50 px-2 py-1">
              <span className="truncate">{host} <span className="text-muted-foreground">(by {by})</span></span>
              <Button size="sm" variant="ghost" className="h-5 px-1.5 text-[11px]" disabled={busy}
                onClick={() => act(() => api.removeDavidScope(sessionId, host))}>
                Remove
              </Button>
            </div>
          ))}
        </div>
      ) : null}

      {awaiting.map((n) => {
        const a = ((n.payload || {}) as Record<string, unknown>).awaiting_approval as { tool?: string } | undefined;
        return (
          <div key={`appr-${n.id}`} className="rounded border border-sky-500/40 bg-sky-500/10 p-2 text-sky-200">
            Waiting for your approval to run {String(a?.tool || 'a tool')} ({nodeTitle(n)}). Use the approval dialog.
          </div>
        );
      })}

      {showBrowser ? <DavidLiveBrowser sessionId={sessionId} onClose={() => setShowBrowser(false)} /> : null}

      {questions.map((q) => {
        const p = (q.payload || {}) as Record<string, unknown>;
        return (
          <div key={q.id} className="space-y-1 rounded border border-amber-500/40 bg-amber-500/10 p-2">
            <div className="text-amber-200">Worker question: {String(p.question || '')}</div>
            {p.browser_handoff ? (
              <div className="flex items-center gap-2 text-sky-200">
                <span>
                  {String(p.browser_handoff) === 'requested'
                    ? 'The worker needs you in its browser.'
                    : `The page shows a ${String(p.browser_handoff).replace(/_/g, ' ')}.`}
                  {' '}Take over the live browser, solve it, hand it back, then answer.
                </span>
                {!showBrowser ? (
                  <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]"
                    onClick={() => setShowBrowser(true)}>Open live browser</Button>
                ) : null}
              </div>
            ) : null}
            <Textarea rows={2} className="text-xs" value={answers[q.id] || ''} placeholder="Your answer"
              onChange={(e) => setAnswers((a) => ({ ...a, [q.id]: e.target.value }))} />
            <Button size="sm" className="h-6 px-2 text-[11px]" disabled={busy || !(answers[q.id] || '').trim()}
              onClick={() => act(() => api.controlDavidIntent(sessionId, q.id, 'answer', answers[q.id] || ''))}>
              Answer
            </Button>
          </div>
        );
      })}

      {selected ? (
        <div className="space-y-1 border-t pt-2">
          <div className="truncate"><span className="text-muted-foreground">{selected.kind}:</span> {nodeTitle(selected)}</div>
          {selected.kind === 'intent' && LIVE.has(selected.state) ? (
            <>
              <Textarea rows={2} className="text-xs" value={text} placeholder="Direction for this worker"
                onChange={(e) => setText(e.target.value)} />
              <div className="flex gap-1.5">
                <Button size="sm" className="h-6 px-2 text-[11px]" disabled={busy || !text.trim()}
                  onClick={() => act(() => api.controlDavidIntent(sessionId, selected.id, 'steer', text))}>Steer</Button>
                <Button size="sm" variant="destructive" className="h-6 px-2 text-[11px]" disabled={busy}
                  onClick={() => act(() => api.controlDavidIntent(sessionId, selected.id, 'kill', text))}>Kill</Button>
                {selected.state === 'paused' && payload.paused_by === 'operator' ? (
                  <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                    onClick={() => act(() => api.controlDavidIntent(sessionId, selected.id, 'resume'))}>Resume</Button>
                ) : selected.state !== 'paused' ? (
                  <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                    onClick={() => act(() => api.controlDavidIntent(sessionId, selected.id, 'pause', text))}>Pause</Button>
                ) : null}
              </div>
            </>
          ) : null}
          {selected.kind === 'intent' && TERMINAL.has(selected.state) ? (
            <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
              onClick={() => act(() => api.controlDavidIntent(sessionId, selected.id, 'rerun'))}>Rerun</Button>
          ) : null}
          {selected.kind === 'goal' && selected.state === 'open' ? (
            <>
              <Textarea rows={2} className="text-xs" value={text} placeholder="Reason, or the new wording"
                onChange={(e) => setText(e.target.value)} />
              <div className="flex gap-1.5">
                <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy || !text.trim()}
                  onClick={() => act(() => api.updateDavidGoal(sessionId, selected.id, 'edit', text))}>Reword</Button>
                <Button size="sm" variant="destructive" className="h-6 px-2 text-[11px]" disabled={busy || !text.trim()}
                  onClick={() => act(() => api.updateDavidGoal(sessionId, selected.id, 'abandon', text))}>Abandon</Button>
              </div>
            </>
          ) : null}
          {selected.kind === 'goal' && selected.state === 'abandoned' ? (
            <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
              onClick={() => act(() => api.updateDavidGoal(sessionId, selected.id, 'reopen'))}>Reopen</Button>
          ) : null}
          {selected.kind === 'finding' ? (
            <>
              {retest?.verdict ? (
                <div className="text-muted-foreground">
                  Last retest: {String(payload.retest_status || retest.verdict)}
                  {payload.status === 'fixed' ? ' (marked fixed)' : ''}
                </div>
              ) : null}
              <Textarea rows={2} className="text-xs" value={text} placeholder="Optional direction for deepening"
                onChange={(e) => setText(e.target.value)} />
              <div className="flex gap-1.5">
                <Button size="sm" className="h-6 px-2 text-[11px]" disabled={busy}
                  onClick={() => act(() => api.controlDavidFinding(sessionId, selected.id, 'deepen', text))}>Deepen</Button>
                <Button size="sm" variant="outline" className="h-6 px-2 text-[11px]" disabled={busy}
                  onClick={() => act(() => api.controlDavidFinding(sessionId, selected.id, 'retest'))}>Retest</Button>
              </div>
            </>
          ) : null}
        </div>
      ) : (
        <p className="text-muted-foreground">Select a goal, intent or finding in the graph for more controls.</p>
      )}

      {note ? (
        <div className={note.error ? 'text-red-400' : 'text-muted-foreground'}>
          {note.text}
          {note.resume ? (
            <>
              {' '}Send “continue” in the chat to resume the run.
              {onResume ? (
                <Button size="sm" variant="link" className="h-auto px-1 py-0 text-[11px]" onClick={onResume}>
                  Fill in “continue”
                </Button>
              ) : null}
            </>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export default DavidControls;
