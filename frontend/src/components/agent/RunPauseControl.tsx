"use client";

import { useState } from "react";
import { Loader2, Pause, Play } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { useT } from "@/i18n";
import { api, AgentRunPauseView } from "@/lib/api";

function errorText(err: unknown, fallback: string): string {
  const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === "string" ? detail : fallback;
}

/**
 * f4b: pause / resume a run. Pause holds the commander and its specialists at
 * their next step (nothing is lost, the deadline clock stops); resume
 * continues the same run, or rebuilds it from its checkpoint when the process
 * that held it has ended.
 */
export function RunPauseControl({ sessionId, runActive, readOnly, pause, onChange }: {
  sessionId: string;
  runActive: boolean;
  readOnly: boolean;
  pause?: AgentRunPauseView;
  onChange: () => void;
}) {
  const t = useT();
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const state = pause?.state ?? "none";
  const paused = state === "paused" || state === "pausing";

  const act = async (resume: boolean) => {
    setBusy(true);
    try {
      if (resume) {
        const out = await api.resumeAgentRun(sessionId);
        toast({
          title: t("runPause.resumedTitle"),
          description: out.resume_mode === "rebuilt" ? t("runPause.resumedRebuilt") : t("runPause.resumedLive"),
        });
      } else {
        await api.pauseAgentRun(sessionId);
        toast({ title: t("runPause.pausedTitle"), description: t("runPause.pausedHint") });
      }
      onChange();
    } catch (err) {
      toast({ title: t("runPause.failed"), description: errorText(err, t("runPause.failed")), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <span className="flex items-center gap-1">
      {state === "paused" && (
        <Badge className="h-5 bg-sky-600 text-[10px]" title={pause?.paused_by ? t("runPause.pausedBy", { name: pause.paused_by }) : undefined}>
          {t("runPause.badgePaused")}
        </Badge>
      )}
      {state === "pausing" && <Badge variant="outline" className="h-5 text-[10px]">{t("runPause.badgePausing")}</Badge>}
      {!readOnly && (paused || runActive) && (
        <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" disabled={busy}
          onClick={() => act(paused)} aria-label={paused ? t("runPause.resume") : t("runPause.pause")}>
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" />
            : paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
          <span className="ml-1">{paused ? t("runPause.resume") : t("runPause.pause")}</span>
        </Button>
      )}
    </span>
  );
}
