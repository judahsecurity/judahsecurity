"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { api, type SessionArtifact } from "@/lib/api";

type Kind = "har" | "apk" | "binary" | "proto";

const KINDS: { kind: Kind; label: string; accept: string; tool: string; hint: string }[] = [
  { kind: "har", label: "HAR", accept: ".har,application/json", tool: "import_har",
    hint: "recorded traffic to replay and mutate" },
  { kind: "apk", label: "Android APK", accept: ".apk,application/vnd.android.package-archive", tool: "analyze_apk_surface",
    hint: "manifest, deep links, endpoints and embedded keys" },
  { kind: "binary", label: "Binary", accept: "", tool: "analyze_binary_ghidra",
    hint: "native code review (needs the Ghidra runner)" },
  { kind: "proto", label: "gRPC descriptors", accept: ".pb,.protoset,.desc,.binpb,.proto,.zip",
    tool: "grpc_list_services",
    hint: "FileDescriptorSet (protoc --include_imports --descriptor_set_out=x.pb), .proto or a ZIP of .proto files, for gRPC services without reflection" },
];

const toolFor = (kind: SessionArtifact['kind']) => KINDS.find((k) => k.kind === kind)?.tool ?? "";

function size(bytes: number) {
  if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1)} MB`;
  if (bytes >= 1 << 10) return `${(bytes / (1 << 10)).toFixed(0)} KB`;
  return `${bytes} B`;
}

/**
 * Files the operator hands Prowl for offline analysis (HAR, APK, native
 * binary) or gRPC descriptors for services without reflection, plus an export of the run's recorded traffic as a HAR. The agent
 * only ever sees an artifact_id; files stay with this organization and
 * conversation.
 */
export function SessionArtifactsPanel({ sessionId }: { sessionId: string }) {
  const [items, setItems] = useState<SessionArtifact[]>([]);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const inputs = useRef<Partial<Record<Kind, HTMLInputElement | null>>>({});

  const errorText = (err: unknown) => {
    const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
    return typeof detail === "string" ? detail : "Request failed";
  };

  const refresh = useCallback(async () => {
    try {
      const data = await api.listSessionArtifacts(sessionId);
      setItems(data.artifacts ?? []);
    } catch {
      // Listing is best effort; uploads report their own errors.
    }
  }, [sessionId]);

  useEffect(() => { refresh(); }, [refresh]);

  const upload = async (kind: Kind, file: File) => {
    setBusy(true);
    setMessage("");
    try {
      const saved = await api.uploadSessionArtifact(sessionId, file, kind);
      setMessage(`Uploaded ${saved.filename}. Ask Prowl to run ${saved.agent_tool} on artifact ${saved.artifact_id}.`);
      await refresh();
    } catch (err) {
      setMessage(errorText(err));
    } finally {
      setBusy(false);
      const input = inputs.current[kind];
      if (input) input.value = "";
    }
  };

  const remove = async (artifact: SessionArtifact) => {
    setBusy(true);
    setMessage("");
    try {
      await api.deleteSessionArtifact(sessionId, artifact.artifact_id);
      await refresh();
    } catch (err) {
      setMessage(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const exportHar = async () => {
    setBusy(true);
    setMessage("");
    try {
      const blob = await api.exportSessionTrafficHar(sessionId);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `prowl-traffic-${sessionId.slice(0, 8)}.har`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status;
      setMessage(status === 409
        ? "No saved traffic to export: evidence is not persisted on this deployment (AEGIS_EVIDENCE_DIR)."
        : errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Files for Prowl</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">
          Give Prowl a HAR, an Android APK or a native binary to analyze offline, or gRPC descriptors
          (FileDescriptorSet or .proto files) for services without reflection. Only hosts inside
          this assessment&apos;s scope become test targets; the rest is reported as intel.
        </p>
        <div className="flex flex-wrap gap-2">
          {KINDS.map(({ kind, label, accept, hint }) => (
            <span key={kind}>
              <Button size="sm" variant="outline" disabled={busy} title={hint}
                      onClick={() => inputs.current[kind]?.click()}>
                Upload {label}
              </Button>
              <input ref={(el) => { inputs.current[kind] = el; }} type="file" className="hidden"
                     accept={accept || undefined}
                     onChange={(e) => { const f = e.target.files?.[0]; if (f) upload(kind, f); }} />
            </span>
          ))}
          <Button size="sm" variant="ghost" disabled={busy} onClick={exportHar}>
            Export traffic (HAR)
          </Button>
        </div>
        {items.length > 0 && (
          <ul className="space-y-1">
            {items.map((a) => (
              <li key={a.artifact_id} className="flex items-center gap-2 rounded border border-border p-1.5">
                <span className="rounded bg-muted px-1 font-mono uppercase">{a.kind}</span>
                <span className="min-w-0 flex-1 truncate" title={`sha256 ${a.sha256}`}>
                  {a.filename || a.artifact_id} · {size(a.size)}
                </span>
                <code className="hidden truncate text-muted-foreground sm:inline" title={toolFor(a.kind)}>
                  {a.artifact_id}
                </code>
                <Button size="sm" variant="ghost" disabled={busy} onClick={() => remove(a)}>
                  Delete
                </Button>
              </li>
            ))}
          </ul>
        )}
        {message && <p role="status">{message}</p>}
      </CardContent>
    </Card>
  );
}
