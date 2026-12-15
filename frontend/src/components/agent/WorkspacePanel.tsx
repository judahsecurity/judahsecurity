'use client';

import { useCallback, useEffect, useState } from 'react';
import { Download, FilePlus, FileText, Loader2, Pencil, RefreshCw, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import {
  api, getApiErrorMessage, type WorkspaceEntry, type WorkspaceListing, type WorkspacePreview,
} from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n, tr } from '@/i18n';

const SECTION_LABEL: Record<string, string> = {
  get uploads() { return tr('common.uploads'); }, get artifacts() { return tr('workspacePanel.savedByTheAgent'); }, get scripts() { return tr('common.scriptsRun'); }, get sandbox() { return tr('workspacePanel.sandboxTaskFiles'); },
};

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

// f7: sections a person may write (sandbox/ and scripts/ stay machine-written).
const WRITABLE = new Set(['uploads', 'artifacts']);

/** Files of one session's workspace: uploads, scripts, sandbox files, artifacts (P28). */
export function WorkspacePanel({ sessionId, refreshKey }: { sessionId: string; refreshKey?: string }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [editor, setEditor] = useState<{ path: string; text: string; isNew: boolean } | null>(null);
  const [saving, setSaving] = useState(false);
  const [listing, setListing] = useState<WorkspaceListing | null>(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<WorkspacePreview | null>(null);
  const [opening, setOpening] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setListing(await api.getWorkspace(sessionId));
    } catch (error) {
      toast({ title: t('workspacePanel.couldNotLoadWorkspace'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  }, [sessionId, toast, t]);

  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => { setSelected(null); }, [sessionId]);

  const open = async (file: WorkspaceEntry) => {
    setOpening(file.path);
    try {
      setSelected(await api.previewWorkspaceFile(sessionId, file.path));
    } catch (error) {
      toast({ title: t('workspacePanel.couldNotOpenFile'), description: getApiErrorMessage(error), variant: 'destructive' });
    } finally {
      setOpening(null);
    }
  };

  const download = async (path: string) => {
    try {
      const blob = await api.downloadWorkspaceFile(sessionId, path);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = path.split('/').pop() || 'file';
      a.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      toast({ title: t('common.downloadFailed'), description: getApiErrorMessage(error), variant: 'destructive' });
    }
  };

  const remove = async (path: string) => {
    if (!window.confirm(t('workspacePanel.delete', { path }))) return;
    try {
      await api.deleteWorkspaceFile(sessionId, path);
      if (selected?.path === path) setSelected(null);
      load();
    } catch (error) {
      toast({ title: t('workspacePanel.couldNotDelete'), description: getApiErrorMessage(error, t('errors.analystAccessRequired')), variant: 'destructive' });
    }
  };

  const save = async () => {
    if (!editor) return;
    setSaving(true);
    try {
      const out = await api.writeWorkspaceFile(sessionId, editor.path.trim(), editor.text,
        { overwrite: !editor.isNew });
      toast({ title: t('workspace.saved'), description: t('workspace.savedDetail', { path: out.path, size: out.size }) });
      setEditor(null);
      await load();
      setSelected(await api.previewWorkspaceFile(sessionId, out.path));
    } catch (error) {
      toast({ title: t('workspace.saveFailed'), description: getApiErrorMessage(error, t('workspace.analystRequired')), variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const groups = (listing?.files || []).reduce<Record<string, WorkspaceEntry[]>>((acc, file) => {
    (acc[file.section] = acc[file.section] || []).push(file);
    return acc;
  }, {});

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-xs text-muted-foreground">
          {listing ? t('workspacePanel.fileSOf', { filesCount: listing.files.length, total_bytes: formatBytes(listing.total_bytes), max_session_bytes: formatBytes(listing.max_session_bytes) }) : t('common.loading')}
          {listing?.truncated && ' ' + t('common.listTruncated')}
        </p>
        <div className="flex items-center gap-1">
          <Button size="sm" variant="ghost" title={t('workspace.newFile')}
            onClick={() => setEditor({ path: 'artifacts/notes.md', text: '', isNew: true })}>
            <FilePlus className="h-4 w-4" />
          </Button>
          <Button size="sm" variant="ghost" onClick={load} disabled={loading} title={t('common.refresh')}>
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
          </Button>
        </div>
      </div>
      {editor && (
        <div className="space-y-2 rounded border p-2">
          <Input className="h-8 font-mono text-xs" value={editor.path} disabled={!editor.isNew}
            onChange={(e) => setEditor({ ...editor, path: e.target.value })} aria-label={t('workspace.path')} />
          <Textarea className="min-h-[160px] font-mono text-xs" value={editor.text}
            onChange={(e) => setEditor({ ...editor, text: e.target.value })} aria-label={t('workspace.content')} />
          <p className="text-[11px] text-muted-foreground">{t('workspace.writeHint')}</p>
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setEditor(null)} disabled={saving}>{t('workspace.cancel')}</Button>
            <Button size="sm" onClick={save} disabled={saving || !editor.path.trim()}>
              {saving && <Loader2 className="mr-1 h-3 w-3 animate-spin" />}{t('workspace.save')}
            </Button>
          </div>
        </div>
      )}
      {listing && listing.files.length === 0 && (
        <p className="text-sm text-muted-foreground">
          {t('workspacePanel.nothingHereYetUploadsScripts')}
        </p>
      )}
      {['uploads', 'artifacts', 'scripts', 'sandbox'].filter((s) => groups[s]?.length).map((section) => (
        <div key={section} className="space-y-1">
          <p className="text-xs font-medium">{SECTION_LABEL[section]}</p>
          {groups[section].map((file) => (
            <div key={file.path} className={`flex items-center gap-2 rounded px-2 py-1 text-xs hover:bg-muted ${selected?.path === file.path ? 'bg-muted' : ''}`}>
              <button type="button" className="flex min-w-0 flex-1 items-center gap-2 text-left" onClick={() => open(file)}>
                {opening === file.path ? <Loader2 className="h-3 w-3 animate-spin" /> : <FileText className="h-3 w-3 shrink-0" />}
                <span className="truncate font-mono" title={file.path}>{file.section === 'uploads' ? file.path : file.path.split('/').slice(1).join('/')}</span>
              </button>
              <span className="text-muted-foreground whitespace-nowrap">{formatBytes(file.size)}</span>
              <Button size="sm" variant="ghost" className="h-6 w-6 p-0" onClick={() => download(file.path)} title={t('common.download')}><Download className="h-3 w-3" /></Button>
              <Button size="sm" variant="ghost" className="h-6 w-6 p-0" onClick={() => remove(file.path)} title={t('common.delete')}><Trash2 className="h-3 w-3" /></Button>
            </div>
          ))}
        </div>
      ))}
      {selected && (
        <div className="space-y-1 border-t pt-2">
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs truncate">{selected.path}</span>
            <Badge variant="outline">{selected.preview}</Badge>
            {selected.truncated && <Badge variant="secondary">{t('common.previewTruncated')}</Badge>}
            {!selected.binary && selected.text !== null && !selected.truncated
              && WRITABLE.has(selected.path.includes('/') ? selected.path.split('/')[0] : 'uploads') && (
              <Button size="sm" variant="ghost" className="ml-auto h-6 px-2 text-xs"
                onClick={() => setEditor({ path: selected.path, text: selected.text ?? '', isNew: false })}>
                <Pencil className="mr-1 h-3 w-3" />{t('workspace.edit')}
              </Button>
            )}
          </div>
          {selected.binary || selected.text === null ? (
            <p className="text-xs text-muted-foreground">{t('workspacePanel.binaryFileDownloadItTo', { size: formatBytes(selected.size) })}</p>
          ) : (
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">
              {selected.preview === 'json' ? prettyJson(selected.text) : selected.text}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
