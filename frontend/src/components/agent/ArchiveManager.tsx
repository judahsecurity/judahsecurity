'use client';

/**
 * Archive list with legal hold, delete (single and batch), archive-by-id and
 * the retention setting (f4a). Admin actions; the server enforces the role.
 */

import { useState } from 'react';
import { Lock, Trash2, Unlock } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';
import { useT } from '@/i18n';
import { api, getApiErrorMessage, type RunArchive, type RunArchiveSchedule } from '@/lib/api';

export function ArchiveManager({
  archives,
  schedule,
  onChanged,
  onScheduleChange,
}: {
  archives: RunArchive[];
  schedule: RunArchiveSchedule | null;
  onChanged: () => void;
  onScheduleChange: (patch: Partial<RunArchiveSchedule>) => void;
}) {
  const t = useT();
  const { toast } = useToast();
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [ids, setIds] = useState('');
  const [busy, setBusy] = useState(false);

  const fail = (err: unknown) =>
    toast({ title: t('runArchives.actionFailed'), description: getApiErrorMessage(err), variant: 'destructive' });

  const toggle = (id: number) => setSelected((prev) => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  const remove = async (archiveIds: number[]) => {
    if (!archiveIds.length || !window.confirm(t('runArchives.confirmDelete', { count: archiveIds.length }))) return;
    setBusy(true);
    try {
      const res = await api.batchDeleteRunArchives(archiveIds);
      toast({
        title: t('runArchives.deleted', { count: res.deleted.length }),
        description: res.refused.length ? t('runArchives.refused', { count: res.refused.length }) : undefined,
      });
      setSelected(new Set());
      onChanged();
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const hold = async (archive: RunArchive) => {
    try {
      await api.setRunArchiveHold(archive.id, !archive.hold);
      onChanged();
    } catch (err) {
      fail(err);
    }
  };

  const archiveByIds = async () => {
    const sessionIds = ids.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    if (!sessionIds.length) return;
    setBusy(true);
    try {
      const res = await api.batchArchiveRuns({ session_ids: sessionIds });
      toast({
        title: t('runArchives.archivedCount', { count: res.archived.length }),
        description: [...res.skipped.map((s) => `${s.session_id.slice(0, 8)}: ${s.reason}`),
          ...res.failed.map((f) => `${f.session_id.slice(0, 8)}: ${f.error}`)].slice(0, 4).join('; ') || undefined,
      });
      setIds('');
      onChanged();
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      {schedule && (
        <div className="flex flex-wrap items-end gap-2">
          <div className="space-y-1">
            <Label htmlFor="archive-retention" className="text-xs">{t('runArchives.retention')}</Label>
            <Input id="archive-retention" className="h-8 w-24" type="number" min={0}
              defaultValue={schedule.retention_days ?? 0}
              onBlur={(e) => Number(e.target.value) !== (schedule.retention_days ?? 0)
                && onScheduleChange({ retention_days: Number(e.target.value) })} />
          </div>
          <p className="pb-1 text-xs text-muted-foreground">{t('runArchives.retentionHint')}</p>
        </div>
      )}
      <div className="flex flex-wrap items-end gap-2">
        <div className="flex-1 space-y-1">
          <Label htmlFor="archive-ids" className="text-xs">{t('runArchives.byIds')}</Label>
          <Textarea id="archive-ids" rows={2} className="text-xs" placeholder={t('runArchives.byIdsPlaceholder')}
            value={ids} onChange={(e) => setIds(e.target.value)} />
        </div>
        <Button size="sm" disabled={busy || !ids.trim()} onClick={archiveByIds}>{t('runArchives.archiveIds')}</Button>
      </div>
      {selected.size > 0 && (
        <Button size="sm" variant="destructive" disabled={busy} onClick={() => remove(Array.from(selected))}>
          <Trash2 className="h-4 w-4 mr-1" /> {t('runArchives.deleteSelected', { count: selected.size })}
        </Button>
      )}
      <div className="max-h-64 space-y-1 overflow-y-auto">
        {archives.length === 0 && <p className="text-sm text-muted-foreground">{t('runArchives.empty')}</p>}
        {archives.map((a) => (
          <div key={a.id} className="flex items-center gap-2 text-xs">
            <Checkbox checked={selected.has(a.id)} disabled={a.hold} onCheckedChange={() => toggle(a.id)} />
            <Badge variant={a.status === 'verified' ? 'secondary' : 'destructive'}>{a.status}</Badge>
            {a.signed && <Badge variant="outline">{t('runArchives.signed')}</Badge>}
            {a.hold && <Badge variant="outline">{t('runArchives.held')}</Badge>}
            <span className="truncate flex-1">
              {t('runArchives.summary', { id: a.session_id.slice(0, 8), files: a.files, kb: (a.size_bytes / 1024).toFixed(0) })}{a.trimmed ? ' ' + t('runArchives.trimmed') : ''}
            </span>
            <span className="font-mono text-muted-foreground">{a.sha256.slice(0, 12)}</span>
            <Button variant="ghost" size="sm" className="h-6 px-2" onClick={() => hold(a)}
              title={a.hold ? t('runArchives.release') : t('runArchives.hold')}>
              {a.hold ? <Unlock className="h-3 w-3" /> : <Lock className="h-3 w-3" />}
            </Button>
            <Button variant="ghost" size="sm" className="h-6 px-2" disabled={busy || a.hold}
              title={t('runArchives.delete')} onClick={() => remove([a.id])}>
              <Trash2 className="h-3 w-3" />
            </Button>
          </div>
        ))}
      </div>
    </div>
  );
}
