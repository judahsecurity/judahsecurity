'use client';

import { useRef, useState } from 'react';
import { FileJson, Loader2, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { api, getApiErrorMessage, type BbotImportResult } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n, type MessageKey } from '@/i18n';

const COUNTS: [keyof BbotImportResult, MessageKey][] = [
  ['assets_created', 'bbotImportButton.hostsCreated'],
  ['assets_updated', 'bbotImportButton.hostsMerged'],
  ['ports_created', 'bbotImportButton.portsCreated'],
  ['urls_created', 'bbotImportButton.urlsCreated'],
  ['technologies_linked', 'bbotImportButton.technologiesLinked'],
  ['findings_created', 'bbotImportButton.findingsCreated'],
  ['findings_duplicate', 'bbotImportButton.findingsAlreadyKnown'],
];

/**
 * Import a bbot output.json (NDJSON events). Shows a dry-run summary first;
 * only in-scope events (bbot scope_distance 0 and the org's scope rules) are
 * written. Imported text is rendered as plain text.
 */
export function BbotImportButton({ organizationId, onImported }: { organizationId?: number; onImported: () => void }) {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<BbotImportResult | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (selected: File, dryRun: boolean) => {
    setBusy(true);
    try {
      const data = await api.importBbot(selected, { dryRun, organizationId });
      setResult(data);
      if (!dryRun) {
        toast({ title: tl('bbotImportButton.bbotOutputImported'), description: tl('bbotImportButton.eventsImportedOutOfScope', { imported: data.imported, out_of_scope_count: data.out_of_scope_count }) });
        onImported();
      }
    } catch (error) {
      toast({ title: tl('bbotImportButton.bbotImportFailed'), description: getApiErrorMessage(error, tl('errors.importFailed')), variant: 'destructive' });
      if (dryRun) setFile(null);
    } finally {
      setBusy(false);
    }
  };

  const close = () => { setFile(null); setResult(null); };

  return (
    <>
      <Button variant="outline" size="sm" onClick={() => fileRef.current?.click()} disabled={busy}>
        <Upload className="h-4 w-4 mr-1" /> {tl('common.importBbot')}
      </Button>
      <input
        ref={fileRef}
        type="file"
        accept=".json,.ndjson,.jsonl,application/json"
        className="hidden"
        onChange={(e) => {
          const selected = e.target.files?.[0];
          e.target.value = '';
          if (selected) {
            setFile(selected);
            setResult(null);
            run(selected, true);
          }
        }}
      />
      <Dialog open={!!file} onOpenChange={(open) => { if (!open) close(); }}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><FileJson className="h-5 w-5" /> {tl('assetInventoryToolbar.import', { name: file?.name })}</DialogTitle>
            <DialogDescription>
              {tl('bbotImportButton.bbotDnsNameIpAddress')}
            </DialogDescription>
          </DialogHeader>
          {busy && !result && (
            <div className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> {tl('common.readingFile')}</div>
          )}
          {result && (
            <div className="space-y-3 text-sm">
              <div className="flex flex-wrap gap-2">
                <Badge variant="secondary">{tl('bbotImportButton.events', { events_total: result.events_total })}</Badge>
                <Badge variant="secondary">{result.imported} {result.dry_run ? tl('common.wouldImport') : tl('common.imported')}</Badge>
                <Badge variant={result.out_of_scope_count ? 'destructive' : 'outline'}>{tl('bbotImportButton.outOfScope', { out_of_scope_count: result.out_of_scope_count })}</Badge>
                {result.invalid_lines > 0 && <Badge variant="outline">{tl('bbotImportButton.unreadable', { invalid_lines: result.invalid_lines })}</Badge>}
                {result.truncated && <Badge variant="destructive">{tl('bbotImportButton.truncatedAtTheEventLimit')}</Badge>}
              </div>
              <div className="grid grid-cols-2 gap-x-6 gap-y-1">
                {COUNTS.map(([key, label]) => (
                  <div key={key} className="flex justify-between"><span className="text-muted-foreground">{tl(label)}</span><span>{String(result[key] ?? 0)}</span></div>
                ))}
              </div>
              {Object.keys(result.unsupported).length > 0 && (
                <p className="text-xs text-muted-foreground">
                  {tl('bbotImportButton.skippedEventTypes', { value: Object.entries(result.unsupported).map(([t, n]) => `${t} (${n})`).join(', ') })}
                </p>
              )}
              {result.out_of_scope.length > 0 && (
                <div className="max-h-48 overflow-auto rounded border border-border p-2 font-mono text-xs">
                  {result.out_of_scope.map((row, i) => (
                    <div key={i} className="flex gap-2">
                      <span className="text-muted-foreground w-28 shrink-0">{row.type}</span>
                      <span className="truncate">{row.host}</span>
                      <span className="ml-auto text-muted-foreground shrink-0">{row.reason}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={close}>{result && !result.dry_run ? tl('common.close') : tl('common.cancel')}</Button>
            {result?.dry_run && (
              <Button onClick={() => file && run(file, false)} disabled={busy || result.imported === 0}>
                {busy && <Loader2 className="h-4 w-4 mr-1 animate-spin" />} {tl('bbotImportButton.importEvents', { imported: result.imported })}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
