'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { Bookmark, Download, FileSpreadsheet, Loader2, Pencil, Trash2, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { api, getApiErrorMessage, type AssetImportResult, type SavedListView } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { useI18n } from '@/i18n';

export type AssetViewFilters = { search?: string; asset_type?: string; status?: string; organization?: string; dsl?: string };

function download(data: BlobPart, filename: string, type: string) {
  const url = window.URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  document.body.removeChild(a);
}

export function AssetInventoryToolbar({
  organizationId, filters, onApplyView, onImported,
}: {
  organizationId?: number;
  filters: AssetViewFilters;
  onApplyView: (filters: AssetViewFilters) => void;
  onImported: () => void;
}) {
  const { t } = useI18n();
  const { toast } = useToast();
  const fileRef = useRef<HTMLInputElement>(null);
  const [views, setViews] = useState<SavedListView[]>([]);
  const [saveOpen, setSaveOpen] = useState(false);
  const [viewName, setViewName] = useState('');
  const [viewShared, setViewShared] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<'skip' | 'update'>('skip');
  const [preview, setPreview] = useState<AssetImportResult | null>(null);
  const [busy, setBusy] = useState(false);

  const loadViews = useCallback(() => {
    api.getSavedViews('assets').then(setViews).catch(() => setViews([]));
  }, []);
  useEffect(() => { loadViews(); }, [loadViews]);

  const exportAs = async (format: 'csv' | 'xlsx') => {
    try {
      const data = await api.exportAssetInventory({
        format,
        organization_id: organizationId,
        asset_type: filters.asset_type,
        search: filters.search,
        dsl: filters.dsl,
      });
      download(data, `assets.${format}`, format === 'csv' ? 'text/csv'
        : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    } catch (error) {
      toast({ title: t('common.exportFailed'), description: getApiErrorMessage(error, t('errors.exportFailed')), variant: 'destructive' });
    }
  };

  const runImport = async (dryRun: boolean) => {
    if (!file) return;
    setBusy(true);
    try {
      const result = await api.importAssetInventory(file, { organization_id: organizationId, mode, dry_run: dryRun });
      if (dryRun) {
        setPreview(result);
      } else {
        toast({ title: t('common.importComplete2'), description: t('assetInventoryToolbar.createdUpdatedSkippedInvalid', { created: result.created, updated: result.updated, skipped: result.skipped, invalid: result.invalid }) });
        setFile(null);
        setPreview(null);
        onImported();
      }
    } catch (error) {
      toast({ title: t('common.importFailed'), description: getApiErrorMessage(error, t('errors.importFailed')), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const saveView = async () => {
    try {
      await api.createSavedView({ page: 'assets', name: viewName.trim(), filters, shared: viewShared });
      setSaveOpen(false);
      setViewName('');
      loadViews();
    } catch (error) {
      toast({ title: t('assetInventoryToolbar.couldNotSaveView'), description: getApiErrorMessage(error, t('errors.saveFailed')), variant: 'destructive' });
    }
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size="sm"><Bookmark className="h-4 w-4 mr-1" /> {t('common.views')}</Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-64">
          {!views.length && <DropdownMenuItem disabled>{t('assetInventoryToolbar.noSavedViews')}</DropdownMenuItem>}
          {views.map((view) => (
            <DropdownMenuItem key={view.id} className="flex justify-between"
                              onSelect={() => onApplyView(view.filters as AssetViewFilters)}>
              <span className="truncate">{view.name}{view.shared ? ' ' + t('common.shared') : ''}</span>
              {view.mine && (
                <Trash2 className="h-3.5 w-3.5 text-muted-foreground" aria-label={t('assetInventoryToolbar.delete', { name: view.name })}
                        onClick={async (e) => { e.stopPropagation(); await api.deleteSavedView(view.id); loadViews(); }} />
              )}
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => setSaveOpen(true)}>{t('assetInventoryToolbar.saveCurrentFilters')}</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size="sm"><Download className="h-4 w-4 mr-1" /> {t('common.export')}</Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem onSelect={() => exportAs('csv')}>CSV</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => exportAs('xlsx')}>{t('common.excelXlsx')}</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Button variant="outline" size="sm" onClick={() => fileRef.current?.click()}>
        <Upload className="h-4 w-4 mr-1" /> {t('common.import')}
      </Button>
      <input ref={fileRef} type="file" accept=".csv,.xlsx" className="hidden"
             onChange={(e) => { const f = e.target.files?.[0] || null; setFile(f); setPreview(null); e.target.value = ''; }} />

      <Dialog open={saveOpen} onOpenChange={setSaveOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('common.saveView')}</DialogTitle>
            <DialogDescription>{t('assetInventoryToolbar.savesTheCurrentSearchAnd')}</DialogDescription>
          </DialogHeader>
          <Label htmlFor="view-name">{t('common.name')}</Label>
          <Input id="view-name" value={viewName} maxLength={80} onChange={(e) => setViewName(e.target.value)} />
          <label className="flex items-center gap-2 text-sm"><Switch checked={viewShared} onCheckedChange={setViewShared} /> {t('assetInventoryToolbar.shareWithMyOrganization')}</label>
          <DialogFooter><Button onClick={saveView} disabled={!viewName.trim()}>{t('common.save')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!file} onOpenChange={(open) => { if (!open) { setFile(null); setPreview(null); } }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2"><FileSpreadsheet className="h-5 w-5" /> {t('assetInventoryToolbar.import', { name: file?.name })}</DialogTitle>
            <DialogDescription>
              {t('common.needsA')} <code>value</code> {t('common.column')} <code>asset_type</code>{t('assetInventoryToolbar.nameDescriptionTagsSeparatedCriticality')}
              <a className="underline" href="#" onClick={async (e) => { e.preventDefault(); download(await api.getAssetImportTemplate(), 'asset_import_template.csv', 'text/csv'); }}>{t('common.downloadTemplate')}</a>
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label>{t('common.existingAssets')}</Label>
            <Select value={mode} onValueChange={(v) => { setMode(v as 'skip' | 'update'); setPreview(null); }}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="skip">{t('assetInventoryToolbar.leaveUnchangedOnlyAddNew')}</SelectItem>
                <SelectItem value="update">{t('assetInventoryToolbar.updateNameDescriptionTagsCriticality')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {preview && (
            <div className="text-sm space-y-1">
              <p>{t('assetInventoryToolbar.previewNewUpdatedSkippedInvalid', { created: preview.created, updated: preview.updated, skipped: preview.skipped, invalid: preview.invalid })}</p>
              {preview.errors.slice(0, 8).map((err) => (
                <p key={err.line} className="text-xs text-red-500">{t('assetInventoryToolbar.line', { line: err.line, error: err.error })}</p>
              ))}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => runImport(true)} disabled={busy}>{t('common.preview')}</Button>
            <Button onClick={() => runImport(false)} disabled={busy || !preview}>
              {busy && <Loader2 className="h-4 w-4 mr-2 animate-spin" />} {t('common.import')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function BulkEditButton({ assetIds, organizationId, onDone }: {
  assetIds: number[]; organizationId?: number; onDone: () => void;
}) {
  const { t: tl } = useI18n();
  const { toast } = useToast();
  const [open, setOpen] = useState(false);
  const [criticality, setCriticality] = useState('unchanged');
  const [addTags, setAddTags] = useState('');
  const [removeTags, setRemoveTags] = useState('');
  const [busy, setBusy] = useState(false);

  const apply = async () => {
    setBusy(true);
    try {
      const split = (text: string) => text.split(/[,;]/).map((t) => t.trim()).filter(Boolean);
      const result = await api.bulkUpdateAssets({
        organization_id: organizationId,
        asset_ids: assetIds,
        changes: {
          ...(criticality !== 'unchanged' ? { criticality } : {}),
          add_tags: split(addTags),
          remove_tags: split(removeTags),
        },
      });
      toast({ title: tl('common.assetsUpdated'), description: tl('assetInventoryToolbar.assetSChanged', { updated: result.updated }) });
      setOpen(false);
      onDone();
    } catch (error) {
      toast({ title: tl('common.updateFailed'), description: getApiErrorMessage(error, tl('errors.bulkUpdateFailed')), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}><Pencil className="h-4 w-4 mr-1" /> {tl('common.editFields')}</Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{tl('assetInventoryToolbar.editAssetS', { assetIdsCount: assetIds.length })}</DialogTitle>
            <DialogDescription>{tl('assetInventoryToolbar.onlyTheFieldsYouChange')}</DialogDescription>
          </DialogHeader>
          <Label>{tl('common.criticality')}</Label>
          <Select value={criticality} onValueChange={setCriticality}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              {['unchanged', 'low', 'medium', 'high', 'critical'].map((c) => <SelectItem key={c} value={c}>{c}</SelectItem>)}
            </SelectContent>
          </Select>
          <Label htmlFor="add-tags">{tl('common.addTags')}</Label>
          <Input id="add-tags" value={addTags} onChange={(e) => setAddTags(e.target.value)} placeholder={tl('common.prodCustomerFacing')} />
          <Label htmlFor="remove-tags">{tl('common.removeTags')}</Label>
          <Input id="remove-tags" value={removeTags} onChange={(e) => setRemoveTags(e.target.value)} />
          <DialogFooter>
            <Button onClick={apply} disabled={busy || (criticality === 'unchanged' && !addTags.trim() && !removeTags.trim())}>
              {busy && <Loader2 className="h-4 w-4 mr-2 animate-spin" />} {tl('common.apply')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
