'use client';

import { useEffect, useState } from 'react';
import { Camera, Expand, Loader2 } from 'lucide-react';
import { api, getApiErrorMessage } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { formatDate } from '@/lib/utils';
import { DetectionPanel, hasScannerDetection } from './DetectionPanel';
import { DemonstratedChain } from './DemonstratedChain';
import { captureUrl, FindingRecord, webUrl } from './finding-record';
import { useI18n } from '@/i18n';
import { formatEvidence, isJsonEvidence } from '@/lib/evidence-format.mjs';

interface Screenshot {
  id: number; url: string; status: string; page_title?: string;
  captured_at?: string; http_status?: number; error_message?: string;
}

export function FindingScreenshot({ finding, onCite }: { finding: FindingRecord; onCite?: (reference: string) => void }) {
  const { t } = useI18n();
  const [shots, setShots] = useState<Screenshot[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [target, setTarget] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [capturing, setCapturing] = useState(false);
  const [error, setError] = useState('');
  const [imageFailed, setImageFailed] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const shot = shots.find(item => item.id === selectedId);
  const sameEndpoint = Boolean(shot && target && webUrl(shot.url) === target);

  useEffect(() => {
    let active = true;
    setLoading(true); setError('');
    if (!finding.asset_id) { setLoading(false); return; }
    Promise.all([
      api.getAssetScreenshots(finding.asset_id),
      api.getAsset(finding.asset_id),
    ]).then(([history, asset]) => {
      if (!active) return;
      const url = captureUrl(finding, asset.live_url);
      const items: Screenshot[] = history.screenshots || [];
      const successful = items.filter(item => item.status === 'success');
      setShots(items); setTarget(url);
      setSelectedId(successful.find(item => url && webUrl(item.url) === url)?.id || successful[0]?.id || null);
    }).catch(cause => { if (active) setError(getApiErrorMessage(cause)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [finding, refresh]);

  useEffect(() => { setImageFailed(false); }, [selectedId]);

  const capture = async () => {
    if (!finding.asset_id || !target) return;
    setCapturing(true); setError('');
    try {
      const { data } = await api.post(`/screenshots/capture/asset/${finding.asset_id}`, undefined, { params: { url: target } });
      const result: Screenshot = data;
      setShots(previous => [result, ...previous]);
      if (result.status !== 'success') throw new Error(result.error_message || t('findingEvidence.captureNoImage'));
      setSelectedId(result.id);
    } catch (cause) { setError(getApiErrorMessage(cause, t('findingEvidence.couldNotCaptureEndpoint'))); }
    finally { setCapturing(false); }
  };

  return <section aria-label={t('common.screenshotEvidence')} className="space-y-3">
    <div className="flex items-center justify-between gap-2 flex-wrap">
      <h4 className="text-sm font-semibold flex items-center gap-2"><Camera className="h-4 w-4" />{t('common.pageScreenshot')}</h4>
      <Button size="sm" variant="outline" disabled={loading || capturing || !target} onClick={capture}>
        {capturing && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{capturing ? t('common.capturing') : shot ? t('common.captureAgain') : t('common.capturePage')}
      </Button>
    </div>
    {target && <p className="text-xs text-muted-foreground break-all">{t('findingEvidence.captureEndpoint', { target })}</p>}
    {!target && !loading && <p className="text-xs text-muted-foreground">{t('findingEvidence.noVerifiedHttpSEndpoint')}</p>}
    {loading && <p role="status" className="text-sm text-muted-foreground">{t('findingEvidence.loadingCaptureHistory')}</p>}
    {error && <div role="alert" className="text-sm text-destructive">{error} <Button variant="link" size="sm" onClick={() => setRefresh(n => n + 1)}>{t('common.reloadHistory')}</Button></div>}
    {shots.length > 0 && <label className="block text-xs text-muted-foreground">{t('common.captureHistory')}
      <select aria-label={t('common.selectCapture')} className="mt-1 w-full rounded-md border border-input bg-background p-2 text-sm" value={selectedId || ''} onChange={event => setSelectedId(Number(event.target.value))}>
        <option value="" disabled>{t('findingEvidence.selectACapture')}</option>{shots.map(item => <option key={item.id} value={item.id}>{formatDate(item.captured_at || '')} · {item.status} · {item.url}</option>)}
      </select>
    </label>}
    {shot?.status === 'success' && !imageFailed ? <div className="overflow-hidden rounded-lg border bg-muted/20">
      <button type="button" className="block w-full" aria-label={t('common.expandScreenshot')} onClick={() => setExpanded(true)}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={api.getScreenshotImageUrl(shot.id)} alt={shot.page_title || t('findingEvidence.captureOf', { url: shot.url })} onError={() => setImageFailed(true)} className="max-h-80 w-full object-contain" />
      </button>
      <div className="space-y-1 border-t p-3 text-xs text-muted-foreground">
        <p className="break-all">{t('findingEvidence.urlLabel', { url: shot.url })}</p><p>{t('findingEvidence.capturedLabel')} {shot.captured_at ? formatDate(shot.captured_at) : t('common.notRecorded')} {t('common.http')} {shot.http_status ?? t('common.unknown2')}</p>
        <p>{t('findingEvidence.loginStateNotRecorded')}</p><p>{sameEndpoint ? t('findingEvidence.matchesTheFindingEndpoint') : t('findingEvidence.assetContextNotVerifiedAgainst')}</p>
      </div>
    </div> : !loading && <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
      {imageFailed ? t('findingEvidence.theSavedImageCouldNot') : shot?.status && shot.status !== 'success' ? t('findingEvidence.captureStatus', { status: shot.status, message: shot.error_message || t('findingEvidence.noImageProduced') }) : t('findingEvidence.noSuccessfulScreenshotAttachedTo')}
    </div>}
    {shot?.status === 'success' && <div className="flex gap-2 flex-wrap">
      <Button size="sm" variant="outline" disabled={imageFailed} onClick={() => setExpanded(true)}><Expand className="mr-2 h-3.5 w-3.5" />{t('common.expand')}</Button>
      {onCite && <Button size="sm" variant="outline" onClick={() => onCite(`Screenshot #${shot.id}: ${shot.url}; captured ${shot.captured_at || 'unknown'}; login state not recorded${sameEndpoint ? '' : '; asset context only'}`)}>{t('common.citeScreenshot')}</Button>}
    </div>}
    <p className="text-xs text-muted-foreground">{t('findingEvidence.screenshotsDocumentAppearanceUseThe')}</p>
    <Dialog open={expanded} onOpenChange={setExpanded}><DialogContent className="max-w-6xl max-h-[90vh] overflow-auto"><DialogHeader><DialogTitle>{shot?.page_title || t('common.pageScreenshot')}</DialogTitle></DialogHeader>
      {shot && <>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={api.getScreenshotImageUrl(shot.id)} alt={shot.page_title || shot.url} className="w-full" />
        <p className="text-xs text-muted-foreground break-all">{shot.url} · {formatDate(shot.captured_at || '')}</p>
      </>}
    </DialogContent></Dialog>
  </section>;
}

export function FindingTechnicalEvidence({ finding, onCite }: { finding: FindingRecord; onCite?: (reference: string) => void }) {
  const { t } = useI18n();
  const hasEvidence = Boolean(hasScannerDetection(finding.detection) || finding.agent_detection?.chain?.length || finding.netbrain_exposure || finding.evidence || finding.proof_of_concept || finding.source_evidence?.length);
  return <div className="space-y-5">
    <div className="flex gap-2 justify-between items-start"><div><h4 className="text-sm font-semibold">{t('common.detectionEvidence')}</h4><p className="text-xs text-muted-foreground">{finding.detected_by || t('common.unknownSource2')} {t('findingEvidence.lastDetected', { value: formatDate(finding.last_detected || finding.created_at || '') })}</p></div>
      {onCite && hasEvidence && <Button size="sm" variant="outline" onClick={() => onCite(`Finding #${finding.id}: detection evidence from ${finding.detected_by || 'unknown source'}, last detected ${finding.last_detected || finding.created_at || 'unknown'}`)}>{t('common.citeEvidence')}</Button>}
    </div>
    {!hasEvidence && <p className="rounded-md border border-dashed p-4 text-sm text-muted-foreground">{t('findingEvidence.noTechnicalEvidenceIsAttached')}</p>}
    {finding.source_evidence?.map(item => <section key={item.id} className="space-y-2 rounded-md border p-3">
      <div className="flex items-start justify-between gap-3">
        <div><h5 className="text-sm font-medium">{t('findingEvidence.detectionRecord', { source: item.source })}</h5><p className="text-xs text-muted-foreground">{t('findingEvidence.methodBasisProviderStatus', { value: String(item.detection_method ?? '').replaceAll('_', ' '), value2: String(item.basis ?? '').replaceAll('_', ' ') })} {item.source_status || t('common.unknown2')}</p></div>
        {onCite && <Button size="sm" variant="outline" onClick={() => onCite(`${item.source} evidence #${item.id}, source finding ${item.source_finding_id}; observed ${item.observed_at || 'undated'}; basis ${item.basis}`)}>{t('common.cite')}</Button>}
      </div>
      {item.summary && <p className="text-sm">{item.summary}</p>}
      <p className="text-xs text-muted-foreground">{t('common.observed')} {item.observed_at ? formatDate(item.observed_at) : t('common.dateUnknown')} {t('common.imported2')} {item.last_ingested_at ? formatDate(item.last_ingested_at) : t('common.dateUnknown')}</p>
      {(['assessment_status', 'assessment_reason', 'evaluation_logic', 'exploit_validation_status', 'rule', 'data_providers', 'services'] as const).map(key => {
        const value = item.details?.[key];
        if (value === undefined || value === null || value === '') return null;
        return <div key={key}><p className="text-xs font-medium">{key.replaceAll('_', ' ')}</p><pre className="max-h-60 overflow-auto rounded-md bg-muted/30 p-2 text-xs whitespace-pre-wrap break-words">{formatEvidence(value)}</pre></div>;
      })}
      <p className="text-xs text-muted-foreground">{t('findingEvidence.providerDetectionAndJudahValidation')}</p>
    </section>)}
    <DetectionPanel detection={finding.detection} />
    <DemonstratedChain detection={finding.agent_detection} />
    {finding.netbrain_exposure && <section className="space-y-2 rounded-md border p-3">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <h5 className="text-sm font-medium">{t('findingEvidence.netbrainPrerequisiteAnalysis')}</h5>
        <span className="text-xs font-medium uppercase tracking-wide">
          {finding.netbrain_exposure.verdict?.replaceAll('_', ' ') || t('common.unknown2')}
        </span>
      </div>
      <p className="text-sm">{finding.netbrain_exposure.analysis || finding.netbrain_exposure.reason || t('findingEvidence.noAnalysisWasReturned')}</p>
      <p className="text-xs text-muted-foreground">
        {t('findingEvidence.deviceLabel')} {finding.netbrain_exposure.device_hostname || finding.netbrain_exposure.device_management_ip || t('common.unmatched2')} {t('common.configuration')} {finding.netbrain_exposure.configuration_time ? formatDate(finding.netbrain_exposure.configuration_time) : t('common.notAvailable')}
      </p>
      {!!finding.netbrain_exposure.relevant_configuration?.length && <pre className="rounded-md bg-muted/30 p-3 text-xs whitespace-pre-wrap">{finding.netbrain_exposure.relevant_configuration.join('\n')}</pre>}
      {onCite && <Button size="sm" variant="outline" onClick={() => onCite(`NetBrain prerequisite analysis for ${finding.netbrain_exposure?.device_hostname || finding.host || 'device'}: ${finding.netbrain_exposure?.verdict || 'unknown'}; configuration ${finding.netbrain_exposure?.configuration_time || 'undated'}`)}>{t('findingEvidence.citeNetbrainEvidence')}</Button>}
    </section>}
    {/* q4: JSON evidence (e.g. PROWL-published findings) is pretty-printed; all text is rendered escaped. */}
    {[[t('findingEvidence.recordedEvidence'), finding.evidence], [t('findingEvidence.proofOfConcept'), finding.proof_of_concept], [t('findingEvidence.stepsToReproduce'), finding.steps_to_reproduce], [t('common.notDemonstrated'), finding.agent_detection?.not_demonstrated]].map(([label, content]) => content ? <section key={label} className="space-y-2"><h5 className="text-sm font-medium flex items-center gap-2">{label}{isJsonEvidence(content) && <span className="rounded border px-1 text-[10px] font-normal text-muted-foreground">{t('findingEvidence.jsonFormatted')}</span>}</h5><pre className="max-h-96 overflow-auto rounded-md border bg-muted/30 p-3 text-xs whitespace-pre-wrap break-words">{formatEvidence(content)}</pre></section> : null)}
  </div>;
}
