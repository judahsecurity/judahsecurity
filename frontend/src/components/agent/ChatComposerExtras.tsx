'use client';

import { useEffect, useState } from 'react';
import { AtSign, FileText, Loader2, X } from 'lucide-react';
import { api, type MentionResult, type WorkspaceUpload } from '@/lib/api';
import { useI18n } from '@/i18n';

/** The `@query` being typed at the end of the message, or null. */
export function mentionQueryOf(text: string): string | null {
  const match = /(?:^|\s)@([^\s@]{0,40})$/.exec(text);
  return match ? match[1] : null;
}

/** Replace the trailing `@query` with the picked label. */
export function insertMention(text: string, label: string): string {
  return text.replace(/(^|\s)@([^\s@]{0,40})$/, (_m, lead: string) => `${lead}@${label.replace(/\s+/g, '_')} `);
}

/** Autocomplete for @mentions: findings, assets and sessions of the org (P30). */
export function MentionSuggestions({ query, onPick }: { query: string; onPick: (item: MentionResult) => void }) {
  const { t } = useI18n();
  const [results, setResults] = useState<MentionResult[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    const timer = window.setTimeout(async () => {
      try {
        const rows = await api.searchMentions(query);
        if (!cancelled) setResults(rows);
      } catch {
        if (!cancelled) setResults([]);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }, 200);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [query]);

  return (
    <div className="max-h-56 overflow-y-auto rounded-lg border bg-popover p-1 text-xs shadow-md" role="listbox">
      {loading && results.length === 0 && (
        <p className="flex items-center gap-1 px-2 py-1 text-muted-foreground"><Loader2 className="h-3 w-3 animate-spin" /> {t('common.searching')}</p>
      )}
      {!loading && results.length === 0 && <p className="px-2 py-1 text-muted-foreground">{t('chatComposerExtras.noFindingsAssetsOrSessions')}</p>}
      {results.map((item) => (
        <button
          key={`${item.type}:${item.id}`}
          type="button"
          role="option"
          aria-selected={false}
          className="flex w-full items-center gap-2 rounded px-2 py-1 text-left hover:bg-muted"
          onMouseDown={(e) => { e.preventDefault(); onPick(item); }}
        >
          <span className="w-14 shrink-0 text-muted-foreground">{item.type}</span>
          <span className="truncate">{item.label}</span>
          <span className="ml-auto shrink-0 text-muted-foreground">{item.detail}</span>
        </button>
      ))}
    </div>
  );
}

/** Chips for the files attached to and objects mentioned in the next message. */
export function ComposerChips({
  attachments, mentions, onRemoveAttachment, onRemoveMention,
}: {
  attachments: WorkspaceUpload[];
  mentions: MentionResult[];
  onRemoveAttachment: (path: string) => void;
  onRemoveMention: (item: MentionResult) => void;
}) {
  const { t } = useI18n();
  if (!attachments.length && !mentions.length) return null;
  return (
    <div className="flex flex-wrap gap-1 px-1 pb-1">
      {attachments.map((file) => (
        <span key={file.path} className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs">
          <FileText className="h-3 w-3" />{file.name}
          <button type="button" onClick={() => onRemoveAttachment(file.path)} title={t('common.remove')}><X className="h-3 w-3" /></button>
        </span>
      ))}
      {mentions.map((item) => (
        <span key={`${item.type}:${item.id}`} className="inline-flex items-center gap-1 rounded-full border border-primary/40 px-2 py-0.5 text-xs">
          <AtSign className="h-3 w-3" />{item.type}: {item.label}
          <button type="button" onClick={() => onRemoveMention(item)} title={t('common.remove')}><X className="h-3 w-3" /></button>
        </span>
      ))}
    </div>
  );
}
