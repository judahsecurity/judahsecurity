'use client';

/** Firewalls and decoys that David saw in its own traffic, during a run. */

export interface DavidSignalsState {
  firewalls: { host: string; vendor: string; did: string; count: number; example: string }[];
  decoys: { where: string; likely: boolean; why: string }[];
}

export function parseDavidSignals(data: Record<string, unknown>): DavidSignalsState {
  const list = <T,>(v: unknown) => (Array.isArray(v) ? (v as T[]) : []);
  return { firewalls: list(data.firewalls), decoys: list(data.decoys) };
}

export function DavidSignals({ signals }: { signals: DavidSignalsState }) {
  const { firewalls, decoys } = signals;
  if (!firewalls.length && !decoys.length) return null;
  const summary = [
    firewalls.length ? `${firewalls.length} firewall${firewalls.length > 1 ? 's' : ''}` : '',
    decoys.length ? `${decoys.length} possible decoy${decoys.length > 1 ? 's' : ''}` : '',
  ].filter(Boolean).join(', ');
  return (
    <details className="mx-4 mb-2 shrink-0 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs" open>
      <summary className="cursor-pointer font-medium">David noticed: {summary}</summary>
      <ul className="mt-2 max-h-48 space-y-1.5 overflow-y-auto">
        {firewalls.map((f) => (
          <li key={`${f.host}-${f.vendor}-${f.did}`} className="break-words">
            <span className="font-mono">{f.host}</span>: {f.vendor} {f.did} {f.count} request{f.count > 1 ? 's' : ''}
            <span className="text-muted-foreground"> (first: {f.example}). What it stopped was not tested.</span>
          </li>
        ))}
        {decoys.map((d) => (
          <li key={d.where} className="break-words">
            <span className="font-mono">{d.where}</span> {d.likely ? 'is likely a decoy' : 'may be a decoy'}
            <span className="text-muted-foreground">: {d.why}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}
