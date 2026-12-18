export interface EditorWriteState {
  creating: boolean;
  selected: string;
  loadedKey: string | null;
  viewKey: string | null | undefined;
  draftKey: string | null | undefined;
}

export function editorMayWrite(state: EditorWriteState): boolean;

export interface RequestSequence {
  next(): number;
  cancel(): void;
  isCurrent(token: number): boolean;
}

export function requestSequence(): RequestSequence;
