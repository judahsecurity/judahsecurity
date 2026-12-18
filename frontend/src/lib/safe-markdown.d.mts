export type MarkdownInline =
  | { type: 'text'; text: string }
  | { type: 'code'; text: string }
  | { type: 'strong'; children: MarkdownInline[] }
  | { type: 'em'; children: MarkdownInline[] }
  | { type: 'link'; href: string; children: MarkdownInline[] };

export type MarkdownBlock =
  | { type: 'heading'; level: number; inline: MarkdownInline[] }
  | { type: 'paragraph'; inline: MarkdownInline[] }
  | { type: 'code'; lang: string; text: string }
  | { type: 'list'; ordered: boolean; items: MarkdownInline[][] }
  | { type: 'quote'; inline: MarkdownInline[] }
  | { type: 'hr' };

export const MAX_BLOCKS: number;
export function safeHref(url: string): string | null;
export function parseInline(text: string, depth?: number): MarkdownInline[];
export function parseMarkdown(markdown: string): MarkdownBlock[];
