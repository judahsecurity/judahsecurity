'use client';

// Renders report Markdown as React elements (q4). Nothing is inserted as HTML:
// text is escaped by React, raw HTML in the source shows as text, and only
// http(s) links are links (opened in a new tab without a referrer).

import { Fragment, type ReactNode } from 'react';
import { parseMarkdown, type MarkdownInline } from '@/lib/safe-markdown.mjs';

function renderInline(nodes: MarkdownInline[], keyPrefix: string): ReactNode[] {
  return nodes.map((node, index) => {
    const key = `${keyPrefix}-${index}`;
    switch (node.type) {
      case 'code':
        return <code key={key} className="rounded bg-muted px-1 font-mono text-[0.85em]">{node.text}</code>;
      case 'strong':
        return <strong key={key}>{renderInline(node.children, key)}</strong>;
      case 'em':
        return <em key={key}>{renderInline(node.children, key)}</em>;
      case 'link':
        return (
          <a key={key} href={node.href} target="_blank" rel="noopener noreferrer nofollow"
            className="text-primary underline break-all">{renderInline(node.children, key)}</a>
        );
      default:
        return <Fragment key={key}>{node.text}</Fragment>;
    }
  });
}

const HEADING_CLASS = ['text-base font-semibold', 'text-sm font-semibold', 'text-sm font-medium'];

export function SafeMarkdown({ markdown, className }: { markdown: string; className?: string }) {
  const blocks = parseMarkdown(markdown);
  return (
    <div className={`space-y-2 text-sm leading-relaxed break-words ${className ?? ''}`}>
      {blocks.map((block, index) => {
        const key = `b-${index}`;
        switch (block.type) {
          case 'heading': {
            const cls = HEADING_CLASS[Math.min(block.level, 3) - 1];
            return <p key={key} role="heading" aria-level={block.level} className={`${cls} pt-1`}>{renderInline(block.inline, key)}</p>;
          }
          case 'code':
            return (
              <pre key={key} className="max-h-96 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs whitespace-pre-wrap break-words">
                {block.text}
              </pre>
            );
          case 'list': {
            const items = block.items.map((item, i) => <li key={`${key}-${i}`}>{renderInline(item, `${key}-${i}`)}</li>);
            return block.ordered
              ? <ol key={key} className="list-decimal space-y-1 pl-5">{items}</ol>
              : <ul key={key} className="list-disc space-y-1 pl-5">{items}</ul>;
          }
          case 'quote':
            return <blockquote key={key} className="border-l-2 pl-3 text-muted-foreground">{renderInline(block.inline, key)}</blockquote>;
          case 'hr':
            return <hr key={key} />;
          default:
            return <p key={key}>{renderInline(block.inline, key)}</p>;
        }
      })}
    </div>
  );
}
