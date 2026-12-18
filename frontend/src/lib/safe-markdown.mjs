// Minimal Markdown parser for report drafts (q4). It returns plain objects that
// the React renderer turns into elements; nothing is ever turned into HTML, so
// raw HTML in the draft shows as text. Supported: ATX headings, paragraphs,
// fenced code, bullet and numbered lists, block quotes, rules, inline code,
// bold, italic and http(s) links. Other link targets are shown as text.

const FENCE = /^ {0,3}(`{3,}|~{3,})\s*([^`]*)$/;
const HEADING = /^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const BULLET = /^\s{0,3}[-*+]\s+(.*)$/;
const NUMBERED = /^\s{0,3}\d{1,9}[.)]\s+(.*)$/;
const QUOTE = /^\s{0,3}>\s?(.*)$/;
const RULE = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
const SAFE_URL = /^https?:\/\/[^\s<>"']+$/i;

export const MAX_BLOCKS = 2000;

export function safeHref(url) {
  const value = String(url || '').trim();
  return SAFE_URL.test(value) ? value : null;
}

function findClosing(text, from, marker) {
  let index = text.indexOf(marker, from);
  while (index !== -1 && index === from) index = text.indexOf(marker, index + 1);
  return index;
}

export function parseInline(text, depth = 0) {
  const out = [];
  let buffer = '';
  const flush = () => {
    if (buffer) out.push({ type: 'text', text: buffer });
    buffer = '';
  };
  let i = 0;
  const source = String(text || '');
  while (i < source.length) {
    const ch = source[i];
    // snake_case words are not emphasis
    const wordUnderscore = ch === '_' && i > 0 && /\w/.test(source[i - 1]);
    if (ch === '\\' && i + 1 < source.length && /[\\`*_[\]()#>!-]/.test(source[i + 1])) {
      buffer += source[i + 1];
      i += 2;
      continue;
    }
    if (ch === '`') {
      const run = source.slice(i).match(/^`+/)[0];
      const end = source.indexOf(run, i + run.length);
      if (end !== -1) {
        flush();
        out.push({ type: 'code', text: source.slice(i + run.length, end).trim() });
        i = end + run.length;
        continue;
      }
    }
    if (depth < 4 && !wordUnderscore && (source.startsWith('**', i) || source.startsWith('__', i))) {
      const marker = source.slice(i, i + 2);
      const end = findClosing(source, i + 2, marker);
      if (end > i + 2) {
        flush();
        out.push({ type: 'strong', children: parseInline(source.slice(i + 2, end), depth + 1) });
        i = end + 2;
        continue;
      }
    }
    if (depth < 4 && !wordUnderscore && (ch === '*' || ch === '_') && source[i + 1] && source[i + 1] !== ' ') {
      const end = findClosing(source, i + 1, ch);
      if (end > i + 1 && source[end - 1] !== ' ') {
        flush();
        out.push({ type: 'em', children: parseInline(source.slice(i + 1, end), depth + 1) });
        i = end + 1;
        continue;
      }
    }
    if (ch === '[') {
      const match = source.slice(i).match(/^\[([^\]]*)\]\(\s*<?([^)\s>]*)>?(?:\s+"[^"]*")?\s*\)/);
      if (match) {
        flush();
        const href = safeHref(match[2]);
        if (href) {
          out.push({ type: 'link', href, children: parseInline(match[1], depth + 1) });
        } else {
          out.push({ type: 'text', text: match[2] ? `${match[1]} (${match[2]})` : match[1] });
        }
        i += match[0].length;
        continue;
      }
    }
    buffer += ch;
    i += 1;
  }
  flush();
  return out;
}

export function parseMarkdown(markdown) {
  const lines = String(markdown || '').replace(/\r\n?/g, '\n').split('\n');
  const blocks = [];
  let paragraph = [];
  let list = null;
  let quote = [];
  const flushParagraph = () => {
    if (paragraph.length) blocks.push({ type: 'paragraph', inline: parseInline(paragraph.join(' ')) });
    paragraph = [];
  };
  const flushList = () => {
    if (list) blocks.push({ type: 'list', ordered: list.ordered, items: list.items.map((item) => parseInline(item)) });
    list = null;
  };
  const flushQuote = () => {
    if (quote.length) blocks.push({ type: 'quote', inline: parseInline(quote.join(' ')) });
    quote = [];
  };
  const flushAll = () => { flushParagraph(); flushList(); flushQuote(); };

  for (let i = 0; i < lines.length && blocks.length < MAX_BLOCKS; i += 1) {
    const line = lines[i];
    const fence = line.match(FENCE);
    if (fence) {
      flushAll();
      const marker = fence[1];
      const body = [];
      let j = i + 1;
      for (; j < lines.length; j += 1) {
        const close = lines[j].match(/^ {0,3}(`{3,}|~{3,})\s*$/);
        if (close && close[1][0] === marker[0] && close[1].length >= marker.length) break;
        body.push(lines[j]);
      }
      blocks.push({ type: 'code', lang: fence[2].trim().split(/\s+/)[0] || '', text: body.join('\n') });
      i = j;
      continue;
    }
    if (!line.trim()) { flushAll(); continue; }
    const heading = line.match(HEADING);
    if (heading) {
      flushAll();
      blocks.push({ type: 'heading', level: heading[1].length, inline: parseInline(heading[2]) });
      continue;
    }
    if (RULE.test(line)) { flushAll(); blocks.push({ type: 'hr' }); continue; }
    const quoted = line.match(QUOTE);
    if (quoted) { flushParagraph(); flushList(); quote.push(quoted[1]); continue; }
    const bullet = line.match(BULLET);
    const numbered = bullet ? null : line.match(NUMBERED);
    if (bullet || numbered) {
      flushParagraph(); flushQuote();
      const ordered = Boolean(numbered);
      if (!list || list.ordered !== ordered) { flushList(); list = { ordered, items: [] }; }
      list.items.push((bullet || numbered)[1]);
      continue;
    }
    if (list && /^\s{2,}\S/.test(line)) {
      list.items[list.items.length - 1] += ` ${line.trim()}`;
      continue;
    }
    flushList(); flushQuote();
    paragraph.push(line.trim());
  }
  flushAll();
  return blocks;
}
