#!/usr/bin/env node
// Untranslated-literal check for src/app and src/components.
//
// Fails (exit 1) when a .tsx file renders user-visible English that is not a
// message key:
//   - JSX text with words in it (`<p>No assets yet</p>`);
//   - string literals given to text props (placeholder, title, aria-label,
//     alt, label, description, …), directly or through `?:` / `||` / `??`;
//   - string literals rendered as a JSX child through `?:` / `||` / `??`
//     (`{busy ? 'Saving' : 'Save'}`).
// Text inside <code>, <pre>, <kbd> and <samp> is code and is ignored, as are
// tokens without lowercase letters (CVE, HTTP, GET), single lowercase
// identifiers in props (nmap, critical) and pure punctuation/numbers.
//
// Intentional English (product names, protocol words, sample input) goes in
// scripts/i18n-literals-allowlist.json: `global` texts are allowed anywhere,
// `files` maps a path under frontend/ to texts allowed in that file only.
// `pending` lists files whose conversion has not landed yet; they are skipped
// (keep this list empty once every page is converted).

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const ts = require('typescript');

export const TEXT_PROPS = new Set([
  'placeholder', 'title', 'aria-label', 'alt', 'label', 'description', 'tooltip', 'emptyMessage', 'emptyText',
  'message', 'heading', 'subtitle', 'helperText', 'emptyTitle', 'emptyDescription', 'confirmLabel', 'cancelLabel',
  'confirmText', 'cancelText', 'actionLabel', 'hint', 'caption', 'searchPlaceholder', 'loadingText', 'summary',
  'aria-description', 'subtext', 'sublabel', 'labelText',
]);
const CODE_TAGS = new Set(['code', 'pre', 'kbd', 'samp', 'script', 'style']);

/** JSX whitespace rules: what React renders for one JSXText chunk. */
export function renderedJsxText(raw) {
  const lines = raw.split(/\r\n|\n|\r/);
  if (lines.length === 1) return raw;
  const kept = [];
  lines.forEach((line, i) => {
    let l = line.replace(/\t/g, ' ');
    if (i !== 0) l = l.replace(/^ +/, '');
    if (i !== lines.length - 1) l = l.replace(/ +$/, '');
    if (l) kept.push(l);
  });
  return kept.join(' ');
}

/** Does this text read as words a user would see (rather than code or a token)? */
export function looksLikeProse(text, { prop = false } = {}) {
  const t = text.replace(/&[a-z]+;|&#x?[0-9a-f]+;/gi, ' ').trim();
  if (!/[A-Za-z]{2,}/.test(t)) return false;
  if (!/[a-z]/.test(t)) return false; // acronyms and constants
  if (/^(https?:\/\/|www\.|\/|\.\/|#)/.test(t)) return false;
  if (!/\s/.test(t)) {
    if (/[_./:=<>{}()[\]$@\\]/.test(t)) return false; // paths, ids, code
    if (/^[a-z]+[A-Z]/.test(t)) return false; // camelCase identifier
    if (prop && /^[a-z][a-z0-9-]*$/.test(t)) return false; // lowercase token in a prop
  }
  return true;
}

function allowed(allow, file, text) {
  const t = text.trim();
  return allow.global.has(t) || (allow.files.get(file)?.has(t) ?? false);
}

/**
 * Check one source text. Returns [{ line, kind, text }].
 * @param {string} fileName path used for allowlist lookup
 * @param {string} source
 * @param {{ global: Set<string>, files: Map<string, Set<string>> }} allow
 */
export function checkSource(fileName, source, allow = { global: new Set(), files: new Map() }) {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const out = [];
  const report = (node, kind, text) => {
    if (allowed(allow, fileName, text)) return;
    out.push({ line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, kind, text: text.trim() });
  };
  const inCode = (node) => {
    for (let p = node.parent; p; p = p.parent) {
      if (ts.isJsxElement(p) && CODE_TAGS.has(p.openingElement.tagName.getText(sf))) return true;
    }
    return false;
  };
  const chain = (expr, kind, prop) => {
    if (!expr) return;
    if (ts.isParenthesizedExpression(expr)) return chain(expr.expression, kind, prop);
    if (ts.isConditionalExpression(expr)) return chain(expr.whenTrue, kind, prop), chain(expr.whenFalse, kind, prop);
    if (ts.isBinaryExpression(expr)) {
      const op = expr.operatorToken.kind;
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) chain(expr.left, kind, prop);
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.AmpersandAmpersandToken) chain(expr.right, kind, prop);
      return;
    }
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
      if (looksLikeProse(expr.text, { prop })) report(expr, kind, expr.text);
    } else if (ts.isTemplateExpression(expr)) {
      const literal = [expr.head.text, ...expr.templateSpans.map((s) => s.literal.text)].join(' ');
      if (looksLikeProse(literal, { prop }) && /[A-Za-z]{3,}/.test(literal)) report(expr, kind, expr.getText(sf));
    }
  };
  const visit = (node) => {
    if (ts.isJsxText(node)) {
      const text = renderedJsxText(node.text);
      if (looksLikeProse(text) && !inCode(node)) report(node, 'jsx-text', text);
    } else if (ts.isJsxAttribute(node) && node.initializer) {
      const name = node.name.getText(sf);
      if (TEXT_PROPS.has(name)) {
        if (ts.isStringLiteral(node.initializer)) {
          if (looksLikeProse(node.initializer.text, { prop: true })) report(node.initializer, `prop:${name}`, node.initializer.text);
        } else if (ts.isJsxExpression(node.initializer)) chain(node.initializer.expression, `prop:${name}`, true);
      }
    } else if (ts.isJsxExpression(node) && node.expression && node.parent && (ts.isJsxElement(node.parent) || ts.isJsxFragment(node.parent))) {
      if (!inCode(node)) {
        const e = node.expression;
        if (ts.isConditionalExpression(e) || ts.isBinaryExpression(e) || ts.isParenthesizedExpression(e) || ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isTemplateExpression(e)) {
          chain(e, 'jsx-expr', false);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

export function loadAllowlist(path) {
  const raw = JSON.parse(readFileSync(path, 'utf8'));
  const files = new Map();
  for (const [file, texts] of Object.entries(raw.files ?? {})) files.set(file, new Set(texts));
  return { global: new Set(raw.global ?? []), files, pending: new Set(raw.pending ?? []) };
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (name.endsWith('.tsx') && !/\.test\./.test(name)) out.push(full);
  }
  return out;
}

/** Directories checked. shadcn primitives in components/ui hold no copy. */
export const CHECKED_DIRS = ['src/app', 'src/components'];
const SKIP_DIRS = ['src/components/ui/'];

export function checkProject(root, allow) {
  const findings = [];
  for (const dir of CHECKED_DIRS) {
    for (const full of walk(join(root, dir))) {
      const rel = relative(root, full).split('\\').join('/');
      if (SKIP_DIRS.some((d) => rel.startsWith(d)) || allow.pending?.has(rel)) continue;
      for (const f of checkSource(rel, readFileSync(full, 'utf8'), allow)) findings.push({ file: rel, ...f });
    }
  }
  return findings;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const allow = loadAllowlist(join(root, 'scripts', 'i18n-literals-allowlist.json'));
  const findings = checkProject(root, allow);
  for (const f of findings) console.error(`error: ${f.file}:${f.line} untranslated ${f.kind}: ${JSON.stringify(f.text.slice(0, 120))}`);
  const pending = allow.pending?.size ? ` (${allow.pending.size} file(s) pending conversion skipped)` : '';
  console.log(`i18n literals: ${findings.length} untranslated literal(s) under ${CHECKED_DIRS.join(', ')}${pending}`);
  process.exitCode = findings.length ? 1 : 0;
}
