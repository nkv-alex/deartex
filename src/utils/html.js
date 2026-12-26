'use strict';

/** Minimal HTML helpers shared by transformers. Pure string operations, no DOM parser. */

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeAttr(value) {
  return escapeHtml(value).replace(/\r/g, '&#13;').replace(/\n/g, '&#10;');
}

/** Return the index of the last case-insensitive closing tag, or -1. */
function findLastClosingTag(html, tag) {
  const re = new RegExp(`</${tag}\\s*>`, 'gi');
  let match;
  let last = null;
  while ((match = re.exec(html)) !== null) {
    last = match;
  }
  return last ? last.index : -1;
}

/** Return the index right after the first case-insensitive opening <tag ...>, or -1. */
function findOpeningTagEnd(html, tag) {
  const re = new RegExp(`<${tag}\\b[^>]*>`, 'i');
  const match = re.exec(html);
  return match ? match.index + match[0].length : -1;
}

/**
 * Insert a snippet before the last closing </tag>. When the tag is absent:
 * for 'head' falls back to before </body> (or end); for 'body' appends.
 */
function insertBeforeClosingTag(html, tag, snippet) {
  if (!snippet) return html;
  const source = String(html === null || html === undefined ? '' : html);
  const idx = findLastClosingTag(source, tag);
  if (idx !== -1) return source.slice(0, idx) + snippet + source.slice(idx);
  if (tag === 'head') {
    const bodyIdx = findOpeningTagEnd(source, 'body');
    if (bodyIdx !== -1) return source.slice(0, bodyIdx) + snippet + source.slice(bodyIdx);
  }
  return source + snippet;
}

/** Insert into <head> when possible, otherwise before </body>, otherwise append. */
function insertIntoHead(html, snippet) {
  if (!snippet) return html;
  const source = String(html === null || html === undefined ? '' : html);
  const idx = findLastClosingTag(source, 'head');
  if (idx !== -1) return source.slice(0, idx) + snippet + source.slice(idx);
  return insertBeforeClosingTag(source, 'body', snippet);
}

/** Escape text for safe use inside an HTML comment (no '--' sequences, no trailing '-'). */
function commentSafe(text) {
  return String(text)
    .replace(/--/g, '- -')
    .replace(/-$/, '- ')
    .replace(/[<>]/g, (ch) => (ch === '<' ? '‹' : '›'));
}

function stripHtmlComments(text) {
  return String(text).replace(/<!--[\s\S]*?-->/g, '');
}

module.exports = {
  escapeHtml,
  escapeAttr,
  findLastClosingTag,
  findOpeningTagEnd,
  insertBeforeClosingTag,
  insertIntoHead,
  commentSafe,
  stripHtmlComments,
};
