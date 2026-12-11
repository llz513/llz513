// DSCodeMirror — CodeMirror 6 只读预览封装（供 index.html 使用）
// 打包为 IIFE，暴露 window.DSCodeMirror
import { EditorState, Compartment } from '@codemirror/state';
import { EditorView, lineNumbers, highlightActiveLineGutter, drawSelection, keymap } from '@codemirror/view';
import { defaultHighlightStyle, syntaxHighlighting, bracketMatching, foldGutter, indentOnInput } from '@codemirror/language';
import { highlightSelectionMatches, searchKeymap, openSearchPanel } from '@codemirror/search';
import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import { python } from '@codemirror/lang-python';
import { xml } from '@codemirror/lang-xml';
import { json } from '@codemirror/lang-json';
import { javascript } from '@codemirror/lang-javascript';
import { oneDark } from '@codemirror/theme-one-dark';

const langComp = new Compartment();

function langFor(ext) {
  switch ((ext || '').toLowerCase()) {
    case 'py': return python();
    case 'xml': case 'rulexml': case 'html': return xml();
    case 'json': return json();
    case 'js': case 'mjs': case 'ts': case 'css': return javascript();
    default: return [];
  }
}

const readonlyExt = [
  lineNumbers(),
  highlightActiveLineGutter(),
  foldGutter(),
  history(),
  drawSelection(),
  indentOnInput(),
  bracketMatching(),
  highlightSelectionMatches(),
  syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
  keymap.of([...defaultKeymap, ...searchKeymap, ...historyKeymap]),
  EditorView.lineWrapping,
  EditorState.readOnly.of(true),
  EditorView.editable.of(false),
];

let seq = 0;
const registry = new Map();

export function create(parent, { value = '', ext = '', maxHeight = '' } = {}) {
  const host = typeof parent === 'string' ? document.querySelector(parent) : parent;
  if (!host) return null;
  const state = EditorState.create({
    doc: value,
    extensions: [
      readonlyExt,
      oneDark,
      langComp.of(langFor(ext)),
      EditorView.theme({
        '&': { fontSize: '12px', maxHeight: maxHeight || '70vh' },
        '.cm-scroller': { overflow: 'auto', fontFamily: 'Consolas, monospace' },
        '.cm-content': { paddingBottom: '40px' },
      }),
    ],
  });
  const view = new EditorView({ state, parent: host });
  const id = 'cm' + (++seq);
  registry.set(id, view);
  view.dom.setAttribute('data-cm-id', id);
  return id;
}

export function append(id, text) {
  const view = registry.get(id);
  if (!view) return false;
  const len = view.state.doc.length;
  view.dispatch({ changes: { from: len, insert: text } });
  return true;
}

export function setValue(id, text) {
  const view = registry.get(id);
  if (!view) return false;
  view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } });
  return true;
}

export function openSearch(id) {
  const view = registry.get(id);
  if (view) { view.focus(); openSearchPanel(view); }
}

export function text(id) {
  const view = registry.get(id);
  return view ? view.state.doc.toString() : '';
}

window.DSCodeMirror = { create, append, setValue, openSearch, text };
