/**
 * scan-undefined.mjs —— 作用域级「调用了但作用域里没有」静态扫描（2026-12-08）
 *
 * 为什么要有它：server.mjs 里 `settleWait` 定义在某条路由回调的闭包里，
 * 却被另一条路由调用 —— 一点按钮就 ReferenceError，整个 Node 进程退出，
 * 前端只看到「操作失败」。`node --check` 只查语法，查不出这种跨作用域引用。
 *
 * 用 acorn 建真实作用域树（Program / Function / Block / Catch / For 都是作用域），
 * 登记 var/let/const/function/class/import/参数/解构，再解析每个 `foo()` 调用，
 * 沿作用域链找不到就报可疑（运行时必崩）。
 *
 * 用法：
 *   node scripts/scan-undefined.mjs            # 扫 server.mjs / modules.js / engine
 *   node scripts/scan-undefined.mjs src       # 扫指定文件或目录
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as acorn from 'acorn';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const GLOBALS = new Set([
  'process', 'console', 'require', 'module', 'exports', 'globalThis', 'arguments', 'undefined',
  'JSON', 'Math', 'Date', 'Promise', 'Object', 'Array', 'String', 'Number', 'Boolean', 'RegExp',
  'Error', 'TypeError', 'RangeError', 'SyntaxError', 'EvalError', 'URIError', 'AggregateError',
  'Buffer', 'Symbol', 'Map', 'Set', 'WeakMap', 'WeakSet', 'WeakRef', 'BigInt', 'Intl', 'Proxy', 'Reflect',
  'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'setImmediate', 'clearImmediate',
  'queueMicrotask', 'fetch', 'URL', 'URLSearchParams', 'AbortController', 'AbortSignal',
  'TextEncoder', 'TextDecoder', 'structuredClone', 'parseInt', 'parseFloat', 'isNaN', 'isFinite',
  'encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'decodeURI', 'atob', 'btoa',
  'crypto', 'performance', 'ReadableStream', 'WritableStream', 'TransformStream',
  'Response', 'Request', 'Headers', 'FormData', 'Blob', 'File', 'FileReader',
  'Function', 'ArrayBuffer', 'SharedArrayBuffer', 'DataView', 'Uint8Array', 'Uint16Array',
  'Uint32Array', 'Int8Array', 'Int16Array', 'Int32Array', 'Float32Array', 'Float64Array', 'BigInt64Array',
  'eval', 'escape', 'unescape', '__dirname', '__filename', 'importScripts', 'self', 'window', 'document',
  'navigator', 'location', 'localStorage', 'sessionStorage', 'alert', 'confirm', 'prompt',
  // 浏览器端内置构造器/API（前后端共用同一套扫描规则，避免误报）
  'Event', 'CustomEvent', 'EventSource', 'WebSocket', 'MutationObserver', 'IntersectionObserver',
  'ResizeObserver', 'PerformanceObserver', 'requestAnimationFrame', 'cancelAnimationFrame',
  'requestIdleCallback', 'getComputedStyle', 'matchMedia', 'history', 'DOMParser', 'XMLHttpRequest',
  'Notification', 'Audio', 'Image', 'Worker', 'SharedWorker', 'CustomEvent', 'KeyboardEvent',
  'MouseEvent', 'PointerEvent', 'DragEvent', 'ClipboardEvent', 'FileList', 'FormData', 'DataTransfer',
  'URLSearchParams', 'scrollTo', 'scrollBy', 'print', 'open', 'close', 'postMessage',
  'Infinity', 'NaN',
]);

/** 把 pattern（解构/标识符/rest/默认值）里的名字收集出来 */
function patternNames(node, out = []) {
  if (!node) return out;
  switch (node.type) {
    case 'Identifier': out.push(node.name); break;
    case 'ObjectPattern':
      for (const p of node.properties) {
        if (p.type === 'RestElement') patternNames(p.argument, out);
        else patternNames(p.value, out);
      }
      break;
    case 'ArrayPattern': for (const el of node.elements) patternNames(el, out); break;
    case 'AssignmentPattern': patternNames(node.left, out); break;
    case 'RestElement': patternNames(node.argument, out); break;
    default: break;
  }
  return out;
}

/**
 * 判断一个 Identifier 是否处于「读取引用」位置（而不是声明名/属性名/标签）
 * 2026-12-08：只查 `foo()` 漏掉了 `path.join(...)` 这种「以未定义变量作对象」的写法，
 * 服务器就是这么挂的（path 从未 import）。所以这里把所有读取型引用都纳入。
 */
function isReferencePosition(node, parent, key) {
  if (!parent) return false;
  switch (parent.type) {
    case 'MemberExpression':
      if (key === 'property' && !parent.computed) return false;
      return true;
    case 'Property':            // 对象字面量 / 解构
      if (key === 'key' && !parent.computed && !parent.shorthand) return false;
      if (key === 'key' && parent.shorthand) return true;   // {foo} 是引用
      return key === 'value';
    case 'MethodDefinition':
    case 'PropertyDefinition':
      return key === 'value';
    case 'LabeledStatement':
    case 'BreakStatement':
    case 'ContinueStatement':
      return false;
    case 'ImportSpecifier':
    case 'ImportDefaultSpecifier':
    case 'ImportNamespaceSpecifier':
    case 'ExportSpecifier':
      return false;
    case 'FunctionDeclaration':
    case 'FunctionExpression':
    case 'ArrowFunctionExpression':
      return key !== 'id' && key !== 'params';
    case 'ClassDeclaration':
    case 'ClassExpression':
      return key !== 'id';
    case 'VariableDeclarator':
      return key !== 'id';
    case 'ObjectPattern':
    case 'ArrayPattern':
    case 'RestElement':
      return false;
    case 'AssignmentPattern':
      return key !== 'left';
    case 'CatchClause':
      return key !== 'param';
    default:
      return true;
  }
}

function analyzeFile(file) {
  const src = fs.readFileSync(file, 'utf8');
  let ast;
  try {
    ast = acorn.parse(src, { ecmaVersion: 'latest', sourceType: 'module', locations: true, allowHashBang: true });
  } catch (e1) {
    // 前端内联脚本是经典脚本（非 module）：允许同名 function 重复声明，按 script 再解析一次
    try {
      ast = acorn.parse(src, { ecmaVersion: 'latest', sourceType: 'script', locations: true, allowHashBang: true });
    } catch (e2) {
      return { parseError: e1.message + ' / ' + e2.message, findings: [] };
    }
  }

  // ---- 作用域树 ----
  const makeScope = (parent, fnScope) => ({ parent, vars: new Set(), fnScope: fnScope || null });
  const moduleScope = makeScope(null, true);
  moduleScope.fnScope = moduleScope;

  const declare = (scope, name, isVar) => {
    if (!name) return;
    let sc = scope;
    if (isVar) { sc = scope.fnScope || scope; }
    sc.vars.add(name);
  };

  // 先做一遍「提升声明收集」：函数声明在其作用域内可见（hoist），所以先登记再遍历引用
  const hoisted = [];   // {scope, name, isVar}

  const collectDecls = (node, scope) => {
    if (!node || typeof node.type !== 'string') return;
    switch (node.type) {
      case 'FunctionDeclaration':
        if (node.id) hoisted.push({ scope, name: node.id.name, isVar: true });
        break;
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        break;
      case 'VariableDeclaration':
        for (const d of node.declarations) {
          for (const nm of patternNames(d.id)) hoisted.push({ scope, name: nm, isVar: node.kind === 'var' });
        }
        break;
      case 'ClassDeclaration':
        if (node.id) hoisted.push({ scope, name: node.id.name, isVar: false });
        break;
      case 'ImportDeclaration':
        for (const sp of node.specifiers) hoisted.push({ scope: moduleScope, name: sp.local.name, isVar: false });
        break;
      case 'CatchClause':
        if (node.param) for (const nm of patternNames(node.param)) hoisted.push({ scope, name: nm, isVar: false });
        break;
      default: break;
    }
    // 只在本作用域内递归（不进入内层函数/块，它们自己会收集）
    for (const k of Object.keys(node)) {
      if (k === 'type' || k === 'loc' || k === 'start' || k === 'end') continue;
      const v = node[k];
      if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') collectDeclsSameScope(c, scope); }
      else if (v && typeof v.type === 'string') collectDeclsSameScope(v, scope);
    }
  };
  // 同一作用域内继续收集（块与函数会单独建作用域，这里遇到就停）
  const collectDeclsSameScope = (node, scope) => {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'FunctionDeclaration') {
      if (node.id) hoisted.push({ scope, name: node.id.name, isVar: true });
      return;   // 不深入函数体
    }
    if (node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') return;
    if (node.type === 'VariableDeclaration') {
      for (const d of node.declarations) for (const nm of patternNames(d.id)) hoisted.push({ scope, name: nm, isVar: node.kind === 'var' });
      // 继续深入 initializer 里的块不归本作用域，安全起见不再递归
      return;
    }
    if (node.type === 'ClassDeclaration') { if (node.id) hoisted.push({ scope, name: node.id.name, isVar: false }); return; }
    if (node.type === 'ImportDeclaration') { for (const sp of node.specifiers) hoisted.push({ scope: moduleScope, name: sp.local.name, isVar: false }); return; }
    for (const k of Object.keys(node)) {
      if (k === 'type' || k === 'loc' || k === 'start' || k === 'end') continue;
      const v = node[k];
      if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') collectDeclsSameScope(c, scope); }
      else if (v && typeof v.type === 'string') collectDeclsSameScope(v, scope);
    }
  };
  collectDeclsSameScope(ast, moduleScope);
  for (const h of hoisted) declare(h.scope, h.name, h.isVar);

  const findings = [];
  const resolve = (scope, name) => {
    let s = scope;
    while (s) { if (s.vars.has(name)) return true; s = s.parent; }
    return false;
  };

  // 第二遍：建真实作用域并检查引用
  const visit = (node, scope, parent, key) => {
    if (!node || typeof node.type !== 'string') return;

    if (node.type === 'Identifier') {
      const nm = node.name;
      if (!GLOBALS.has(nm) && isReferencePosition(node, parent, key) && !resolve(scope, nm)) {
        findings.push({
          name: nm,
          line: node.loc.start.line,
          col: node.loc.start.column,
          kind: (parent && (parent.type === 'CallExpression' || parent.type === 'NewExpression') && key === 'callee') ? 'call' : 'ref',
        });
      }
      return;
    }

    // 建立新作用域
    if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') {
      const fnScope = makeScope(scope, null);
      fnScope.fnScope = fnScope;
      // 函数自身名字（具名函数表达式内部可见）
      if (node.type === 'FunctionExpression' && node.id) declare(fnScope, node.id.name, false);
      for (const p of node.params) for (const nm of patternNames(p)) declare(fnScope, nm, false);
      // 函数体内的声明（含 const/let —— 之前只登记了 var，导致函数体内 const 定义的辅助函数
      // 被内层回调调用时全部误报，例如 server.mjs 每个路由共用的 send()）
      if (node.body && node.body.type === 'BlockStatement') {
        for (const st of node.body.body) {
          if (st.type === 'VariableDeclaration') {
            for (const d of st.declarations) for (const nm of patternNames(d.id)) declare(fnScope, nm, st.kind === 'var');
          }
          if (st.type === 'FunctionDeclaration' && st.id) declare(fnScope, st.id.name, true);
          if (st.type === 'ClassDeclaration' && st.id) declare(fnScope, st.id.name, false);
        }
        for (const st of node.body.body) visit(st, fnScope, node.body, 'body');
      } else {
        visit(node.body, fnScope, node, 'body');   // 箭头函数表达式体
      }
      return;
    }

    if (node.type === 'BlockStatement') {
      const sc = makeScope(scope, null);
      sc.fnScope = scope.fnScope;
      for (const st of node.body) {
        if (st.type === 'VariableDeclaration' && st.kind !== 'var') {
          for (const d of st.declarations) for (const nm of patternNames(d.id)) declare(sc, nm, false);
        }
        if (st.type === 'FunctionDeclaration' && st.id) declare(sc, st.id.name, false);
        if (st.type === 'ClassDeclaration' && st.id) declare(sc, st.id.name, false);
      }
      for (const st of node.body) visit(st, sc, node, 'body');
      return;
    }

    if (node.type === 'CatchClause') {
      const sc = makeScope(scope, null);
      sc.fnScope = scope.fnScope;
      if (node.param) for (const nm of patternNames(node.param)) declare(sc, nm, false);
      visit(node.body, sc, node, 'body');
      return;
    }

    // for (const x of ...) / for (let i = ...) 自带块作用域，不建模会把循环变量当成未定义
    if (node.type === 'ForStatement' || node.type === 'ForOfStatement' || node.type === 'ForInStatement') {
      const sc = makeScope(scope, null);
      sc.fnScope = scope.fnScope;
      const decls = [];
      if (node.init && node.init.type === 'VariableDeclaration') decls.push(node.init);
      if (node.left && node.left.type === 'VariableDeclaration') decls.push(node.left);
      for (const dcl of decls) {
        for (const d of dcl.declarations) for (const nm of patternNames(d.id)) declare(sc, nm, dcl.kind === 'var');
      }
      for (const k2 of ['init', 'left', 'right', 'test', 'update', 'body']) {
        const v2 = node[k2];
        if (!v2) continue;
        if (Array.isArray(v2)) { for (const c2 of v2) if (c2 && typeof c2.type === 'string') visit(c2, sc, node, k2); }
        else if (typeof v2.type === 'string') visit(v2, sc, node, k2);
      }
      return;
    }

    // import.meta 里的 import/meta 不是变量引用
    if (node.type === 'MetaProperty') return;

    for (const k of Object.keys(node)) {
      if (k === 'type' || k === 'loc' || k === 'start' || k === 'end') continue;
      const v = node[k];
      if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') visit(c, scope, node, k); }
      else if (v && typeof v.type === 'string') visit(v, scope, node, k);
    }
  };
  visit(ast, moduleScope);

  return { findings };
}

function walkTargets(p, acc) {
  const st = fs.statSync(p);
  if (st.isDirectory()) {
    for (const f of fs.readdirSync(p)) {
      // 第三方/压缩产物不扫：static 下是 CodeMirror 等 vendor，压缩后行内声明无法按作用域解析。
      // _patch 是构建期模板/一次性测试脚本，不进入运行时。
      if (f === 'node_modules' || f === 'static' || f === '_patch' || f.startsWith('.')) continue;
      walkTargets(path.join(p, f), acc);
    }
  } else if (/\.(mjs|js|cjs)$/.test(p) && !/scan-undefined/.test(p)) {
    // 跳过压缩文件（单行超长 / 文件过大）
    try {
      const st2 = fs.statSync(p);
      if (st2.size > 400 * 1024) return;
      const head = fs.readFileSync(p, 'utf8').slice(0, 20000);
      const longest = head.split('\n').reduce((m, l) => Math.max(m, l.length), 0);
      if (longest > 2000) return;    // 压缩代码
    } catch { return; }
    acc.push(p);
  }
}

const args = process.argv.slice(2);
const targets = args.length
  ? args.map((a) => path.resolve(ROOT, a))
  : [path.join(ROOT, 'server.mjs'), path.join(ROOT, 'modules.js'), path.join(ROOT, 'engine')];

const files = [];
for (const t of targets) if (fs.existsSync(t)) walkTargets(t, files);

let total = 0;
for (const f of files) {
  const { findings, parseError } = analyzeFile(f);
  const rel = path.relative(ROOT, f);
  if (parseError) { console.log(`[parse-skip] ${rel}: ${parseError}`); continue; }
  if (!findings.length) continue;
  console.log(`\n=== ${rel} (${findings.length}) ===`);
  const lines = fs.readFileSync(f, 'utf8').split('\n');
  for (const x of findings) {
    console.log(`  L${x.line}  ${x.name}()   ${(lines[x.line - 1] || '').trim().slice(0, 110)}`);
  }
  total += findings.length;
}
console.log(`\n合计可疑调用：${total}（扫描 ${files.length} 个文件）`);
