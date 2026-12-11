#!/usr/bin/env node
// capture-evidence.mjs — 真实环境截图（headless 浏览器打真实服务，不是文本渲染）
// 用法: node capture-evidence.mjs --out <目录> --shots "名称1=URL1" "名称2=URL2" [--cmd "在xterm里跑的命令"]
// 产出: <目录>/<名称>.png + index.json（每张的 URL/时间/HTTP状态）
// 浏览器: 复用 <项目根>\订阅号发版\node_modules\playwright（chromium 已就位）
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// 2026-12-11：项目根按本文件位置推导（vul-verify/scripts → 项目根），playwright 复用订阅号发版依赖
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PW_URL = pathToFileURL(join(ROOT, '订阅号发版', 'node_modules', 'playwright', 'index.mjs')).href;
const { chromium } = await import(PW_URL);

const args = process.argv.slice(2);
const get = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const outDir = resolve(get('--out', '.'));
const shots = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--out' && a.includes('='));
mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const index = [];
for (const spec of shots) {
  const eq = spec.indexOf('=');
  const name = spec.slice(0, eq), url = spec.slice(eq + 1);
  let status = 0, title = '';
  try {
    const resp = await page.goto(url, { waitUntil: 'networkidle', timeout: 20000 }).catch(() => null);
    status = resp ? resp.status() : 0;
    title = await page.title();
    await page.waitForTimeout(1200);
    await page.screenshot({ path: join(outDir, `${name}.png`), fullPage: true });
    index.push({ name, url, status, title, file: `${name}.png` });
    console.log(`[ok] ${name} ${status} ${url}`);
  } catch (e) {
    index.push({ name, url, status, error: String(e.message || e).slice(0, 200) });
    console.log(`[fail] ${name} ${e.message}`);
  }
}
writeFileSync(join(outDir, 'index.json'), JSON.stringify(index, null, 2));
await browser.close();
console.log('done ->', join(outDir, 'index.json'));
