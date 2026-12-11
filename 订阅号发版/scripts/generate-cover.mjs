// 豆包 Seedream 封面图生成（火山引擎 Ark API）
// 用法: node scripts/generate-cover.mjs --title "通告标题" [--prompt "完整提示词"] [--size 1920x1080] [--out output/cover.png]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8'));

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const apiKey = process.env.ARK_API_KEY || config.arkApiKey;
if (!apiKey || apiKey.includes('在此填入')) {
  console.error('缺少 Ark API Key：请填入 config.json 的 arkApiKey 或设置环境变量 ARK_API_KEY');
  process.exit(1);
}

const title = arg('title', '安全规则库发版');
const size = arg('size', config.size);
const stamp = new Date().toISOString().slice(0, 10).replaceAll('-', '');
const out = path.resolve(ROOT, arg('out', path.join('output', `cover_${stamp}.png`)));
const prompt = arg('prompt', config.coverPromptTemplate.replaceAll('{title}', title));

const body = {
  model: config.model,
  prompt,
  size,
  response_format: 'url',
  watermark: false,          // 关闭 AI 生成水印，替代浏览器去水印插件
};

console.log(`[生成] 模型=${body.model} 尺寸=${size}`);
console.log(`[提示词] ${prompt}`);

const resp = await fetch('https://ark.cn-beijing.volces.com/api/v3/images/generations', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
  body: JSON.stringify(body),
});

const data = await resp.json();
if (!resp.ok) {
  console.error('[失败]', JSON.stringify(data, null, 2));
  process.exit(1);
}

const url = data?.data?.[0]?.url;
if (!url) {
  console.error('[失败] 响应中没有图片 URL:', JSON.stringify(data, null, 2));
  process.exit(1);
}

const imgResp = await fetch(url);
if (!imgResp.ok) {
  console.error('[下载失败]', imgResp.status);
  process.exit(1);
}
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, Buffer.from(await imgResp.arrayBuffer()));
console.log(`[完成] 封面已保存: ${out}`);
