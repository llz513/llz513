// 本地封面池：提前批量生成的封面存货，发文时按「轨道 + 标题」精确取用，取完即删
// 目录结构: pool/<track>/<track>-<hash>-<ts>.png + pool/<track>/index.json
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_DIR = 'pool';

export const normKey = s => String(s ?? '').replace(/\s+/g, '').trim();

function paths(track, dirName = DEFAULT_DIR) {
  const dir = path.join(ROOT, dirName, track);
  return { dir, index: path.join(dir, 'index.json') };
}

// 读索引，顺手剔除文件已被删掉的僵尸条目
export function readIndex(track, dirName) {
  const { dir, index } = paths(track, dirName);
  try {
    const list = JSON.parse(fs.readFileSync(index, 'utf8'));
    return Array.isArray(list) ? list.filter(e => e && e.file && fs.existsSync(path.join(dir, e.file))) : [];
  } catch {
    return [];
  }
}

export function writeIndex(track, list, dirName) {
  const { dir, index } = paths(track, dirName);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(index, JSON.stringify(list, null, 2), 'utf8');
}

// 入池：复制封面文件 + 写索引
export function put(track, title, srcFile, meta = {}, dirName) {
  const { dir } = paths(track, dirName);
  fs.mkdirSync(dir, { recursive: true });
  const h = crypto.createHash('sha1').update(normKey(title)).digest('hex').slice(0, 10);
  const file = `${track}-${h}-${Date.now().toString(36)}${path.extname(srcFile) || '.png'}`;
  fs.copyFileSync(srcFile, path.join(dir, file));
  const list = readIndex(track, dirName);
  list.push({ title, file, at: new Date().toISOString(), ...meta });
  writeIndex(track, list, dirName);
  return file;
}

// 取用：命中即拷到 output/ 并把池里的那份删掉（用完即删）
export function take(track, title, dirName) {
  const { dir } = paths(track, dirName);
  const list = readIndex(track, dirName);
  const i = list.findIndex(e => normKey(e.title) === normKey(title));
  if (i < 0) return null;
  const entry = list[i];
  const src = path.join(dir, entry.file);
  list.splice(i, 1);
  writeIndex(track, list, dirName);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const dst = path.join(ROOT, 'output', `cover_pool_${stamp}.png`);
  fs.copyFileSync(src, dst);
  fs.rmSync(src, { force: true });
  return { path: dst, entry };
}

export function listPool(track, dirName) {
  return readIndex(track, dirName);
}
