// 背景池：pool/backgrounds/<track>/ 下随机取一张无字背景（背景可复用，取走不删除）
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function poolDir(track, dirName = 'pool/backgrounds') {
  return path.join(ROOT, dirName, track);
}

export function listBackgrounds(track, dirName = 'pool/backgrounds') {
  const dir = poolDir(track, dirName);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter(f => /\.(png|jpe?g)$/i.test(f))
    .map(f => path.join(dir, f));
}

export function pickBackground(track, dirName = 'pool/backgrounds') {
  const files = listBackgrounds(track, dirName);
  if (!files.length) return null;
  return files[Math.floor(Math.random() * files.length)];
}

export function backgroundStats(track, dirName = 'pool/backgrounds') {
  const files = listBackgrounds(track, dirName);
  return { count: files.length, dir: poolDir(track, dirName) };
}
