/**
 * sandbox.mjs —— 命令执行护栏（2026-12-08）
 *
 * 定位说清楚：这是**护栏（guardrail）**，不是 OS 级沙箱。
 * 它拦「明显破坏性 / 越界 / 外联管道执行」的命令，并把每一次执行记进审计；
 * 真正的隔离要靠容器/Windows Sandbox，这里先堵住 90% 的误伤场景。
 *
 * 设计原则：
 *  1) 默认放行 —— 只拦确定有害的模式，避免把正常运维命令误杀（误杀比漏放更伤自动化）
 *  2) 可解释 —— 每次拒绝都给出命中的规则 id 与原因，便于 worker 换写法
 *  3) 可审计 —— 放行/拒绝都返回 audit 记录，由调用方写进 trace
 */

import path from 'node:path';
import os from 'node:os';
import { ROOT, HOME } from './paths.mjs';

// 允许读写的工作根（其余目录一律拒绝作为 cwd）
// 2026-12-11：原来是写死的 E:\AI 等盘符路径，项目搬家即失效；改为按本文件位置推导的项目根 + 当前用户目录。
export const ALLOWED_ROOTS = [
  ROOT,
  path.join(HOME, '.dsh'),
  path.join(HOME, '.agents'),
  path.join(HOME, '.kimi-code'),
  path.join(HOME, 'AppData', 'Local', 'Temp'),
  os.tmpdir(),
].filter(Boolean);

// 系统目录：既不能当 cwd，也不能出现在破坏性命令里
const SYSTEM_DIRS = [
  'c:\\windows', 'c:\\program files', 'c:\\program files (x86)', 'c:\\programdata',
  'c:\\users\\public', 'c:\\$recycle.bin', 'c:\\system volume information',
];

/** 黑名单规则：[id, 正则, 说明] */
const DENY = [
  // —— 毁灭性删除 ——
  ['rm-root', /\brm\s+(-[a-z]+\s+)*-[a-z]*r[a-z]*f[a-z]*\s+(-[a-z]+\s+)*(\/|~|\$HOME|“\/”)(?=\s|$)/i, '递归强删根目录/家目录'],
  ['rm-root2', /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+\/(\s|$)/i, '递归强删根目录'],
  ['del-system', /\b(remove-item|del|erase|rd|rmdir)\b[^\n]*\b(c:\\windows|c:\\program files|c:\\programdata|c:\\)/i, '删除系统目录'],
  ['format', /\bformat\s+[a-z]:/i, '格式化磁盘'],
  ['mkfs', /\bmkfs(\.\w+)?\b/i, '创建文件系统（会清盘）'],
  ['dd-dev', /\bdd\b[^\n]*\bof=\/dev\//i, 'dd 直写块设备'],
  ['diskpart-clean', /\bdiskpart\b[\s\S]*\bclean\b/i, 'diskpart clean 清盘'],
  ['bcdboot', /\bbcdedit\b|\bbcdboot\b/i, '修改启动配置'],

  // —— fork 炸弹 / 资源耗尽 ——
  ['forkbomb', /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, 'bash fork 炸弹'],
  ['forkbomb2', /while\s*\(\s*true\s*\)\s*\{\s*start\b/i, '无限起进程'],

  // —— 管道直执行（下载即运行） ——
  ['curl-pipe', /\b(curl|wget)\b[^\n|]*\|\s*(ba|z|k)?sh\b/i, '下载内容直接管道到 shell'],
  ['iwr-iex', /\b(iwr|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*(iex|invoke-expression)\b/i, 'PowerShell 下载即执行'],
  ['iex-string', /\b(iex|invoke-expression)\b[^\n]*\b(frombase64string|downloadstring)\b/i, 'PowerShell 解码后执行'],

  // —— 反向 shell / 外联 ——
  ['revshell', /\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\b|\bbash\s+-i\s+>&\s*\/dev\/tcp\//i, '反弹 shell'],
  ['tcp-redirect', /\b(telnet|nc)\b[^\n]*\b(22|23|3389|6379|27017)\b[^\n]*\|\s*(ba)?sh/i, '内网管道执行'],

  // —— 账号 / 权限 / 计划任务（自我提权与持久化） ——
  ['user-add', /\bnet\s+user\s+\S+\s+\S+\s+\/add\b|\bnet\s+localgroup\s+administrators\s+\S+\s+\/add\b/i, '添加账号/提权'],
  ['reg-run', /\breg\s+add\b[^\n]*\\run\b/i, '写启动项（持久化）'],
  ['schtasks-create', /\bschtasks\b[^\n]*\/create\b/i, '创建计划任务（持久化）'],
  ['service-create', /\bsc(\.exe)?\s+create\b/i, '创建系统服务（持久化）'],
  ['seize', /\btakeown\b|\bicacls\b[^\n]*\/grant\b[^\n]*everyone/i, '夺取所有权/放开权限'],

  // —— 关机重启 ——
  ['power', /\bshutdown\b|\breboot\b|\bhalt\b|\bpoweroff\b/i, '关机/重启'],
];

/** 需要二次确认的「外联」模式（默认放行，但记录，便于审计追踪） */
const NOTICE = [
  ['ssh-out', /\bssh\s+\S+@/i],
  ['scp', /\bscp\b|\brsync\b/i],
  ['http-post', /\b(curl|iwr|invoke-webrequest)\b[^\n]*(-X\s*POST|--data|-d\s|-InFile|-Body)/i],
  ['pip-npm-install', /\b(pip|pip3|npm|pnpm|yarn)\b\s+(install|add)\b/i],
];

export function inAllowedRoot(p) {
  if (!p) return false;
  const low = String(p).toLowerCase().replace(/\//g, '\\');
  return ALLOWED_ROOTS.some((r) => low === r.toLowerCase() || low.startsWith(r.toLowerCase().replace(/\\$/, '') + '\\'));
}

/**
 * 检查一条命令能否执行
 * @param {string} command
 * @param {string} workdir
 * @returns {{allow:boolean, rule?:string, reason?:string, notices:string[], audit:object}}
 */
export function checkCommand(command, workdir) {
  const cmd = String(command || '');
  const wd = String(workdir || '');
  const audit = { at: new Date().toISOString(), cwd: wd, len: cmd.length, head: cmd.slice(0, 200), notices: [] };

  // ① 工作目录必须在允许根内
  if (wd && !inAllowedRoot(wd)) {
    return { allow: false, rule: 'cwd-outside', reason: `工作目录不在允许根内：${wd}`, notices: [], audit };
  }

  // ② 系统目录不能被当作操作目标（写/删）
  const low = cmd.toLowerCase();
  for (const d of SYSTEM_DIRS) {
    if (low.includes(d) && /\b(rm|del|erase|rd|rmdir|move|mv|copy|cp|>|>>)\b/.test(low)) {
      return { allow: false, rule: 'sysdir-write', reason: `命令试图读写系统目录：${d}`, notices: [], audit };
    }
  }

  // ③ 黑名单
  for (const [id, re, why] of DENY) {
    if (re.test(cmd)) {
      return { allow: false, rule: id, reason: `命中危险命令规则「${id}」：${why}`, notices: [], audit };
    }
  }

  // ④ 外联/安装类：放行但记审计
  for (const [id, re] of NOTICE) if (re.test(cmd)) audit.notices.push(id);

  return { allow: true, notices: audit.notices, audit };
}

/** 供 worker 提示词用：把规则摘要成一句话，告诉模型别怎么写 */
export function denyRulesHint() {
  return DENY.map(([id, , why]) => `${id}(${why})`).join('、');
}
