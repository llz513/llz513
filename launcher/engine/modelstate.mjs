// engine/modelstate.mjs — 模型真实状态（2026-12-03）
//
// 解决的问题：前端「● 可用」原来只表示「熔断器没开」，跟真实可用性无关：
//   ① 进程重启 → 熔断器清空 → 额度耗尽的模型照样显示可用
//   ② 从没测试过的 profile 也显示可用
//   ③ 「测试连接」结果只显示在弹窗里，不落盘、不参与状态
//
// 这里把「真实状态」持久化到 models-state.json，来源有三：
//   a) 余额探测（DeepSeek 有 /user/balance，余额 0 直接判定额度耗尽）
//   b) 主动测试（真实生成 200 token 并校验内容，不看超时看结果）
//   c) 真实调用（worker 每次 failover 都回写最后一次错误）
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dir = path.dirname(fileURLToPath(import.meta.url));
const STATE_FILE = path.join(__dir, '..', 'models-state.json');

function readAll() {
  try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8').replace(/^\uFEFF/, '')); } catch { return {}; }
}
function writeAll(o) {
  try {
    const tmp = STATE_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(o, null, 2), 'utf8');
    fs.renameSync(tmp, STATE_FILE);
  } catch {}
}

export function getState(name) {
  return readAll()[name] || {};
}

export function patchState(name, patch) {
  const all = readAll();
  all[name] = { ...(all[name] || {}), ...patch, updatedAt: new Date().toISOString() };
  writeAll(all);
  return all[name];
}

export function allStates() {
  return readAll();
}

/** 从 baseUrl 推导余额接口（DeepSeek 兼容路径在根：/user/balance） */
function balanceUrl(baseUrl) {
  const b = String(baseUrl || 'https://api.deepseek.com/v1').replace(/\/+$/, '');
  if (/api\.deepseek\.com/.test(b)) return b.replace(/\/v1$/, '') + '/user/balance';
  return null;   // 其它厂商暂无统一余额接口
}

/**
 * 探测余额（只看结果，不看超时）
 * @returns {{supported:boolean, available?:boolean, balance?:string, currency?:string, err?:string, ms:number}}
 */
export async function probeBalance({ baseUrl, apiKey, timeoutMs = 15000 }) {   // 批量探测 15s；单次「测试连接」由调用方显式传 0 = 不超时
  const url = balanceUrl(baseUrl);
  if (!url) return { supported: false, ms: 0, err: '该厂商无统一余额接口，靠真实调用判定' };
  const t0 = Date.now();
  try {
    const ctrl = new AbortController();
    const timer = (Number(timeoutMs) > 0) ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    const r = await fetch(url, { headers: { Authorization: 'Bearer ' + apiKey }, signal: ctrl.signal });
    if (timer) clearTimeout(timer);
    const txt = await r.text();
    let j = null; try { j = JSON.parse(txt); } catch {}
    const ms = Date.now() - t0;
    if (r.status === 401 || r.status === 403) return { supported: true, available: false, err: 'API Key 无效', ms };
    if (!j) return { supported: true, available: r.ok, err: r.ok ? '' : txt.slice(0, 120), ms };
    const info = (j.balance_infos || [])[0] || {};
    return {
      supported: true,
      available: j.is_available !== false,
      balance: info.total_balance,
      currency: info.currency || 'CNY',
      ms,
    };
  } catch (e) {
    return { supported: true, available: null, err: String(e.message || e).slice(0, 160), ms: Date.now() - t0 };
  }
}

/** 综合判定一个 profile 的展示状态 */
export function deriveStatus(name, profile, breaker) {
  const st = getState(name);
  const now = Date.now();
  if (breaker && breaker.open && breaker.openUntil > now) {
    return { level: 'broken', text: `熔断至 ${new Date(breaker.openUntil).toLocaleTimeString('zh-CN').slice(0, 5)}`, detail: st.lastRealErr || st.lastTestErr || '' };
  }
  if (st.balance !== undefined && st.balance !== null && Number(st.balance) <= 0) {
    return { level: 'exhausted', text: '额度耗尽', detail: `余额 ${st.balance} ${st.currency || ''}` };
  }
  const lastReal = st.lastRealOk === false && st.lastRealAt;
  if (lastReal) {
    const ago = Math.round((now - Date.parse(st.lastRealAt)) / 60000);
    if (ago <= 30) return { level: 'error', text: `${ago}分钟前调用失败`, detail: st.lastRealErr || '' };
  }
  if (st.lastTestOk === true) {
    const bal = st.balance !== undefined && st.balance !== null ? ` · 余 ${st.balance} ${st.currency || ''}` : '';
    return { level: 'ok', text: '可用', detail: (st.lastTestAt || '') + bal };
  }
  if (st.lastTestOk === false) {
    const err = String(st.lastTestErr || '');
    // 把常见错误翻译成人话，别让用户看 429 JSON
    let text = '上次测试失败';
    if (/429|quota|exceed|rate.?limit|too many/i.test(err)) text = '额度/限流耗尽';
    else if (/402|balance|insufficient/i.test(err)) text = '额度耗尽';
    else if (/401|403|invalid.?api.?key|unauthor|forbidden/i.test(err)) text = 'Key 无效';
    else if (/timeout|timed out|ETIMEDOUT|abort/i.test(err)) text = '响应超时';
    else if (/500|502|503|504/.test(err)) text = '服务端错误';
    return { level: 'error', text, detail: err.slice(0, 160) };
  }
  return { level: 'unknown', text: '未测试', detail: '点「测试连接」做真实生成验证' };
}

/** 启动时批量探测（异步，不阻塞主流程） */
export async function probeAll(profiles, { onResult } = {}) {
  const out = [];
  for (const p of profiles) {
    const r = await probeBalance({ baseUrl: p.baseUrl, apiKey: p.apiKey });
    if (r.supported) {
      patchState(p.name, {
        balance: r.balance !== undefined ? Number(r.balance) : null,
        currency: r.currency,
        balanceAt: new Date().toISOString(),
        balanceAvailable: r.available,
        balanceErr: r.err || '',
      });
    } else {
      patchState(p.name, { balanceSupported: false });
    }
    out.push({ name: p.name, ...r });
    onResult && onResult({ name: p.name, ...r });
  }
  return out;
}
