// 研判报告生成后自动发飞书（2026-12-03）
// 用法：node send-judge-report.mjs <任务目录名>
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const jobDir = path.join('E:\\AI-应急响应\\任务\\应急漏洞响应开发', process.argv[2]);
const userOpenId = 'ou_8a43285a73773ef12f8d936febe6f569';   // 王蓉
const reportPath = [path.join(jobDir, 'artifacts', '01-judge', '研判报告.md')];
const maxWaitMin = 40;

function send(markdown) {
  const tmp = path.join('E:\\AI\\tmp', 'judge-report-msg.md');
  fs.writeFileSync(tmp, markdown, 'utf8');
  // Windows 下 lark-cli 是 .cmd 包装，execFileSync 直接调名字会 ENOENT
  const larkBin = process.env.LARK_CLI_BIN || 'C:\\Users\\xiaowang\\AppData\\Roaming\\npm\\lark-cli.cmd';
  const out = execFileSync(larkBin, ['im', '+messages-send', '--user-id', userOpenId, '--markdown', '@' + tmp, '--as', 'bot'], { encoding: 'utf8', timeout: 60000, shell: false });
  return out;
}

let sent = false;
for (let i = 0; i < maxWaitMin * 2; i++) {
  const st = JSON.parse(fs.readFileSync(path.join(jobDir, 'status.json'), 'utf8').replace(/^\uFEFF/, ''));
  const judge = st.steps[0];
  const f = reportPath.find(p => fs.existsSync(p));
  if (f && !sent) {
    const md = fs.readFileSync(f, 'utf8');
    console.log(`[${new Date().toLocaleTimeString('zh-CN')}] 报告已生成 ${(md.length / 1024).toFixed(1)}KB，准备发送`);
    // 飞书 markdown 单条建议 < 12000 字符，超了截断并提示
    let body = md;
    if (body.length > 11000) {
      body = body.slice(0, 11000) + `\n\n---\n> ⚠️ 报告共 ${md.length} 字符，此处截断。完整版：\`${f}\``;
    }
    const header = `**任务**：${st.title}\n**研判结论**：${(judge.note || '').split('｜')[0]}\n\n---\n\n`;
    try {
      const r = send(header + body);
      console.log('发送结果:', String(r).slice(0, 200));
      sent = true;
    } catch (e) {
      console.log('发送失败:', String(e.message || e).slice(0, 300));
    }
    break;
  }
  if (judge.status === 'failed') { console.log('judge 步失败：', judge.note); break; }
  await new Promise(r => setTimeout(r, 30000));
}
if (!sent) console.log('未发送（报告未生成或发送失败）');
