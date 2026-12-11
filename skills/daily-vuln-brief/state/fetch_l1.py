import subprocess, json, sys

out = sys.argv[1] if len(sys.argv) > 1 else "state/l1-messages-raw.json"
params = json.dumps({
    "container_id_type": "chat",
    "container_id": "oc_650e5412e4cda33d972cc8241a3f6b8b",
    "sort_type": "ByCreateTimeDesc",
    "page_size": "50",
})
import shutil
exe = shutil.which("lark-cli.cmd") or shutil.which("lark-cli")
r = subprocess.run(
    [exe, "api", "GET", "/open-apis/im/v1/messages",
     "--params", params, "--format", "json"],
    capture_output=True, text=True, encoding="utf-8")
open(out, "w", encoding="utf-8").write(r.stdout + ("\nERR:" + r.stderr if r.stderr else ""))
print("rc", r.returncode, "stdout_len", len(r.stdout))
