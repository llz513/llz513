import os, sys
sys.path.append(os.environ.get("SD_PLUGIN_DIR", ""))
from sd_vulcheck_util import print_vul
print_vul(["PORT-TEST-0000"], "testapp", "port_test.py", app_path="portability_check", version="3.6.13")