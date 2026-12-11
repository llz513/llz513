import os, sys
sys.path.append(os.environ.get("SD_PLUGIN_DIR", ""))
from sd_vulcheck_util import print_vul
print_vul(["PORT-TEST-WIN"], "testapp", "port_test_win.py", app_path="portability_check_win", version="3.3.5")