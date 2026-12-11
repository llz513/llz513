FROM python:3.11-slim

ARG MERCURY_VERSION=3.2.3

RUN pip install --no-cache-dir "mercury==${MERCURY_VERSION}" websocket-client

WORKDIR /app

# 一个最小示例 notebook，让 mercury 有内容可发布
RUN printf '{"cells":[{"cell_type":"code","execution_count":null,"metadata":{},"outputs":[],"source":["import mercury as mr\n","app = mr.App(title=\\"CVE-2026-111057 lab\\")\n","mr.Md(\\"# lab\\")"]}],"metadata":{"kernelspec":{"display_name":"Python 3","language":"python","name":"python3"},"language_info":{"name":"python","version":"3.11"}},"nbformat":4,"nbformat_minor":5}' > /app/demo.ipynb

EXPOSE 8323

# Mercury v3 无 run 子命令；容器内 root 运行需 --allow-root（已在 10.22.16.81 实测）
CMD ["mercury", "--ip=0.0.0.0", "--port=8323", "--working-dir=/app", "--allow-root"]
