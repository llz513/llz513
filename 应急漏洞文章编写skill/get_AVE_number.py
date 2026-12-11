import argparse
import json
import os
import sys
from datetime import datetime

import requests


DEFAULT_URL = "https://sdk.tip.asiainfo-sec.com/api/v1/vuln/rules_upload"


def valid_date(value: str) -> str:
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise argparse.ArgumentTypeError("日期必须为 YYYY-MM-DD 格式") from exc
    return value


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="申请漏洞情报平台 AVE 编号")
    parser.add_argument("--rule-id", required=True, help="DPI 自定义规则编号")
    parser.add_argument("--vuln-name", required=True, help="漏洞名称")
    parser.add_argument(
        "--vuln-description",
        help="漏洞描述；默认与漏洞名称相同",
    )
    parser.add_argument("--name-cn", help="漏洞中文名称；默认与漏洞名称相同")
    parser.add_argument("--name-en", help="漏洞英文名称")
    parser.add_argument(
        "--description-cn",
        help="漏洞中文描述；默认取 --vuln-description 或漏洞名称",
    )
    parser.add_argument("--description-en", help="漏洞英文描述")
    parser.add_argument("--risk", default="高危", help="风险级别，默认：高危；平台枚举值为 严重/高危/中危/低危，不接受「高风险」等表述")
    parser.add_argument("--date", required=True, type=valid_date, help="支持日期 YYYY-MM-DD")
    parser.add_argument(
        "--url",
        default=os.environ.get("ASIAINFO_AVE_API_URL", DEFAULT_URL),
        help="申请接口地址；默认可由 ASIAINFO_AVE_API_URL 覆盖",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅输出请求体，不发送请求",
    )
    return parser.parse_args()


def build_payload(args: argparse.Namespace) -> list[dict]:
    return [
        {
            "type": "dpi_custom",
            "rule_id": args.rule_id,
            "vuln_id": "",
            "vuln_name": args.vuln_name,
            "vuln_description": args.vuln_description or args.vuln_name,
            "risk": args.risk,
            "create_time": args.date,
            "update_time": args.date,
            "release_status": 1,
            "release_version": args.date,
            "release_time": "",
            "name_cn": args.name_cn or args.vuln_name,
            "description_cn": args.description_cn or args.vuln_description or args.vuln_name,
            "name_en": args.name_en or "",
            "description_en": args.description_en or "",
        }
    ]


def main() -> int:
    args = parse_args()
    payload = build_payload(args)

    if args.dry_run:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    api_key = os.environ.get("ASIAINFO_TI_API_KEY")
    if not api_key:
        print("错误：未设置环境变量 ASIAINFO_TI_API_KEY", file=sys.stderr)
        return 2

    try:
        response = requests.post(
            args.url,
            headers={"X-API-KEY": api_key},
            json=payload,
            timeout=30,
        )
    except requests.RequestException as exc:
        print(f"AVE 编号申请失败：{exc}", file=sys.stderr)
        return 1

    if response.status_code >= 400:
        # 平台 4xx 响应体 message 含具体非法字段（如 risk 枚举值），必须打印以便定位
        print(f"AVE 编号申请失败：HTTP {response.status_code} {response.text}", file=sys.stderr)
        return 1

    print(response.status_code)
    try:
        print(json.dumps(response.json(), ensure_ascii=False, indent=2))
    except ValueError:
        print(response.text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())