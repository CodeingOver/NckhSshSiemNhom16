#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Kịch bản thống kê tự động dữ liệu từ Cowrie Honeypot (Sản phẩm b).

Cách chạy:
    python3 scripts/analyze_cowrie_4weeks.py "tests/fixtures/sample_cowrie.json"
"""

from collections import Counter, defaultdict
from datetime import datetime
import glob
import json
import sys
from typing import Any


def mask_ip(ip: str) -> str:
  """Ẩn danh octet cuối của địa chỉ IPv4 để bảo vệ quyền riêng tư khi báo cáo."""
  parts = ip.split(".")
  if len(parts) == 4:
    return ".".join(parts[:3] + ["xxx"])
  return ip


def collect_metrics(file_pattern: str) -> dict[str, Any]:
  """Đọc các tệp nhật ký Cowrie JSON khớp mẫu và trả về thống kê có cấu trúc."""
  total_sessions: set[str] = set()
  failed_logins = 0
  success_logins = 0
  unique_ips: set[str] = set()
  ip_counter: Counter[str] = Counter()
  user_counter: Counter[str] = Counter()
  pass_counter: Counter[str] = Counter()
  cmd_counter: Counter[str] = Counter()
  proxy_targets: Counter[str] = Counter()
  downloads: list[dict[str, Any]] = []
  weekly_stats: dict[str, dict[str, Any]] = defaultdict(
      lambda: {
          "sessions": set(),
          "failed": 0,
          "success": 0,
          "ips": set(),
          "files": 0,
      }
  )

  for filepath in sorted(glob.glob(file_pattern)):
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
      for line in f:
        line = line.strip()
        if not line:
          continue
        try:
          ev = json.loads(line)
        except json.JSONDecodeError:
          continue

        eventid = ev.get("eventid", "")
        src_ip = ev.get("src_ip")
        session = ev.get("session")
        ts_str = ev.get("timestamp", "")

        week_key = "Unknown"
        if ts_str:
          try:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            week_key = f"Năm {dt.year} - Tuần ISO {dt.isocalendar()[1]:02d}"
          except ValueError:
            pass

        if session:
          total_sessions.add(session)
          weekly_stats[week_key]["sessions"].add(session)
        if src_ip:
          unique_ips.add(src_ip)
          ip_counter[src_ip] += 1
          weekly_stats[week_key]["ips"].add(src_ip)

        if eventid == "cowrie.login.failed":
          failed_logins += 1
          weekly_stats[week_key]["failed"] += 1
          user_counter[ev.get("username", "")] += 1
          pass_counter[ev.get("password", "")] += 1
        elif eventid == "cowrie.login.success":
          success_logins += 1
          weekly_stats[week_key]["success"] += 1
          user_counter[ev.get("username", "")] += 1
          pass_counter[ev.get("password", "")] += 1
        elif eventid == "cowrie.command.input":
          cmd = ev.get("input", "").strip()
          if cmd:
            cmd_counter[cmd] += 1
        elif eventid == "cowrie.direct-tcpip.request":
          dst_ip = ev.get("dst_ip", "")
          dst_port = ev.get("dst_port", "")
          if dst_ip:
            proxy_targets[f"{dst_ip}:{dst_port}"] += 1
        elif eventid == "cowrie.session.file_download":
          weekly_stats[week_key]["files"] += 1
          downloads.append({
              "url": ev.get("url", ""),
              "shasum": ev.get("shasum", ""),
              "outfile": ev.get("outfile", ""),
              "src_ip": src_ip,
          })

  return {
      "total_sessions": total_sessions,
      "failed_logins": failed_logins,
      "success_logins": success_logins,
      "unique_ips": unique_ips,
      "ip_counter": ip_counter,
      "user_counter": user_counter,
      "pass_counter": pass_counter,
      "cmd_counter": cmd_counter,
      "proxy_targets": proxy_targets,
      "downloads": downloads,
      "weekly_stats": dict(weekly_stats),
  }


def parse_logs(file_pattern: str) -> dict[str, Any]:
  """Phân tích và in báo cáo thống kê ra màn hình chuẩn."""
  metrics = collect_metrics(file_pattern)
  weekly_stats = metrics["weekly_stats"]

  print("=" * 75)
  print("1. BẢNG THỐNG KÊ TỔNG QUAN THEO TUẦN QUAN SÁT")
  print("=" * 75)
  print(
      f"{'Chu kỳ':<22} | {'Số phiên':>10} | {'Thất bại':>10} | {'Thành công':>10}"
      f" | {'Mẫu file':>8} | {'IP duy nhất':>11}"
  )
  print("-" * 75)
  for wk, st in sorted(weekly_stats.items()):
    print(
        f"{wk:<22} | {len(st['sessions']):>10} | {st['failed']:>10} |"
        f" {st['success']:>10} | {st['files']:>8} | {len(st['ips']):>11}"
    )
  print("-" * 75)
  print(
      f"{'TOÀN KỲ (TỔNG)':<22} | {len(metrics['total_sessions']):>10} |"
      f" {metrics['failed_logins']:>10} | {metrics['success_logins']:>10} |"
      f" {len(metrics['downloads']):>8} | {len(metrics['unique_ips']):>11}"
  )

  print("\n2. TOP 10 TÀI KHOẢN (USERNAME) BỊ DÒ NHIỀU NHẤT:")
  for u, c in metrics["user_counter"].most_common(10):
    print(f"  - {u or '<rỗng>'}: {c} lượt")

  print("\n3. TOP 10 MẬT KHẨU (PASSWORD) BỊ THỬ NHIỀU NHẤT:")
  for p, c in metrics["pass_counter"].most_common(10):
    print(f"  - {p or '<rỗng>'}: {c} lượt")

  print("\n4. TOP 10 ĐỊA CHỈ IP NGUỒN TẤN CÔNG NHIỀU NHẤT (ĐÃ ẨN DANH OCTET CUỐI):")
  for ip, c in metrics["ip_counter"].most_common(10):
    print(f"  - {mask_ip(ip)}: {c} sự kiện")

  print("\n5. TOP 10 LỆNH HẬU KHAI THÁC (POST-EXPLOITATION COMMANDS):")
  for cmd, c in metrics["cmd_counter"].most_common(10):
    print(f"  - [{c} lần] {cmd[:80]}")

  print("\n6. TOP 10 ĐÍCH SSH PROXY / SMTP BỊ CHẶN:")
  for target, c in metrics["proxy_targets"].most_common(10):
    print(f"  - {target}: {c} lượt")

  print(f"\n7. MẪU TỆP ĐỘC HẠI THU GIỮ ({len(metrics['downloads'])} lượt tải):")
  seen_hashes = set()
  for d in metrics["downloads"]:
    if d["shasum"] and d["shasum"] not in seen_hashes:
      seen_hashes.add(d["shasum"])
      print(f"  - SHA256: {d['shasum']} | Nguồn: {d['url']}")

  return metrics


if __name__ == "__main__":
  pattern = (
      sys.argv[1]
      if len(sys.argv) > 1
      else "tests/fixtures/sample_cowrie.json"
  )
  parse_logs(pattern)
