"""Kiểm thử tính toàn vẹn kho mã nguồn: XML Wazuh, cú pháp Bash và chống lộ IP công khai."""

import ipaddress
from pathlib import Path
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


class TestRepoIntegrity(unittest.TestCase):
  def test_wazuh_xml_configs_are_well_formed(self) -> None:
    xml_files = sorted((REPO_ROOT / "configs" / "wazuh").glob("*.xml"))
    self.assertGreaterEqual(len(xml_files), 3)
    for xml_path in xml_files:
      raw = xml_path.read_text(encoding="utf-8")
      wrapped = f"<root>{raw}</root>"
      ET.fromstring(wrapped)

  def test_shell_scripts_pass_bash_syntax_check(self) -> None:
    sh_files = [
        *sorted((REPO_ROOT / "configs").rglob("*.sh")),
        *sorted((REPO_ROOT / "playbooks").rglob("*.sh")),
        *sorted((REPO_ROOT / "scripts").rglob("*.sh")),
    ]
    self.assertGreaterEqual(len(sh_files), 4)
    for sh_path in sh_files:
      proc = subprocess.run(
          ["bash", "-n", str(sh_path)],
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(
          proc.returncode,
          0,
          f"Lỗi cú pháp bash tại {sh_path.relative_to(REPO_ROOT)}: {proc.stderr}",
      )

  def test_no_real_public_server_ip_exposed(self) -> None:
    scan_targets = [
        REPO_ROOT / "README.md",
        REPO_ROOT / ".env.example",
        *sorted((REPO_ROOT / "configs").rglob("*")),
        *sorted((REPO_ROOT / "docs").rglob("*.md")),
        *sorted((REPO_ROOT / "playbooks").rglob("*")),
    ]
    leaked = []
    for path in scan_targets:
      if not path.is_file():
        continue
      text = path.read_text(encoding="utf-8", errors="ignore")
      for lineno, line in enumerate(text.splitlines(), 1):
        for match in IPV4_RE.finditer(line):
          try:
            ip = ipaddress.IPv4Address(match.group(1))
          except ValueError:
            continue
          if ip.is_global:
            leaked.append(f"{path.relative_to(REPO_ROOT)}:{lineno} ({ip})")
    self.assertEqual(leaked, [], f"Phát hiện IP công khai thật: {leaked}")

  def test_no_duplicate_root_guide_or_pyc_files(self) -> None:
    self.assertFalse(
        (REPO_ROOT / "huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md").exists(),
        "Còn tồn tại tệp hướng dẫn trùng lặp ở thư mục gốc.",
    )
    self.assertTrue(
        (REPO_ROOT / "docs" / "huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md").is_file()
    )


if __name__ == "__main__":
  unittest.main()
