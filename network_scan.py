#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
network_scan.py — فحص بسيط للأجهزة المتصلة بشبكة محلية.

يستخدم المكتبة القياسية فقط (لا يحتاج nmap ولا صلاحيات روت):
- يجرّب الاتصال بمنافذ شائعة (22, 80, 443) لمعرفة إن كان المضيف حيّاً.
- يرسل ping واحداً لكل عنوان (إن توفّر أمر ping في النظام).
- يحاول معرفة اسم المضيف (hostname) إن أمكن.

الاستعمال:
    python network_scan.py                # الافتراضي: 192.168.1.0/24
    python network_scan.py 192.168.1.0/24
    python network_scan.py 127.0.0.1/32    # للتجربة على هذا الجهاز فقط

تحذير: افحص شبكتك أنت فقط، وليس شبكة غيرك.
"""

import argparse
import ipaddress
import platform
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

# منافذ شائعة: SSH, HTTP, HTTPS — الاتصال بأي واحد منها يكفي لإثبات أن الجهاز حي
COMMON_PORTS = (22, 80, 443)
TIMEOUT = 0.7


def ping_ok(ip: str) -> bool:
    """يرسل ping واحداً ويعيد True إن ردّ المضيف."""
    count_flag = "-n" if platform.system() == "Windows" else "-c"
    timeout_flag = "-w" if platform.system() == "Windows" else "-W"
    try:
        result = subprocess.run(
            ["ping", count_flag, "1", timeout_flag, "1", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        return result.returncode == 0
    except Exception:
        return False


def port_open(ip: str, port: int) -> bool:
    """يجرّب فتح اتصال TCP قصيراً على منفذ معيّن."""
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT):
            return True
    except Exception:
        return False


def resolve_hostname(ip: str) -> str:
    """يعيد اسم المضيف إن أمكن، وإلا يعيد '-'."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "-"


def check_host(ip: str) -> dict | None:
    """يفحص مضيفاً واحداً ويعيد معلوماته إن كان حيّاً، وإلا None."""
    alive = ping_ok(ip)
    open_ports = []
    for port in COMMON_PORTS:
        if port_open(ip, port):
            open_ports.append(port)
            alive = True
    if not alive:
        return None
    return {
        "ip": ip,
        "hostname": resolve_hostname(ip),
        "ports": open_ports,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="فحص الأجهزة الحية في شبكة محلية (شبكتك أنت فقط)."
    )
    parser.add_argument(
        "network",
        nargs="?",
        default="192.168.1.0/24",
        help="نطاق الشبكة، مثال: 192.168.1.0/24 (الافتراضي)",
    )
    args = parser.parse_args()

    try:
        network = ipaddress.ip_network(args.network, strict=False)
    except ValueError as exc:
        print(f"خطأ: نطاق الشبكة غير صحيح: {exc}")
        return 2

    hosts = list(network.hosts())
    print(f"أفحص الشبكة {network} ({len(hosts)} عنواناً)...")
    print("-" * 50)

    live = []
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(check_host, str(ip)): str(ip) for ip in hosts}
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                live.append(result)

    live.sort(key=lambda h: ipaddress.ip_address(h["ip"]))

    if not live:
        print("لا توجد أجهزة حيّة في هذا النطاق.")
    else:
        print(f"{'IP':<16} {'اسم المضيف':<30} المنافذ المفتوحة")
        for host in live:
            ports = ", ".join(str(p) for p in host["ports"]) or "-"
            print(f"{host['ip']:<16} {host['hostname']:<30} {ports}")

    print("-" * 50)
    print(f"النتيجة: {len(live)} جهازاً حيّاً من أصل {len(hosts)} عنواناً.")
    if live:
        print("تأكد أنك تعرف كل جهاز ظهر هنا؛ أي جهاز غريب أخبرني بعنوانه أولاً.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
