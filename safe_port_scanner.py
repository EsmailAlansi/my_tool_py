#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import random
import socket
import sys
import threading
import time
from queue import Queue


class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}


class PortScanner:
    def __init__(self, target, ports, threads=50, timeout=1.0, delay=0.02):
        self.target = target
        self.ports = ports
        self.total_ports = len(ports)
        self.threads_count = min(threads, self.total_ports)
        self.timeout = timeout
        self.delay = delay
        self.ip = None

        self.print_lock = threading.Lock()
        self.results_lock = threading.Lock()
        self.results = []
        self.state = {
            "scanned": 0,
            "timeouts": 0,
            "refused": 0,
            "errors": 0,
            "aborted": False,
        }

    def resolve_target(self):
        try:
            self.ip = socket.gethostbyname(self.target)
            return True
        except socket.gaierror:
            print(f"{Colors.RED}[!] تعذر حل الهدف: {self.target}{Colors.RESET}")
            return False

    def _grab_banner(self, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            sock.connect((self.ip, port))
            sock.send(b"\r\n")
            data = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            if data:
                return data.split('\n')[0][:60]
        except Exception:
            pass
        return ""

    def scan_port(self, port):
        if self.state["aborted"]:
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.ip, port))
            sock.close()

            if result == 0:
                time.sleep(0.05)
                sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock2.settimeout(self.timeout)
                confirm = sock2.connect_ex((self.ip, port))
                sock2.close()

                if confirm != 0:
                    with self.results_lock:
                        self.state["errors"] += 1
                    return

                service = COMMON_PORTS.get(port, "Unknown")
                banner = self._grab_banner(port)

                with self.results_lock:
                    self.results.append((port, service, banner))
                    with self.print_lock:
                        binfo = f" | {Colors.CYAN}{banner}{Colors.RESET}" if banner else ""
                        print(f"\r{Colors.GREEN}[+] البورت {port:>5} مفتوح → {service:<15}{Colors.RESET}{binfo}")
            elif result in (110, 10060):
                with self.results_lock:
                    self.state["timeouts"] += 1
            elif result == 111:
                with self.results_lock:
                    self.state["refused"] += 1
            else:
                with self.results_lock:
                    self.state["errors"] += 1
        except socket.timeout:
            with self.results_lock:
                self.state["timeouts"] += 1
        except Exception:
            with self.results_lock:
                self.state["errors"] += 1
        finally:
            self._update_progress()
            if self.delay > 0:
                time.sleep(random.uniform(0, self.delay))

    def _update_progress(self):
        with self.results_lock:
            self.state["scanned"] += 1
            if self.state["scanned"] == 2000 and self.state["timeouts"] > 1900:
                self.state["aborted"] = True
                with self.print_lock:
                    print(f"\n{Colors.RED}{'=' * 60}{Colors.RESET}")
                    print(f"{Colors.RED}[!] تحذير: 95%+ من الاتصالات انتهت بمهلة!{Colors.RESET}")
                    print(f"{Colors.RED}[!] على الأرجح أنت محظور من السيرفر (Rate Limited).{Colors.RESET}")
                    print(f"{Colors.RED}[!] أوقف الفحص وانتظر 10-30 دقيقة قبل المحاولة.{Colors.RESET}")
                    print(f"{Colors.RED}{'=' * 60}{Colors.RESET}")

            if self.state["scanned"] % 500 == 0 or self.state["scanned"] == self.total_ports:
                pct = self.state["scanned"] / self.total_ports * 100
                filled = int(30 * self.state["scanned"] / self.total_ports)
                bar = '█' * filled + '░' * (30 - filled)
                with self.print_lock:
                    print(
                        f"\r{Colors.YELLOW}[{bar}] {pct:5.1f}% ({self.state['scanned']}/{self.total_ports}) "
                        f"| open={len(self.results)} timeout={self.state['timeouts']}{Colors.RESET}",
                        end='',
                        flush=True
                    )

    def _worker(self, queue):
        while True:
            port = queue.get()
            if port is None:
                break
            if self.state["aborted"]:
                queue.task_done()
                continue
            self.scan_port(port)
            queue.task_done()

    def run(self):
        if not self.resolve_target():
            sys.exit(1)

        print(f"{Colors.BOLD}🔍 Port Scanner (Safe Mode){Colors.RESET}")
        print(f"{Colors.BLUE}[*] الهدف: {self.target} → {self.ip}{Colors.RESET}")
        print(f"{Colors.BLUE}[*] البورتات: {self.total_ports} | الخيوط: {self.threads_count} | المهلة: {self.timeout}s{Colors.RESET}")
        print(f"{Colors.YELLOW}{'─' * 60}{Colors.RESET}")

        start = time.time()
        queue = Queue()

        threads = [
            threading.Thread(target=self._worker, args=(queue,), daemon=True)
            for _ in range(self.threads_count)
        ]
        for t in threads:
            t.start()

        for p in self.ports:
            if self.state["aborted"]:
                break
            queue.put(p)
        queue.join()

        for _ in threads:
            queue.put(None)

        elapsed = time.time() - start
        print(f"\n{Colors.YELLOW}{'─' * 60}{Colors.RESET}")
        print(f"{Colors.GREEN}[✓] اكتمل في {elapsed:.2f}s{Colors.RESET}")
        print(f"    مفتوح: {len(self.results)} | مهلة: {self.state['timeouts']} | مرفوض: {self.state['refused']} | أخطاء: {self.state['errors']}")

        if self.state["aborted"]:
            print(f"{Colors.RED}[!] تم الإيقاف مبكراً بسبب مؤشرات حظر{Colors.RESET}")
            sys.exit(2)

        if self.results:
            print(f"\n{Colors.CYAN}📋 البورتات المفتوحة:{Colors.RESET}")
            for port, service, banner in sorted(self.results):
                print(f"  {Colors.GREEN}{port:<6}{Colors.RESET}{service:<18}{banner}")
        else:
            print(f"{Colors.YELLOW}[!] لا بورتات مفتوحة - تأكد أنك غير محظور{Colors.RESET}")


def parse_ports(args):
    if args.top:
        return sorted(COMMON_PORTS.keys())
    if args.full:
        return list(range(1, 65536))
    if '-' in args.ports:
        a, b = map(int, args.ports.split('-'))
        return list(range(a, b + 1))
    return [int(p) for p in args.ports.split(',')]


def main():
    parser = argparse.ArgumentParser(description="Port Scanner - آمن ضد الحظر")
    parser.add_argument("target", help="الهدف (IP أو نطاق)")
    parser.add_argument("-p", "--ports", default="1-1024", help="نطاق البورتات (مثال: 80,443 أو 1-1000)")
    parser.add_argument("-t", "--threads", type=int, default=50, help="عدد الخيوط (افتراضي 50 - آمن)")
    parser.add_argument("--timeout", type=float, default=1.0, help="المهلة بالثواني (افتراضي 1.0)")
    parser.add_argument("--full", action="store_true", help="فحص جميع البورتات (1-65535)")
    parser.add_argument("--top", action="store_true", help="فحص أشهر البورتات فقط")
    parser.add_argument("--delay", type=float, default=0.02, help="أقصى تأخير عشوائي بين الحزم (ثانية)")
    args = parser.parse_args()

    ports = parse_ports(args)
    scanner = PortScanner(
        target=args.target,
        ports=ports,
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
    )
    scanner.run()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.RED}[!] تم الإيقاف{Colors.RESET}")
        sys.exit(0)