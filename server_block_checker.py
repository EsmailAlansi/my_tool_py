#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import http.client
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime


class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    RESET = '\033[0m'
    BOLD = '\033[1m'


class BlockChecker:
    def __init__(self, target, port=None, timeout=10, user_agent=None):
        self.target = target
        self.timeout = timeout
        self.user_agent = user_agent or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
        self.is_https = False
        self.host = target
        self.path = "/"
        self.port = port
        self._parse_target()

    def _parse_target(self):
        t = self.target.strip()
        if t.startswith("https://"):
            self.is_https = True
            t = t[8:]
        elif t.startswith("http://"):
            self.is_https = False
            t = t[7:]
        else:
            self.is_https = True

        if "/" in t:
            self.host, path = t.split("/", 1)
            self.path = "/" + path
        else:
            self.host = t

        if ":" in self.host:
            h, p = self.host.split(":", 1)
            self.host = h
            try:
                self.port = int(p)
            except ValueError:
                pass

        if self.port is None:
            self.port = 443 if self.is_https else 80

    def check_dns(self):
        print(f"{Colors.BLUE}[*] فحص DNS...{Colors.RESET}")
        try:
            ips = socket.gethostbyname_ex(self.host)
            ip_list = ips[2]
            print(f"    {Colors.GREEN}[✓] DNS يعمل: {', '.join(ip_list)}{Colors.RESET}")
            return True, ip_list
        except socket.gaierror as e:
            print(f"    {Colors.RED}[✗] فشل DNS: {e}{Colors.RESET}")
            return False, []

    def check_tcp_connection(self):
        print(f"{Colors.BLUE}[*] فحص الاتصال TCP على البورت {self.port}...{Colors.RESET}")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            start = time.time()
            result = sock.connect_ex((self.host, self.port))
            elapsed = (time.time() - start) * 1000
            sock.close()

            if result == 0:
                print(f"    {Colors.GREEN}[✓] الاتصال ناجح ({elapsed:.0f}ms){Colors.RESET}")
                return True, "connected"
            elif result == 111:
                print(f"    {Colors.RED}[✗] الاتصال مرفوض (Connection Refused){Colors.RESET}")
                return False, "refused"
            elif result in (110, 10060):
                print(f"    {Colors.YELLOW}[!] انتهت المهلة (Timeout) - قد يكون حظراً{Colors.RESET}")
                return False, "timeout"
            else:
                print(f"    {Colors.RED}[✗] فشل الاتصال (رمز: {result}){Colors.RESET}")
                return False, "error"
        except socket.timeout:
            print(f"    {Colors.YELLOW}[!] انتهت المهلة - مؤشر محتمل على حظر{Colors.RESET}")
            return False, "timeout"
        except Exception as e:
            print(f"    {Colors.RED}[✗] خطأ: {e}{Colors.RESET}")
            return False, "error"

    def check_tls(self):
        if not self.is_https:
            print(f"{Colors.BLUE}[*] تخطي فحص TLS (اتصال غير مشفر){Colors.RESET}")
            return True

        print(f"{Colors.BLUE}[*] فحص TLS/SSL...{Colors.RESET}")
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                    version = ssock.version()
                    cipher = ssock.cipher()
                    print(f"    {Colors.GREEN}[✓] TLS يعمل | الإصدار: {version}{Colors.RESET}")
                    print(f"    {Colors.GREEN}[✓] التشفير: {cipher[0]}{Colors.RESET}")
                    return True
        except ssl.SSLError as e:
            print(f"    {Colors.YELLOW}[!] خطأ TLS: {e}{Colors.RESET}")
            return False
        except Exception as e:
            print(f"    {Colors.RED}[✗] فشل TLS: {e}{Colors.RESET}")
            return False

    def check_http_request(self):
        print(f"{Colors.BLUE}[*] إرسال طلب HTTP...{Colors.RESET}")
        scheme = "https" if self.is_https else "http"
        url = f"{scheme}://{self.host}:{self.port}{self.path}"

        req = urllib.request.Request(url, headers={
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "identity",
            "Connection": "close",
        })

        ctx = None
        if self.is_https:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        start = time.time()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                elapsed = (time.time() - start) * 1000
                status = resp.status
                headers = resp.headers
                body = resp.read(1024 * 50)
                print(f"    {Colors.GREEN}[✓] استجابة HTTP: {status} ({elapsed:.0f}ms){Colors.RESET}")
                self._analyze_response(status, headers, body, elapsed)
                return True, status, headers, body
        except urllib.error.HTTPError as e:
            elapsed = (time.time() - start) * 1000
            body = e.read(1024 * 50) if e.fp else b""
            print(f"    {Colors.YELLOW}[!] استجابة HTTP: {e.code} ({elapsed:.0f}ms){Colors.RESET}")
            self._analyze_response(e.code, e.headers, body, elapsed)
            return True, e.code, e.headers, body
        except urllib.error.URLError as e:
            print(f"    {Colors.RED}[✗] فشل الاتصال: {e.reason}{Colors.RESET}")
            return False, None, None, b""
        except socket.timeout:
            print(f"    {Colors.RED}[✗] انتهت المهلة - حظر محتمل{Colors.RESET}")
            return False, None, None, b""
        except Exception as e:
            print(f"    {Colors.RED}[✗] خطأ: {e}{Colors.RESET}")
            return False, None, None, b""

    def _analyze_response(self, status, headers, body, elapsed_ms):
        indicators = []
        text = body.decode("utf-8", errors="ignore").lower()

        if status == 403:
            indicators.append("رمز 403 Forbidden - قد يكون حظراً من WAF")
        elif status == 429:
            indicators.append("رمز 429 Too Many Requests - تجاوزت حد الطلبات (Rate Limited)")
        elif status == 503:
            indicators.append("رمز 503 Service Unavailable - قد يكون حظراً مؤقتاً")
        elif status == 401:
            indicators.append("رمز 401 Unauthorized - يتطلب مصادقة")
        elif 400 <= status < 500 and status not in (403, 429, 401, 404):
            indicators.append(f"رمز عميل {status} - راجع التفاصيل")

        hdr_lower = {k.lower(): v for k, v in headers.items()}
        waf_headers = {
            "cf-ray": "Cloudflare",
            "cf-cache-status": "Cloudflare",
            "x-sucuri-id": "Sucuri",
            "x-sucuri-cache": "Sucuri",
            "x-akamai-transformed": "Akamai",
            "x-azure-ref": "Azure Front Door",
            "x-cdn": "CDN",
            "x-iinfo": "Imperva Incapsula",
            "x-cache": "CDN Cache",
        }
        for h, name in waf_headers.items():
            if h in hdr_lower:
                indicators.append(f"WAF/CDN detected: {name} ({h})")

        server = hdr_lower.get("server", "")
        if any(s in server.lower() for s in ("cloudflare", "sucuri", "akamai", "incapsula", "barracuda")):
            indicators.append(f"Server header يشير إلى WAF: {server}")

        if "retry-after" in hdr_lower:
            indicators.append(f"Retry-After: {hdr_lower['retry-after']} (Rate limit)")

        block_keywords = [
            "access denied", "blocked", "forbidden", "you have been blocked",
            "your ip has been blocked", "firewall", "security check",
            "captcha", "rate limit", "too many requests", "unusual traffic",
            "cloudflare", "sucuri", "incapsula", "bot detection",
            "request blocked", "access restricted", "ip banned",
        ]
        found_keywords = [kw for kw in block_keywords if kw in text]
        if found_keywords:
            indicators.append(f"كلمات مفتاحية مشبوهة: {', '.join(found_keywords[:5])}")

        if any(k in text for k in ("captcha", "g-recaptcha", "hcaptcha", "cf-challenge")):
            indicators.append("صفحة CAPTCHA مكتشفة - قد تكون حماية من البوتات")

        if indicators:
            print(f"    {Colors.YELLOW}[!] مؤشرات محتملة على حظر/حماية:{Colors.RESET}")
            for ind in indicators:
                print(f"        {Colors.YELLOW}• {ind}{Colors.RESET}")
        else:
            print(f"    {Colors.GREEN}[✓] لا مؤشرات واضحة على حظر{Colors.RESET}")

        if elapsed_ms > 5000:
            print(f"    {Colors.YELLOW}[!] زمن استجابة كبير ({elapsed_ms:.0f}ms) - قد يكون تصفية{Colors.RESET}")

    def check_ip_reputation(self):
        print(f"{Colors.BLUE}[*] فحص سمعة عنوان IP...{Colors.RESET}")
        try:
            ip = socket.gethostbyname(self.host)
        except Exception:
            print(f"    {Colors.RED}[✗] تعذر الحصول على IP{Colors.RESET}")
            return

        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,isp,org,proxy,hosting,query"
            req = urllib.request.Request(url, headers={"User-Agent": "BlockChecker/1.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                data = json.loads(r.read().decode())
                if data.get("status") == "success":
                    print(f"    {Colors.CYAN}IP: {data.get('query')}{Colors.RESET}")
                    print(f"    {Colors.CYAN}البلد: {data.get('country')}{Colors.RESET}")
                    print(f"    {Colors.CYAN}ISP: {data.get('isp')}{Colors.RESET}")
                    if data.get("proxy"):
                        print(f"    {Colors.YELLOW}[!] يُستخدم كـ Proxy/VPN{Colors.RESET}")
                    if data.get("hosting"):
                        print(f"    {Colors.YELLOW}[!] استضافة/داتاسنتر (قد يكون محظوراً){Colors.RESET}")
                else:
                    print(f"    {Colors.YELLOW}[!] خدمة الفحص غير متاحة{Colors.RESET}")
        except Exception as e:
            print(f"    {Colors.YELLOW}[!] تعذر فحص السمعة: {e}{Colors.RESET}")

    def run(self):
        print(f"{Colors.MAGENTA}{Colors.BOLD}{'═' * 60}{Colors.RESET}")
        print(f"{Colors.MAGENTA}{Colors.BOLD}  🛡️  SERVER BLOCK CHECKER{Colors.RESET}")
        print(f"{Colors.MAGENTA}{Colors.BOLD}  التحقق من حظر السيرفر لعنوان IP الخاص بك{Colors.RESET}")
        print(f"{Colors.MAGENTA}{Colors.BOLD}{'═' * 60}{Colors.RESET}")
        print(f"{Colors.CYAN}الهدف: {self.target}{Colors.RESET}")
        print(f"{Colors.CYAN}البروتوكول: {'HTTPS' if self.is_https else 'HTTP'} | البورت: {self.port}{Colors.RESET}")
        print(f"{Colors.CYAN}الوقت: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
        print(f"{Colors.YELLOW}{'─' * 60}{Colors.RESET}\n")

        results = {}
        status = None

        results["dns"], _ = self.check_dns()

        if results["dns"]:
            results["tcp"], _ = self.check_tcp_connection()

            if self.is_https:
                results["tls"] = self.check_tls()
            else:
                results["tls"] = True

            results["http"], status, _, _ = self.check_http_request()
            self.check_ip_reputation()
        else:
            print(f"{Colors.RED}[!] تخطي باقي الفحوصات لعدم توفر DNS{Colors.RESET}")

        print(f"\n{Colors.YELLOW}{'─' * 60}{Colors.RESET}")
        print(f"{Colors.BOLD}📊 الخلاصة النهائية:{Colors.RESET}")
        print(f"{Colors.YELLOW}{'─' * 60}{Colors.RESET}")

        if not results.get("dns"):
            verdict = f"{Colors.RED}[✗] فشل DNS - قد يكون النطاق محظوراً من مزود الخدمة{Colors.RESET}"
        elif not results.get("tcp"):
            verdict = f"{Colors.RED}[✗] فشل الاتصال TCP - مؤشر قوي على حظر IP{Colors.RESET}"
        elif not results.get("http"):
            verdict = f"{Colors.YELLOW}[!] فشل HTTP مع نجاح TCP - قد يكون فلترة على مستوى التطبيق{Colors.RESET}"
        elif status == 403:
            verdict = f"{Colors.RED}[✗] على الأرجح محظور (403 Forbidden){Colors.RESET}"
        elif status == 429:
            verdict = f"{Colors.YELLOW}[!] محظور مؤقتاً (429 Too Many Requests){Colors.RESET}"
        elif status == 200:
            verdict = f"{Colors.GREEN}[✓] السيرفر لا يحظرك - استجابة طبيعية (200){Colors.RESET}"
        elif status is not None:
            verdict = f"{Colors.YELLOW}[!] استجابة غير متوقعة ({status}) - راجع المؤشرات أعلاه{Colors.RESET}"
        else:
            verdict = f"{Colors.YELLOW}[!] نتيجة غير حاسمة - راجع التفاصيل{Colors.RESET}"

        print(f"  {verdict}")
        print(f"{Colors.YELLOW}{'─' * 60}{Colors.RESET}")

        return results


def main():
    parser = argparse.ArgumentParser(
        description="التحقق من حظر السيرفر لعنوان IP الخاص بك",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
أمثلة:
  python check_im_block_or_no.py example.com
  python check_im_block_or_no.py https://example.com/path
  python check_im_block_or_no.py example.com --port 8080
  python check_im_block_or_no.py example.com --timeout 20
  python check_im_block_or_no.py example.com --ua "CustomBot/1.0"
        """
    )
    parser.add_argument("target", help="الهدف (نطاق أو URL)")
    parser.add_argument("--port", type=int, default=None, help="بورت مخصص")
    parser.add_argument("--timeout", type=float, default=10.0, help="المهلة بالثواني (افتراضي 10)")
    parser.add_argument("--ua", "--user-agent", dest="user_agent", default=None, help="User-Agent مخصص")

    args = parser.parse_args()

    checker = BlockChecker(
        target=args.target,
        port=args.port,
        timeout=args.timeout,
        user_agent=args.user_agent,
    )
    try:
        checker.run()
    except KeyboardInterrupt:
        print(f"\n{Colors.RED}[!] تم الإيقاف{Colors.RESET}")
        sys.exit(0)


if __name__ == "__main__":
    main()