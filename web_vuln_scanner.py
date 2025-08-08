# Author: Bibin Puri
# Description: Python-based tool designed to identify and analyze web security vulnerabilities.

import requests
import argparse
import threading
import logging
import re
import time
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from colorama import Fore, init
import zapv2
from datetime import datetime
import html
import os
import json
from queue import Queue

init()

logging.basicConfig(filename='vuln_scanner.log', level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

def load_all_payloads(directory="custom_payloads/"):
    all_xss = []
    all_sqli = []
    loaded_filenames = []
    default_xss = ["<script>alert('XSS')</script>", "<img src=x onerror=alert('XSS')>", "javascript:alert('XSS')"]
    default_sqli = ["' OR '1'='1", "' OR '1'='1' --", "' OR SLEEP(5)", "1; DROP TABLE users", "' UNION SELECT NULL"]
    try:
        if os.path.exists(directory) and os.path.isdir(directory):
            for filename in os.listdir(directory):
                file_path = os.path.join(directory, filename)
                if os.path.isfile(file_path):
                    try:
                        with open(file_path, 'r') as f:
                            payloads = json.load(f)
                            if 'xss' in payloads or 'sqli' in payloads:
                                all_xss.extend(payloads.get('xss', []))
                                all_sqli.extend(payloads.get('sqli', []))
                                loaded_filenames.append(filename)
                    except json.JSONDecodeError as e:
                        logging.error(f"Invalid JSON in {filename}: {str(e)}")
                    except Exception as e:
                        logging.error(f"Error reading {filename}: {str(e)}")
            if loaded_filenames:
                total_payloads = len(all_xss) + len(all_sqli)
                logging.info(f"Successfully loaded payloads from: {', '.join(loaded_filenames)}")
                print(f"{Fore.CYAN}[*] Successfully loaded {total_payloads} custom payloads{Fore.RESET}")
                logging.info(f"Successfully loaded {total_payloads} custom payloads")
                return all_xss if all_xss else default_xss, all_sqli if all_sqli else default_sqli, loaded_filenames
    except Exception as e:
        logging.error(f"Error loading payloads from {directory}: {str(e)}")
    return default_xss, default_sqli, loaded_filenames

XSS_PAYLOADS, SQLI_PAYLOADS, LOADED_FILENAMES = load_all_payloads()

SECURITY_HEADERS = [
    "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
    "Strict-Transport-Security", "Referrer-Policy", "Permissions-Policy"
]
MISCONFIG_CHECKS = [
    ("Server", r"Server: (Apache/2\.[0-2]|Nginx/1\.[0-9]|IIS/6\.0|PHP/5\.[0-5])", "Outdated Software"),
    ("Set-Cookie", r"(?i)(?!.*HttpOnly)(?!.*Secure)", "Insecure Cookie"),
    ("X-Powered-By", r".+", "Exposed Server Info"),
    ("X-AspNet-Version", r".+", "Exposed ASP.NET Version")
]

SQLI_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_", r"PostgreSQL.*error", r"ODBC SQL",
    r"sql injection", r"unclosed quotation mark", r"syntax error"
]
DIRECTORY_TRAVERSAL_PAYLOADS = ["../", "../../etc/passwd", "..\\windows\\win.ini"]
OPEN_REDIRECT_PAYLOADS = ["http://malicious.com", "/redirect?to=http://evil.com"]
UPLOAD_TEST_PAYLOAD = "test.php"

VULN_REPORT = []

def validate_url(url):
    """Validate if the provided URL is properly formatted."""
    try:
        result = urlparse(url)
        return all([result.scheme in ['http', 'https'], result.netloc])
    except:
        return False

def generate_report_filename(url):
    """Generate a unique report filename from the URL."""
    domain = urlparse(url).netloc.replace('.', '_')
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{domain}_vuln_report_{timestamp}.html"

class WebVulnScanner:
    def __init__(self, target_url, zap_api_key, max_depth=5, rate_limit=1.0, zap_host='localhost', zap_port=8080, sqli_threshold=4.0):
        self.target_url = target_url
        self.max_depth = max_depth
        self.rate_limit = rate_limit
        self.sqli_threshold = sqli_threshold
        self.baseline_time = 0.0  # To establish normal response time
        self.visited_urls = set()
        self.forms = []
        self.zap = zapv2.ZAPv2(apikey=zap_api_key, proxies={'http': f'http://{zap_host}:{zap_port}', 
                                                          'https': f'http://{zap_host}:{zap_port}'})
        self.session = requests.Session()
        self.lock = threading.Lock()
        self.domain = urlparse(target_url).netloc
        self.request_queue = Queue()
        self.used_payloads = {"xss": [], "sqli": []}

    def crawl(self, url, depth=0):
        """Crawl the website to find URLs and forms with progress."""
        if depth > self.max_depth or url in self.visited_urls:
            return
        with self.lock:
            self.visited_urls.add(url)
        logging.info(f"Crawling: {url} at depth {depth}")
        print(f"{Fore.CYAN}[*] Crawling: {url} (Depth: {depth}){Fore.RESET}")
        try:
            time.sleep(self.rate_limit)
            response = self.session.get(url, timeout=10, verify=False)
            if response.status_code != 200:
                return
            soup = BeautifulSoup(response.text, 'html.parser')

            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action')
                method = form.get('method', 'get').lower()
                inputs = form.find_all('input')
                form_data = {'action': urljoin(url, action), 'method': method, 'inputs': []}
                for input_tag in inputs:
                    name = input_tag.get('name')
                    if name:
                        form_data['inputs'].append(name)
                with self.lock:
                    self.forms.append(form_data)

            links = soup.find_all('a', href=True)
            threads = []
            for link in links:
                href = urljoin(url, link['href'])
                if urlparse(href).netloc == self.domain and href not in self.visited_urls:
                    thread = threading.Thread(target=self.crawl, args=(href, depth + 1))
                    threads.append(thread)
                    thread.start()
            for thread in threads:
                thread.join()
        except Exception as e:
            logging.error(f"Error crawling {url}: {str(e)}")

    def establish_baseline(self, url, form_data):
        """Establish a baseline response time for the form."""
        try:
            data = {input_name: "test" for input_name in form_data['inputs']}
            start_time = time.time()
            if form_data['method'] == 'get':
                self.session.get(form_data['action'], params=data, timeout=10, verify=False)
            else:
                self.session.post(form_data['action'], data=data, timeout=10, verify=False)
            self.baseline_time = time.time() - start_time
            logging.info(f"Baseline response time for {form_data['action']}: {self.baseline_time:.2f}s")
        except Exception as e:
            logging.error(f"Error establishing baseline for {form_data['action']}: {str(e)}")

    def test_xss(self, url, form_data):
        """Test for XSS vulnerabilities with progress and payload tracking."""
        print(f"{Fore.CYAN}[*] Testing XSS on {form_data['action']}{Fore.RESET}")
        for input_name in form_data['inputs']:
            for payload in XSS_PAYLOADS:
                self.used_payloads["xss"].append(payload)  
                data = {input_name: payload}
                try:
                    time.sleep(self.rate_limit)
                    if form_data['method'] == 'get':
                        response = self.session.get(form_data['action'], params=data, timeout=10, verify=False)
                    else:
                        response = self.session.post(form_data['action'], data=data, timeout=10, verify=False)
                    if payload in response.text:
                        vuln = {
                            'type': 'XSS',
                            'url': form_data['action'],
                            'payload': payload,
                            'severity': 'High',
                            'details': f"Payload '{payload}' reflected in response",
                            'remediation': 'Sanitize inputs, implement CSP.'
                        }
                        with self.lock:
                            VULN_REPORT.append(vuln)
                        logging.info(f"XSS found: {form_data['action']} with payload {payload}")
                        print(f"{Fore.RED}[!] XSS Vulnerability: {form_data['action']} - Payload: {payload}{Fore.RESET}")
                except Exception as e:
                    logging.error(f"Error testing XSS on {form_data['action']} with payload {payload}: {str(e)}")

    def test_sqli(self, url, form_data):
        """Test for SQL Injection vulnerabilities with improved detection."""
        print(f"{Fore.CYAN}[*] Testing SQLi on {form_data['action']}{Fore.RESET}")
        if not self.baseline_time:
            self.establish_baseline(url, form_data)
        dynamic_threshold = max(self.baseline_time * 2, self.sqli_threshold)  # Dynamic threshold
        for input_name in form_data['inputs']:
            for payload in SQLI_PAYLOADS:
                self.used_payloads["sqli"].append(payload) 
                data = {input_name: payload}
                try:
                    time.sleep(self.rate_limit)
                    start_time = time.time()
                    if form_data['method'] == 'get':
                        response = self.session.get(form_data['action'], params=data, timeout=10, verify=False)
                    else:
                        response = self.session.post(form_data['action'], data=data, timeout=10, verify=False)
                    end_time = time.time()
                    response_time = end_time - start_time

                    # Error-based SQLi detection
                    if any(re.search(pattern, response.text, re.IGNORECASE) for pattern in SQLI_ERROR_PATTERNS):
                        vuln = {
                            'type': 'SQL Injection',
                            'url': form_data['action'],
                            'payload': payload,
                            'severity': 'Critical',
                            'details': f"Payload '{payload}' triggered SQL error in response",
                            'remediation': 'Use parameterized queries, sanitize inputs.'
                        }
                        with self.lock:
                            VULN_REPORT.append(vuln)
                        logging.info(f"SQLi (Error-based) found: {form_data['action']} with payload {payload}")
                        print(f"{Fore.RED}[!] SQLi (Error-based) Vulnerability: {form_data['action']} - Payload: {payload}{Fore.RESET}")

                    # Time-based SQLi detection with dynamic threshold
                    elif response_time > dynamic_threshold and response_time > 1.0:  # Minimum 1s delay
                        vuln = {
                            'type': 'SQL Injection',
                            'url': form_data['action'],
                            'payload': payload,
                            'severity': 'Critical',
                            'details': f"Payload '{payload}' caused delay ({response_time:.2f}s > {dynamic_threshold:.2f}s), possible blind SQLi",
                            'remediation': 'Use parameterized queries, sanitize inputs.'
                        }
                        with self.lock:
                            VULN_REPORT.append(vuln)
                        logging.info(f"SQLi (Time-based) found: {form_data['action']} with payload {payload}")
                        print(f"{Fore.RED}[!] SQLi (Time-based) Vulnerability: {form_data['action']} - Payload: {payload}{Fore.RESET}")

                except Exception as e:
                    logging.error(f"Error testing SQLi on {form_data['action']} with payload {payload}: {str(e)}")

    def test_directory_traversal(self, url, form_data):
        """Test for directory traversal vulnerabilities."""
        print(f"{Fore.CYAN}[*] Testing Directory Traversal on {form_data['action']}{Fore.RESET}")
        for input_name in form_data['inputs']:
            for payload in DIRECTORY_TRAVERSAL_PAYLOADS:
                data = {input_name: payload}
                try:
                    time.sleep(self.rate_limit)
                    if form_data['method'] == 'get':
                        response = self.session.get(form_data['action'], params=data, timeout=10, verify=False)
                    else:
                        response = self.session.post(form_data['action'], data=data, timeout=10, verify=False)
                    if any(keyword in response.text.lower() for keyword in ['root', 'etc', 'windows', 'config']):
                        vuln = {
                            'type': 'Directory Traversal',
                            'url': form_data['action'],
                            'payload': payload,
                            'severity': 'Critical',
                            'details': f"Payload '{payload}' exposed sensitive file content",
                            'remediation': 'Restrict file access, validate input paths.'
                        }
                        with self.lock:
                            VULN_REPORT.append(vuln)
                        logging.info(f"Directory Traversal found: {form_data['action']} with payload {payload}")
                        print(f"{Fore.RED}[!] Directory Traversal Vulnerability: {form_data['action']} - Payload: {payload}{Fore.RESET}")
                except Exception as e:
                    logging.error(f"Error testing Directory Traversal on {form_data['action']} with payload {payload}: {str(e)}")

    def test_open_redirect(self, url, form_data):
        """Test for open redirect vulnerabilities."""
        print(f"{Fore.CYAN}[*] Testing Open Redirect on {form_data['action']}{Fore.RESET}")
        for input_name in form_data['inputs']:
            for payload in OPEN_REDIRECT_PAYLOADS:
                data = {input_name: payload}
                try:
                    time.sleep(self.rate_limit)
                    if form_data['method'] == 'get':
                        response = self.session.get(form_data['action'], params=data, allow_redirects=False, timeout=10, verify=False)
                    else:
                        response = self.session.post(form_data['action'], data=data, allow_redirects=False, timeout=10, verify=False)
                    if response.status_code in [301, 302] and payload in response.headers.get('Location', ''):
                        vuln = {
                            'type': 'Open Redirect',
                            'url': form_data['action'],
                            'payload': payload,
                            'severity': 'High',
                            'details': f"Payload '{payload}' caused an open redirect",
                            'remediation': 'Validate redirect URLs, use a whitelist.'
                        }
                        with self.lock:
                            VULN_REPORT.append(vuln)
                        logging.info(f"Open Redirect found: {form_data['action']} with payload {payload}")
                        print(f"{Fore.RED}[!] Open Redirect Vulnerability: {form_data['action']} - Payload: {payload}{Fore.RESET}")
                except Exception as e:
                    logging.error(f"Error testing Open Redirect on {form_data['action']} with payload {payload}: {str(e)}")

    def test_insecure_upload(self, url):
        """Test for insecure file upload vulnerabilities."""
        print(f"{Fore.CYAN}[*] Testing Insecure Upload on {url}{Fore.RESET}")
        try:
            time.sleep(self.rate_limit)
            response = self.session.get(url, timeout=10, verify=False)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form', {'enctype': re.compile(r'multipart/form-data', re.IGNORECASE)})
            for form in forms:
                action = urljoin(url, form.get('action', url))
                if not any(input_tag.get('type') == 'file' for input_tag in form.find_all('input')):
                    continue
                vuln = {
                    'type': 'Insecure File Upload',
                    'url': action,
                    'payload': 'N/A',
                    'severity': 'High',
                    'details': 'Upload form detected without file type validation',
                    'remediation': 'Validate file types and extensions.'
                }
                with self.lock:
                    VULN_REPORT.append(vuln)
                logging.info(f"Insecure File Upload found: {action}")
                print(f"{Fore.RED}[!] Insecure File Upload Vulnerability: {action}{Fore.RESET}")
        except Exception as e:
            logging.error(f"Error testing Insecure Upload on {url}: {str(e)}")

    def analyze_headers_and_misconfig(self, url):
        """Analyze security headers, misconfigurations, and missing headers."""
        print(f"{Fore.CYAN}[*] Analyzing headers and misconfigs on {url}{Fore.RESET}")
        try:
            time.sleep(self.rate_limit)
            response = self.session.get(url, timeout=10, verify=False)
            headers = response.headers
            # Check for missing security headers
            for header in SECURITY_HEADERS:
                if header not in headers:
                    vuln = {
                        'type': f'Missing Header: {header}',
                        'url': url,
                        'payload': 'N/A',
                        'severity': 'Medium',
                        'details': f"The '{header}' header is missing, exposing the site to potential attacks.",
                        'remediation': f"Add the '{header}' header with appropriate settings."
                    }
                    with self.lock:
                        VULN_REPORT.append(vuln)
                    logging.info(f"Missing Header: {header} on {url}")
                    print(f"{Fore.RED}[!] Missing Header: {header} on {url}{Fore.RESET}")
            # Check for misconfigurations
            for header_name, pattern, vuln_type in MISCONFIG_CHECKS:
                if header_name in headers:
                    if re.search(pattern, headers[header_name]):
                        vuln = {
                            'type': vuln_type,
                            'url': url,
                            'payload': 'N/A',
                            'severity': 'Medium' if vuln_type == 'Insecure Cookie' else 'Low',
                            'details': f"{vuln_type} detected: {headers[header_name]}",
                            'remediation': 'Update software, secure cookies, or remove exposed info.'
                        }
                        with self.lock:
                            VULN_REPORT.append(vuln)
                        logging.info(f"{vuln_type} found: {headers[header_name]} on {url}")
                        print(f"{Fore.RED}[!] {vuln_type}: {headers[header_name]} on {url}{Fore.RESET}")
        except Exception as e:
            logging.error(f"Error analyzing headers on {url}: {str(e)}")

    def run_custom_scans(self):
        """Run all custom vulnerability scans."""
        print(f"{Fore.CYAN}[*] Starting custom vulnerability scans...{Fore.RESET}")
        self.crawl(self.target_url)
        threads = []
        for form in self.forms:
            thread_xss = threading.Thread(target=self.test_xss, args=(self.target_url, form))
            thread_sqli = threading.Thread(target=self.test_sqli, args=(self.target_url, form))
            thread_dir_trav = threading.Thread(target=self.test_directory_traversal, args=(self.target_url, form))
            thread_open_redir = threading.Thread(target=self.test_open_redirect, args=(self.target_url, form))
            threads.extend([thread_xss, thread_sqli, thread_dir_trav, thread_open_redir])
            thread_xss.start()
            thread_sqli.start()
            thread_dir_trav.start()
            thread_open_redir.start()
        for thread in threads:
            thread.join()
        self.test_insecure_upload(self.target_url)
        self.analyze_headers_and_misconfig(self.target_url)
        print(f"\n{Fore.CYAN}[*] Used XSS Payloads:{Fore.RESET}")
        for payload in set(self.used_payloads["xss"]):
            print(f"  - {payload} {'(Triggered Vulnerability)' if any(v['payload'] == payload for v in VULN_REPORT if v['type'] == 'XSS') else ''}")
        print(f"{Fore.CYAN}[*] Used SQLi Payloads:{Fore.RESET}")
        for payload in set(self.used_payloads["sqli"]):
            print(f"  - {payload} {'(Triggered Vulnerability)' if any(v['payload'] == payload for v in VULN_REPORT if v['type'] == 'SQL Injection') else ''}")

    def run_zap_scan(self):
        """Run OWASP ZAP spider and active scan."""
        print(f"{Fore.CYAN}[*] Starting OWASP ZAP scan...{Fore.RESET}")
        logging.info(f"Starting ZAP scan for {self.target_url}")
        try:
            self.zap.spider.scan(self.target_url)
            while int(self.zap.spider.status()) < 100:
                time.sleep(2)
            print(f"{Fore.GREEN}[+] ZAP Spider completed{Fore.RESET}")
            logging.info("ZAP spider completed")

            self.zap.ascan.scan(self.target_url)
            while int(self.zap.ascan.status()) < 100:
                time.sleep(5)
            print(f"{Fore.GREEN}[+] ZAP Active Scan completed{Fore.RESET}")
            logging.info("ZAP active scan completed")

            alerts = self.zap.core.alerts(baseurl=self.target_url)
            for alert in alerts:
                vuln = {
                    'type': alert.get('alert'),
                    'url': alert.get('url'),
                    'payload': alert.get('param', 'N/A'),
                    'severity': alert.get('risk'),
                    'details': alert.get('description'),
                    'remediation': alert.get('solution')
                }
                with self.lock:
                    VULN_REPORT.append(vuln)
                logging.info(f"ZAP found: {alert.get('alert')} on {alert.get('url')}")
                print(f"{Fore.RED}[!] ZAP Alert: {alert.get('alert')} on {alert.get('url')} - Severity: {alert.get('risk')}{Fore.RESET}")
        except Exception as e:
            logging.error(f"Error in ZAP scan: {str(e)}")
            print(f"{Fore.RED}[!] ZAP Scan Error: {str(e)}{Fore.RESET}")

    def generate_html_report(self):
        """Generate an enhanced HTML report of vulnerabilities with unique filename."""
        report_filename = generate_report_filename(self.target_url)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Vulnerability Scan Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #333; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
                th, td {{ border: 1px solid #ccc; padding: 10px; text-align: left; }}
                th {{ background-color: #f4f4f4; }}
                .severity-critical {{ color: red; font-weight: bold; }}
                .severity-high {{ color: orange; font-weight: bold; }}
                .severity-medium {{ color: #ff9800; }}
                .severity-low {{ color: green; }}
            </style>
        </head>
        <body>
            <h1>Vulnerability Scan Report</h1>
            <p><strong>Target URL:</strong> {html.escape(self.target_url)}</p>
            <p><strong>Scan Date:</strong> {timestamp}</p>
            <table>
                <tr>
                    <th>Type</th><th>URL</th><th>Payload</th><th>Severity</th><th>Details</th><th>Remediation</th>
                </tr>
        """
        for vuln in sorted(VULN_REPORT, key=lambda x: x['severity'], reverse=True):
            html_content += f"""
                <tr>
                    <td>{html.escape(vuln['type'])}</td>
                    <td><a href="{html.escape(vuln['url'])}">{html.escape(vuln['url'])}</a></td>
                    <td>{html.escape(vuln['payload'])}</td>
                    <td class="severity-{vuln['severity'].lower()}">{html.escape(vuln['severity'])}</td>
                    <td>{html.escape(vuln['details'])}</td>
                    <td>{html.escape(vuln['remediation'])}</td>
                </tr>
            """
        html_content += """
            </table>
        </body>
        </html>
        """
        report_path = os.path.join("vuln_reports", report_filename)
        os.makedirs("vuln_reports", exist_ok=True)
        with open(report_path, 'w') as f:
            f.write(html_content)
        logging.info(f"HTML report generated: {report_path}")
        print(f"{Fore.GREEN}[+] HTML report generated: {report_path}{Fore.RESET}")

    def run(self):
        """Run the full vulnerability scan with custom checks first, then ZAP."""
        print(f"{Fore.CYAN}[*] Starting scan for {self.target_url}{Fore.RESET}")
        logging.info(f"Starting scan for {self.target_url}")

        self.run_custom_scans()

        if LOADED_FILENAMES:
            print(f"{Fore.CYAN}[*] Successfully used custom payload files: {', '.join(LOADED_FILENAMES)}{Fore.RESET}")
            logging.info(f"Successfully used custom payload files: {', '.join(LOADED_FILENAMES)}")

        self.run_zap_scan()

        print(f"{Fore.CYAN}[*] Generating report...{Fore.RESET}")
        self.generate_html_report()

def main():
    parser = argparse.ArgumentParser(description="Advanced Web Vulnerability Scanner")
    parser.add_argument('--url', help="Target URL to scan (e.g., http://localhost/dvwa)")
    parser.add_argument('--zap-api-key', required=True, help="OWASP ZAP API key")
    parser.add_argument('--max-depth', type=int, default=5, help="Maximum crawl depth")
    parser.add_argument('--rate-limit', type=float, default=1.0, help="Seconds between requests")
    parser.add_argument('--zap-host', default='localhost', help="ZAP host")
    parser.add_argument('--zap-port', default=8080, type=int, help="ZAP port")
    parser.add_argument('--sqli-threshold', type=float, default=4.0, help="Time threshold for SQLi detection (seconds)")
    args = parser.parse_args()

    target_url = args.url
    if not target_url:
        while True:
            print(f"{Fore.CYAN}[*] Enter the target URL (e.g., http://localhost/dvwa): {Fore.RESET}", end="")
            target_url = input().strip()
            if validate_url(target_url):
                break
            print(f"{Fore.RED}[!] Invalid URL. Please enter a valid URL starting with http:// or https://{Fore.RESET}")

    scanner = WebVulnScanner(target_url, args.zap_api_key, args.max_depth, args.rate_limit, args.zap_host, args.zap_port, args.sqli_threshold)
    scanner.run()

if __name__ == "__main__":
    main()