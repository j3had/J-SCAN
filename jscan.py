#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web Security Scanner - j3had Edition
Professional Security Scanning Tool
"""

import requests
import json
import os
import sys
import time
from urllib.parse import urljoin
from datetime import datetime
from typing import Dict, List

class Colors:
    """Terminal Color Codes"""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class WebSecurityScanner:
    def __init__(self, base_url: str, timeout: int = 5):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.results = {
            'scan_date': datetime.now().isoformat(),
            'target_url': base_url,
            'vulnerabilities': [],
            'security_headers': {},
            'sensitive_files': []
        }
    
    def print_banner(self):
        """Display the j3had Banner"""
        banner = f"""
{Colors.BOLD}{Colors.CYAN}
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║    ███████████████████████████████████████████████████████   ║
║    ██  ██████████████████████████████████████████████  ██    ║
║    ██  ██                                        ██  ██ ██    ║
║    ██  ██     J3HAD - Security Scanner          ██  ██ ██    ║
║    ██  ██     Professional Web Auditing Tool    ██  ██ ██    ║
║    ██  ██                                        ██  ██ ██    ║
║    ██  ██████████████████████████████████████████████  ██    ║
║    ███████████████████████████████████████████████████████   ║
║                                                              ║
║    Version: 1.0 | Termux Edition                            ║
║    Developed for Security Testing & Vulnerability Detection ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
{Colors.END}
        """
        print(banner)
        time.sleep(1)
    
    def print_section(self, title: str):
        """Print a formatted section header"""
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*60}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}[*] {title}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}{'='*60}{Colors.END}\n")
    
    def log(self, message: str, level: str = 'info'):
        """Print colored log messages"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        if level == 'info':
            print(f"{Colors.BLUE}[{timestamp}]{Colors.END} [*] {message}")
        elif level == 'success':
            print(f"{Colors.BLUE}[{timestamp}]{Colors.END} {Colors.GREEN}[+]{Colors.END} {message}")
        elif level == 'warning':
            print(f"{Colors.BLUE}[{timestamp}]{Colors.END} {Colors.YELLOW}[!]{Colors.END} {message}")
        elif level == 'error':
            print(f"{Colors.BLUE}[{timestamp}]{Colors.END} {Colors.RED}[✗]{Colors.END} {message}")
        elif level == 'critical':
            print(f"{Colors.BLUE}[{timestamp}]{Colors.END} {Colors.RED}[CRITICAL]{Colors.END} {message}")
    
    def normalize_url(self, url: str) -> str:
        """Normalize URL format"""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url
    
    def check_directory_listing(self) -> List[Dict]:
        """Check for Directory Listing Vulnerabilities"""
        self.log("Scanning for directory listing vulnerabilities...", "info")
        
        directories = [
            '/uploads/', '/files/', '/assets/', '/admin/', 
            '/backup/', '/data/', '/logs/', '/tmp/',
            '/.git/', '/.svn/', '/config/', '/api/',
            '/includes/', '/lib/', '/src/'
        ]
        vulnerabilities = []
        
        for directory in directories:
            try:
                url = urljoin(self.base_url, directory)
                response = requests.get(
                    url, 
                    timeout=self.timeout, 
                    allow_redirects=False,
                    headers={'User-Agent': 'j3had-Scanner/1.0'}
                )
                
                indicators = [
                    'Index of',
                    '<title>Index',
                    'Parent Directory',
                    '[DIR]',
                    'Directory listing',
                    'Apache',
                    '<h1>'
                ]
                
                if response.status_code == 200:
                    if any(ind in response.text for ind in indicators):
                        vuln = {
                            'type': 'Directory Listing',
                            'path': directory,
                            'url': url,
                            'severity': 'HIGH',
                            'description': f'Directory {directory} is exposing its contents',
                            'status_code': response.status_code
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"FOUND: Directory Listing at {directory}", "critical")
                        
            except requests.exceptions.Timeout:
                self.log(f"Timeout scanning {directory}", "warning")
            except requests.exceptions.RequestException:
                pass
        
        return vulnerabilities
    
    def check_sensitive_files(self) -> List[Dict]:
        """Check for Sensitive File Exposure"""
        self.log("Scanning for sensitive file exposure...", "info")
        
        sensitive_files = [
            'config.php', '.env', 'backup.zip', 'db_backup.sql',
            'web.config', '.git/config', '.htaccess', 'robots.txt',
            'sitemap.xml', 'admin.php', 'wp-config.php',
            '.env.local', '.env.backup', 'database.sql',
            'setup.php', 'install.php', 'composer.json',
            'package.json', '.dockerfile', '.git/HEAD',
            'README.md', 'LICENSE', '.aws/credentials',
            'private_key.pem', 'secrets.json'
        ]
        
        found_files = []
        
        for filename in sensitive_files:
            try:
                url = urljoin(self.base_url, filename)
                response = requests.head(
                    url, 
                    timeout=self.timeout, 
                    allow_redirects=False,
                    headers={'User-Agent': 'j3had-Scanner/1.0'}
                )
                
                if response.status_code in [200, 403]:
                    severity = 'HIGH' if response.status_code == 200 else 'MEDIUM'
                    file_vuln = {
                        'type': 'Sensitive File Exposure',
                        'filename': filename,
                        'url': url,
                        'status_code': response.status_code,
                        'severity': severity,
                        'description': f'File {filename} is accessible',
                        'accessible': response.status_code == 200
                    }
                    found_files.append(file_vuln)
                    self.log(f"FOUND: Sensitive file {filename} (Status: {response.status_code})", "warning")
                
                time.sleep(0.3)
                    
            except requests.exceptions.RequestException:
                pass
        
        return found_files
    
    def check_security_headers(self) -> List[Dict]:
        """Check for Missing Security Headers"""
        self.log("Scanning for missing security headers...", "info")
        
        required_headers = {
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'X-XSS-Protection': '1; mode=block',
            'Content-Security-Policy': 'default-src self',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            'Permissions-Policy': 'geolocation=(), microphone=()'
        }
        
        vulnerabilities = []
        
        try:
            response = requests.get(
                self.base_url, 
                timeout=self.timeout,
                headers={'User-Agent': 'j3had-Scanner/1.0'},
                allow_redirects=True
            )
            headers = response.headers
            
            for header in required_headers.keys():
                if header not in headers:
                    vuln = {
                        'type': 'Missing Security Header',
                        'header': header,
                        'severity': 'MEDIUM',
                        'description': f'Security header {header} is missing',
                        'recommended_value': required_headers[header]
                    }
                    vulnerabilities.append(vuln)
                    self.log(f"MISSING: {header}", "warning")
                else:
                    self.log(f"FOUND: {header}", "success")
                    self.results['security_headers'][header] = headers[header]
            
            self.results['security_headers']['Server'] = headers.get('Server', 'Unknown')
            
        except requests.exceptions.RequestException as e:
            self.log(f"Connection error: {str(e)}", "error")
        
        return vulnerabilities
    
    def check_ssl_tls(self) -> List[Dict]:
        """Basic SSL/TLS Checks"""
        self.log("Checking SSL/TLS configuration...", "info")
        
        vulnerabilities = []
        
        try:
            response = requests.get(
                self.base_url,
                timeout=self.timeout,
                headers={'User-Agent': 'j3had-Scanner/1.0'},
                verify=True
            )
            
            if self.base_url.startswith('https'):
                self.log("SSL/TLS certificate is valid", "success")
            
        except requests.exceptions.SSLError:
            vuln = {
                'type': 'SSL/TLS Error',
                'severity': 'HIGH',
                'description': 'Invalid or self-signed SSL certificate detected'
            }
            vulnerabilities.append(vuln)
            self.log("SSL/TLS certificate error detected", "critical")
        except requests.exceptions.RequestException:
            pass
        
        return vulnerabilities
    
    def generate_report(self, format_type: str = 'json') -> str:
        """Generate vulnerability report"""
        self.results['summary'] = {
            'total_vulnerabilities': len(self.results['vulnerabilities']),
            'critical': len([v for v in self.results['vulnerabilities'] 
                           if v.get('severity') == 'CRITICAL']),
            'high': len([v for v in self.results['vulnerabilities'] 
                        if v.get('severity') == 'HIGH']),
            'medium': len([v for v in self.results['vulnerabilities'] 
                          if v.get('severity') == 'MEDIUM']),
            'low': len([v for v in self.results['vulnerabilities'] 
                       if v.get('severity') == 'LOW']),
            'scan_duration': f"{datetime.now().isoformat()}"
        }
        
        if format_type == 'json':
            return json.dumps(self.results, indent=2, sort_keys=True)
        else:
            return str(self.results)
    
    def scan(self) -> Dict:
        """Execute full security scan"""
        self.log(f"Target: {self.base_url}", "info")
        self.log("Starting comprehensive security scan...\n", "info")
        
        # Directory Listing Check
        self.print_section("DIRECTORY LISTING SCAN")
        dir_vulns = self.check_directory_listing()
        self.results['vulnerabilities'].extend(dir_vulns)
        self.log(f"Found {len(dir_vulns)} directory listing issues\n", "info")
        
        # Sensitive Files Check
        self.print_section("SENSITIVE FILES SCAN")
        file_vulns = self.check_sensitive_files()
        self.results['vulnerabilities'].extend(file_vulns)
        self.results['sensitive_files'] = file_vulns
        self.log(f"Found {len(file_vulns)} sensitive files\n", "info")
        
        # Security Headers Check
        self.print_section("SECURITY HEADERS SCAN")
        header_vulns = self.check_security_headers()
        self.results['vulnerabilities'].extend(header_vulns)
        self.log(f"Found {len(header_vulns)} missing headers\n", "info")
        
        # SSL/TLS Check
        self.print_section("SSL/TLS SCAN")
        ssl_vulns = self.check_ssl_tls()
        self.results['vulnerabilities'].extend(ssl_vulns)
        self.log(f"SSL/TLS check completed\n", "info")
        
        return self.results
    
    def print_summary(self):
        """Print vulnerability summary"""
        summary = self.results.get('summary', {})
        
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'╔' + '═'*58 + '╗'}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}║{' '*15}SCAN SUMMARY REPORT{' '*23}║{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}{'╚' + '═'*58 + '╝'}{Colors.END}\n")
        
        total = summary.get('total_vulnerabilities', 0)
        critical = summary.get('critical', 0)
        high = summary.get('high', 0)
        medium = summary.get('medium', 0)
        low = summary.get('low', 0)
        
        print(f"{Colors.BOLD}Total Vulnerabilities:{Colors.END} {total}")
        print(f"{Colors.RED}🔴 CRITICAL:{Colors.END} {critical}")
        print(f"{Colors.RED}   HIGH:{Colors.END} {high}")
        print(f"{Colors.YELLOW}   MEDIUM:{Colors.END} {medium}")
        print(f"{Colors.BLUE}   LOW:{Colors.END} {low}")
        print()
        
        if total == 0:
            print(f"{Colors.GREEN}{Colors.BOLD}✓ No vulnerabilities found! Site appears secure.{Colors.END}\n")
        else:
            print(f"{Colors.RED}{Colors.BOLD}⚠ {total} vulnerabilities detected during scan{Colors.END}\n")
    
    def print_vulnerabilities(self):
        """Print detailed vulnerability list"""
        vulns = self.results.get('vulnerabilities', [])
        
        if not vulns:
            print(f"{Colors.GREEN}✓ No vulnerabilities to display{Colors.END}\n")
            return
        
        print(f"{Colors.BOLD}{Colors.CYAN}{'╔' + '═'*58 + '╗'}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}║{' '*12}DETAILED VULNERABILITY ANALYSIS{' '*14}║{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}{'╚' + '═'*58 + '╝'}{Colors.END}\n")
        
        for idx, vuln in enumerate(vulns, 1):
            severity = vuln.get('severity', 'UNKNOWN')
            
            if severity == 'CRITICAL':
                color = Colors.RED
                icon = '🔴'
            elif severity == 'HIGH':
                color = Colors.RED
                icon = '🔴'
            elif severity == 'MEDIUM':
                color = Colors.YELLOW
                icon = '🟡'
            else:
                color = Colors.BLUE
                icon = '🟢'
            
            print(f"{icon} {Colors.BOLD}[{idx}] {vuln.get('type', 'Unknown')}{Colors.END}")
            print(f"   Severity: {color}{severity}{Colors.END}")
            print(f"   Description: {vuln.get('description', 'N/A')}")
            
            if vuln.get('url'):
                print(f"   URL: {Colors.UNDERLINE}{vuln.get('url')}{Colors.END}")
            if vuln.get('filename'):
                print(f"   File: {vuln.get('filename')}")
            if vuln.get('header'):
                print(f"   Header: {vuln.get('header')}")
            if vuln.get('recommended_value'):
                print(f"   Recommended: {vuln.get('recommended_value')}")
            
            print()


def main():
    try:
        scanner = WebSecurityScanner.__new__(WebSecurityScanner)
        
        # Print Banner
        scanner.print_banner()
        
        # Get target URL
        print(f"{Colors.BOLD}J3HAD Security Scanner - Target Configuration{Colors.END}\n")
        url_input = input(f"{Colors.CYAN}[*] Enter target URL (e.g., example.com): {Colors.END}").strip()
        
        if not url_input:
            print(f"{Colors.RED}[✗] Error: URL cannot be empty{Colors.END}")
            sys.exit(1)
        
        # Normalize URL
        url = 'https://' + url_input if not url_input.startswith(('http://', 'https://')) else url_input
        
        # Initialize scanner
        scanner = WebSecurityScanner(url)
        
        print(f"{Colors.GREEN}[+] Target loaded successfully{Colors.END}")
        time.sleep(1)
        
        # Execute scan
        results = scanner.scan()
        
        # Calculate summary
        scanner.results['summary'] = {
            'total_vulnerabilities': len(results['vulnerabilities']),
            'critical': len([v for v in results['vulnerabilities'] 
                           if v.get('severity') == 'CRITICAL']),
            'high': len([v for v in results['vulnerabilities'] 
                        if v.get('severity') == 'HIGH']),
            'medium': len([v for v in results['vulnerabilities'] 
                          if v.get('severity') == 'MEDIUM']),
            'low': len([v for v in results['vulnerabilities'] 
                       if v.get('severity') == 'LOW'])
        }
        
        # Print results
        scanner.print_summary()
        scanner.print_vulnerabilities()
        
        # Save report
        report = scanner.generate_report('json')
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"j3had_report_{timestamp}.json"
        
        home_dir = os.path.expanduser('~')
        filepath = os.path.join(home_dir, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(report)
        
        print(f"\n{Colors.GREEN}[+] Report saved: {filepath}{Colors.END}")
        print(f"{Colors.BOLD}[*] Scan completed successfully!{Colors.END}\n")
    
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}[!] Scan interrupted by user{Colors.END}\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Colors.RED}[✗] Error: {str(e)}{Colors.END}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
