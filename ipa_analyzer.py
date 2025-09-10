#!/usr/bin/env python3
"""
IPA Security Analysis Script
Performs basic static analysis security checks on iOS IPA files
"""

import os
import sys
import zipfile
import plistlib
import re
import subprocess
import tempfile
import shutil
from pathlib import Path
import json
from typing import Dict, List, Any, Optional

class IPASecurityAnalyzer:
    def __init__(self, ipa_path: str):
        self.ipa_path = ipa_path
        self.temp_dir = None
        self.app_dir = None
        self.binary_path = None
        self.info_plist = None
        self.findings = []
        
    def analyze(self) -> Dict[str, Any]:
        """Main analysis function"""
        print(f"[+] Analyzing IPA file: {self.ipa_path}")
        
        try:
            # Extract IPA
            self._extract_ipa()
            
            # Find app directory and binary
            self._find_app_components()
            
            # Perform security checks
            self._check_info_plist()
            self._check_binary_protections()
            self._check_hardcoded_secrets()
            self._check_network_security()
            self._check_file_permissions()
            self._check_third_party_libraries()
            
            return self._generate_report()
            
        except Exception as e:
            print(f"[-] Error during analysis: {str(e)}")
            return {"error": str(e)}
        finally:
            self._cleanup()
    
    def _extract_ipa(self):
        """Extract IPA file to temporary directory"""
        self.temp_dir = tempfile.mkdtemp()
        print(f"[+] Extracting IPA to: {self.temp_dir}")
        
        with zipfile.ZipFile(self.ipa_path, 'r') as zip_ref:
            zip_ref.extractall(self.temp_dir)
    
    def _find_app_components(self):
        """Find the .app directory and main binary"""
        payload_dir = os.path.join(self.temp_dir, 'Payload')
        if not os.path.exists(payload_dir):
            raise Exception("Payload directory not found in IPA")
        
        # Find .app directory
        for item in os.listdir(payload_dir):
            if item.endswith('.app'):
                self.app_dir = os.path.join(payload_dir, item)
                break
        
        if not self.app_dir:
            raise Exception("No .app directory found in Payload")
        
        # Load Info.plist
        info_plist_path = os.path.join(self.app_dir, 'Info.plist')
        if os.path.exists(info_plist_path):
            with open(info_plist_path, 'rb') as f:
                self.info_plist = plistlib.load(f)
        
        # Find main binary
        if self.info_plist and 'CFBundleExecutable' in self.info_plist:
            binary_name = self.info_plist['CFBundleExecutable']
            self.binary_path = os.path.join(self.app_dir, binary_name)
    
    def _check_info_plist(self):
        """Analyze Info.plist for security issues"""
        print("[+] Checking Info.plist...")
        
        if not self.info_plist:
            self._add_finding("HIGH", "Info.plist not found or unreadable")
            return
        
        # Check URL schemes
        if 'CFBundleURLTypes' in self.info_plist:
            url_schemes = []
            for url_type in self.info_plist['CFBundleURLTypes']:
                if 'CFBundleURLSchemes' in url_type:
                    url_schemes.extend(url_type['CFBundleURLSchemes'])
            
            if url_schemes:
                self._add_finding("INFO", f"URL schemes found: {', '.join(url_schemes)}")
                
                # Check for potentially dangerous schemes
                dangerous_schemes = ['file', 'ftp', 'javascript']
                for scheme in url_schemes:
                    if scheme.lower() in dangerous_schemes:
                        self._add_finding("MEDIUM", f"Potentially dangerous URL scheme: {scheme}")
        
        # Check for debug/development settings
        if self.info_plist.get('UIFileSharingEnabled'):
            self._add_finding("MEDIUM", "iTunes file sharing is enabled")
        
        if self.info_plist.get('LSSupportsOpeningDocumentsInPlace'):
            self._add_finding("LOW", "Document opening in place is enabled")
        
        # Check transport security
        if 'NSAppTransportSecurity' in self.info_plist:
            ats = self.info_plist['NSAppTransportSecurity']
            if ats.get('NSAllowsArbitraryLoads'):
                self._add_finding("HIGH", "ATS allows arbitrary loads - HTTP connections permitted")
            
            if 'NSExceptionDomains' in ats:
                domains = list(ats['NSExceptionDomains'].keys())
                self._add_finding("MEDIUM", f"ATS exception domains: {', '.join(domains)}")
    
    def _check_binary_protections(self):
        """Check binary security protections using otool"""
        print("[+] Checking binary protections...")
        
        if not self.binary_path or not os.path.exists(self.binary_path):
            self._add_finding("HIGH", "Main binary not found")
            return
        
        try:
            # Check if binary is encrypted
            result = subprocess.run(['otool', '-l', self.binary_path], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                output = result.stdout
                
                # Check for encryption
                if 'cryptid 0x1' in output or 'cryptid 1' in output:
                    self._add_finding("INFO", "Binary appears to be encrypted")
                else:
                    self._add_finding("MEDIUM", "Binary does not appear to be encrypted")
                
                # Check for PIE
                if 'PIE' in output:
                    self._add_finding("INFO", "PIE (Position Independent Executable) enabled")
                else:
                    self._add_finding("MEDIUM", "PIE may not be enabled")
                
                # Check for stack canaries
                if 'STACK_CANARY' in output:
                    self._add_finding("INFO", "Stack canaries enabled")
                    
        except (subprocess.TimeoutExpired, FileNotFoundError):
            self._add_finding("LOW", "Could not analyze binary protections (otool not available)")
    
    def _check_hardcoded_secrets(self):
        """Search for hardcoded secrets and sensitive data"""
        print("[+] Checking for hardcoded secrets...")
        
        # Patterns for common secrets
        secret_patterns = {
            'API Key': r'[aA][pP][iI][_\s]*[kK][eE][yY][_\s]*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
            'AWS Key': r'AKIA[0-9A-Z]{16}',
            'Password': r'[pP][aA][sS][sS][wW][oO][rR][dD][_\s]*[:=]\s*["\']([^"\']{6,})["\']',
            'Token': r'[tT][oO][kK][eE][nN][_\s]*[:=]\s*["\']([a-zA-Z0-9_\-\.]{20,})["\']',
            'Secret': r'[sS][eE][cC][rR][eE][tT][_\s]*[:=]\s*["\']([^"\']{10,})["\']',
            'Private Key': r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----'
        }
        
        # Search in all text files
        for root, dirs, files in os.walk(self.app_dir):
            for file in files:
                file_path = os.path.join(root, file)
                
                # Skip binary files and large files
                if os.path.getsize(file_path) > 1024 * 1024:  # 1MB limit
                    continue
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        
                        for secret_type, pattern in secret_patterns.items():
                            matches = re.findall(pattern, content, re.IGNORECASE | re.MULTILINE)
                            if matches:
                                relative_path = os.path.relpath(file_path, self.app_dir)
                                self._add_finding("HIGH", 
                                    f"Potential {secret_type} found in {relative_path}")
                                
                except (UnicodeDecodeError, PermissionError):
                    continue
    
    def _check_network_security(self):
        """Check for network security issues"""
        print("[+] Checking network security...")
        
        # Look for HTTP URLs in strings
        url_patterns = [
            r'http://[a-zA-Z0-9\.\-]+(?:/[^\s"\']*)?',
            r'https://[a-zA-Z0-9\.\-]+(?:/[^\s"\']*)?'
        ]
        
        http_urls = set()
        https_urls = set()
        
        for root, dirs, files in os.walk(self.app_dir):
            for file in files:
                file_path = os.path.join(root, file)
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        
                        # Find HTTP URLs
                        for match in re.finditer(url_patterns[0], content, re.IGNORECASE):
                            http_urls.add(match.group())
                        
                        # Find HTTPS URLs
                        for match in re.finditer(url_patterns[1], content, re.IGNORECASE):
                            https_urls.add(match.group())
                            
                except (UnicodeDecodeError, PermissionError):
                    continue
        
        if http_urls:
            self._add_finding("MEDIUM", f"HTTP URLs found: {len(http_urls)} unique URLs")
            
        if https_urls:
            self._add_finding("INFO", f"HTTPS URLs found: {len(https_urls)} unique URLs")
    
    def _check_file_permissions(self):
        """Check file permissions and world-readable files"""
        print("[+] Checking file permissions...")
        
        world_readable = []
        
        for root, dirs, files in os.walk(self.app_dir):
            for file in files:
                file_path = os.path.join(root, file)
                
                # Check if file is world-readable
                stat_info = os.stat(file_path)
                if stat_info.st_mode & 0o004:  # World-readable
                    relative_path = os.path.relpath(file_path, self.app_dir)
                    world_readable.append(relative_path)
        
        if world_readable:
            self._add_finding("LOW", f"World-readable files found: {len(world_readable)} files")
    
    def _check_third_party_libraries(self):
        """Identify third-party libraries"""
        print("[+] Checking for third-party libraries...")
        
        frameworks_dir = os.path.join(self.app_dir, 'Frameworks')
        if os.path.exists(frameworks_dir):
            frameworks = [f for f in os.listdir(frameworks_dir) 
                         if f.endswith('.framework')]
            
            if frameworks:
                self._add_finding("INFO", f"Third-party frameworks found: {', '.join(frameworks)}")
        
        # Look for common library indicators
        library_indicators = [
            'libsqlite', 'libcrypto', 'libssl', 'AFNetworking', 
            'Alamofire', 'Firebase', 'GoogleAnalytics'
        ]
        
        found_libraries = []
        
        if self.binary_path and os.path.exists(self.binary_path):
            try:
                result = subprocess.run(['strings', self.binary_path], 
                                      capture_output=True, text=True, timeout=30)
                
                if result.returncode == 0:
                    strings_output = result.stdout
                    
                    for lib in library_indicators:
                        if lib in strings_output:
                            found_libraries.append(lib)
                            
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass
        
        if found_libraries:
            self._add_finding("INFO", f"Potential libraries detected: {', '.join(found_libraries)}")
    
    def _add_finding(self, severity: str, description: str):
        """Add a security finding"""
        self.findings.append({
            'severity': severity,
            'description': description
        })
        
        # Print findings as we discover them
        color_map = {
            'HIGH': '\033[91m',    # Red
            'MEDIUM': '\033[93m',  # Yellow
            'LOW': '\033[92m',     # Green
            'INFO': '\033[94m'     # Blue
        }
        reset_color = '\033[0m'
        
        color = color_map.get(severity, '')
        print(f"  {color}[{severity}]{reset_color} {description}")
    
    def _generate_report(self) -> Dict[str, Any]:
        """Generate final security report"""
        severity_counts = {}
        for finding in self.findings:
            severity = finding['severity']
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return {
            'ipa_file': os.path.basename(self.ipa_path),
            'total_findings': len(self.findings),
            'severity_counts': severity_counts,
            'findings': self.findings,
            'app_info': {
                'bundle_id': self.info_plist.get('CFBundleIdentifier') if self.info_plist else None,
                'version': self.info_plist.get('CFBundleShortVersionString') if self.info_plist else None,
                'build': self.info_plist.get('CFBundleVersion') if self.info_plist else None,
            }
        }
    
    def _cleanup(self):
        """Clean up temporary files"""
        if self.temp_dir and os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 ipa_analyzer.py <path_to_ipa_file>")
        sys.exit(1)
    
    ipa_path = sys.argv[1]
    
    if not os.path.exists(ipa_path):
        print(f"Error: IPA file not found: {ipa_path}")
        sys.exit(1)
    
    analyzer = IPASecurityAnalyzer(ipa_path)
    report = analyzer.analyze()
    
    if 'error' in report:
        print(f"\n[-] Analysis failed: {report['error']}")
        sys.exit(1)
    
    # Print summary
    print("\n" + "="*50)
    print("SECURITY ANALYSIS SUMMARY")
    print("="*50)
    print(f"App: {report['app_info']['bundle_id'] or 'Unknown'}")
    print(f"Version: {report['app_info']['version'] or 'Unknown'}")
    print(f"Total findings: {report['total_findings']}")
    
    for severity, count in sorted(report['severity_counts'].items()):
        print(f"{severity}: {count}")
    
    # Optionally save detailed report to JSON
    report_file = f"{Path(ipa_path).stem}_security_report.json"
    with open(report_file, 'w') as f:
        json.dump(report, f, indent=2)
    
    print(f"\nDetailed report saved to: {report_file}")

if __name__ == "__main__":
    main()
