#!/usr/bin/env python3
"""
Cyber Threat Intelligence (CTI) Collection and Analysis Tool
Collects IOCs from multiple OSINT sources and performs validation
"""

import requests
import re
import json
import csv
import hashlib
from datetime import datetime
from typing import Dict, List, Set
from urllib.parse import urlparse
import time


class ThreatIntelCollector:
    """Main class for collecting and analyzing threat intelligence"""
    
    def __init__(self):
        self.iocs = {
            'ipv4': set(),
            'domains': set(),
            'urls': set(),
            'md5': set(),
            'sha1': set(),
            'sha256': set(),
            'cves': set(),
            'emails': set()
        }
        
        # Regex patterns for IOC extraction
        self.patterns = {
            'ipv4': re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'),
            'domain': re.compile(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b', re.IGNORECASE),
            'url': re.compile(r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&/=]*)', re.IGNORECASE),
            'md5': re.compile(r'\b[a-fA-F0-9]{32}\b'),
            'sha1': re.compile(r'\b[a-fA-F0-9]{40}\b'),
            'sha256': re.compile(r'\b[a-fA-F0-9]{64}\b'),
            'cve': re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE),
            'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        }
        
        # OSINT sources configuration
        self.sources = {
            'urlhaus': {
                'name': 'URLhaus Malware URLs',
                'url': 'https://urlhaus.abuse.ch/downloads/csv_recent/',
                'type': 'csv'
            },
            'threatfox': {
                'name': 'ThreatFox IOCs',
                'url': 'https://threatfox.abuse.ch/export/json/recent/',
                'type': 'json'
            },
            'openphish': {
                'name': 'OpenPhish Feed',
                'url': 'https://openphish.com/feed.txt',
                'type': 'text'
            },
            'blocklist_de': {
                'name': 'Blocklist.de IPs',
                'url': 'https://lists.blocklist.de/lists/all.txt',
                'type': 'text'
            }
        }
        
    def extract_iocs_from_text(self, text: str) -> Dict[str, Set]:
        """Extract IOCs from raw text"""
        extracted = {key: set() for key in self.iocs.keys()}
        
        # Extract IPs
        for ip in self.patterns['ipv4'].findall(text):
            if self.validate_ipv4(ip):
                extracted['ipv4'].add(ip)
        
        # Extract domains
        for domain in self.patterns['domain'].findall(text):
            domain = domain.lower().strip()
            if self.validate_domain(domain):
                extracted['domains'].add(domain)
        
        # Extract URLs
        for url in self.patterns['url'].findall(text):
            extracted['urls'].add(url)
        
        # Extract hashes
        for md5 in self.patterns['md5'].findall(text):
            extracted['md5'].add(md5.lower())
        
        for sha1 in self.patterns['sha1'].findall(text):
            extracted['sha1'].add(sha1.lower())
            
        for sha256 in self.patterns['sha256'].findall(text):
            extracted['sha256'].add(sha256.lower())
        
        # Extract CVEs
        for cve in self.patterns['cve'].findall(text):
            extracted['cves'].add(cve.upper())
        
        # Extract emails
        for email in self.patterns['email'].findall(text):
            extracted['emails'].add(email.lower())
        
        return extracted
    
    def validate_ipv4(self, ip: str) -> bool:
        """Validate IPv4 address"""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            
            for part in parts:
                num = int(part)
                if num < 0 or num > 255:
                    return False
            
            # Filter out localhost and broadcast
            if parts[0] == '0' or parts[0] == '255' or ip == '127.0.0.1':
                return False
                
            return True
        except:
            return False
    
    def validate_domain(self, domain: str) -> bool:
        """Validate domain name"""
        if len(domain) < 4 or len(domain) > 253:
            return False
        
        # Must have at least one dot
        if '.' not in domain:
            return False
        
        # Should not be an IP
        if self.patterns['ipv4'].match(domain):
            return False
        
        return True
    
    def is_private_ip(self, ip: str) -> bool:
        """Check if IP is private"""
        parts = ip.split('.')
        
        if parts[0] == '10':
            return True
        if parts[0] == '172' and 16 <= int(parts[1]) <= 31:
            return True
        if parts[0] == '192' and parts[1] == '168':
            return True
        if parts[0] == '127':
            return True
        
        return False
    
    def fetch_from_source(self, source_key: str) -> tuple:
        """Fetch data from OSINT source"""
        source = self.sources[source_key]
        
        try:
            print(f"[*] Fetching from {source['name']}...")
            
            headers = {
                'User-Agent': 'ThreatIntelCollector/1.0'
            }
            
            response = requests.get(source['url'], headers=headers, timeout=30)
            response.raise_for_status()
            
            print(f"[+] Successfully fetched from {source['name']}")
            return True, response.text
            
        except requests.RequestException as e:
            print(f"[-] Failed to fetch from {source['name']}: {str(e)}")
            return False, None
    
    def collect_intelligence(self, sources_to_use: List[str] = None):
        """Collect intelligence from selected sources"""
        if sources_to_use is None:
            sources_to_use = list(self.sources.keys())
        
        print("\n" + "="*60)
        print("CYBER THREAT INTELLIGENCE COLLECTION")
        print("="*60 + "\n")
        
        for source_key in sources_to_use:
            if source_key not in self.sources:
                print(f"[-] Unknown source: {source_key}")
                continue
            
            success, data = self.fetch_from_source(source_key)
            
            if success and data:
                extracted = self.extract_iocs_from_text(data)
                
                # Merge into main collection
                for ioc_type, values in extracted.items():
                    self.iocs[ioc_type].update(values)
                
                print(f"    Extracted: {sum(len(v) for v in extracted.values())} IOCs")
            
            # Be nice to servers
            time.sleep(1)
        
        print("\n" + "="*60)
        print("COLLECTION SUMMARY")
        print("="*60)
        self.print_summary()
    
    def print_summary(self):
        """Print summary of collected IOCs"""
        total = sum(len(v) for v in self.iocs.values())
        
        print(f"\nTotal IOCs collected: {total}\n")
        print(f"  IPv4 Addresses: {len(self.iocs['ipv4'])}")
        print(f"  Domains:        {len(self.iocs['domains'])}")
        print(f"  URLs:           {len(self.iocs['urls'])}")
        print(f"  MD5 Hashes:     {len(self.iocs['md5'])}")
        print(f"  SHA1 Hashes:    {len(self.iocs['sha1'])}")
        print(f"  SHA256 Hashes:  {len(self.iocs['sha256'])}")
        print(f"  CVEs:           {len(self.iocs['cves'])}")
        print(f"  Emails:         {len(self.iocs['emails'])}")
        
        # Show private IPs count
        private_ips = sum(1 for ip in self.iocs['ipv4'] if self.is_private_ip(ip))
        if private_ips > 0:
            print(f"\n  Private IPs found: {private_ips}")
    
    def export_to_json(self, filename: str = None):
        """Export IOCs to JSON file"""
        if filename is None:
            filename = f"threat_intel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        data = {
            'metadata': {
                'timestamp': datetime.now().isoformat(),
                'total_iocs': sum(len(v) for v in self.iocs.values()),
                'sources': list(self.sources.keys())
            },
            'iocs': {key: list(value) for key, value in self.iocs.items()}
        }
        
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        
        print(f"\n[+] Exported to {filename}")
    
    def export_to_csv(self, filename: str = None):
        """Export IOCs to CSV file"""
        if filename is None:
            filename = f"threat_intel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Type', 'Value', 'Private/Public', 'Timestamp'])
            
            timestamp = datetime.now().isoformat()
            
            for ip in self.iocs['ipv4']:
                is_private = 'Private' if self.is_private_ip(ip) else 'Public'
                writer.writerow(['IPv4', ip, is_private, timestamp])
            
            for domain in self.iocs['domains']:
                writer.writerow(['Domain', domain, 'N/A', timestamp])
            
            for url in self.iocs['urls']:
                writer.writerow(['URL', url, 'N/A', timestamp])
            
            for md5 in self.iocs['md5']:
                writer.writerow(['MD5', md5, 'N/A', timestamp])
            
            for sha1 in self.iocs['sha1']:
                writer.writerow(['SHA1', sha1, 'N/A', timestamp])
            
            for sha256 in self.iocs['sha256']:
                writer.writerow(['SHA256', sha256, 'N/A', timestamp])
            
            for cve in self.iocs['cves']:
                writer.writerow(['CVE', cve, 'N/A', timestamp])
            
            for email in self.iocs['emails']:
                writer.writerow(['Email', email, 'N/A', timestamp])
        
        print(f"[+] Exported to {filename}")
    
    def search_ioc(self, ioc: str) -> Dict:
        """Search for a specific IOC in collected data"""
        results = {'found': False, 'types': []}
        
        ioc_lower = ioc.lower()
        
        for ioc_type, values in self.iocs.items():
            if ioc_lower in [v.lower() for v in values]:
                results['found'] = True
                results['types'].append(ioc_type)
        
        return results
    
    def get_top_domains(self, n: int = 10) -> List[tuple]:
        """Get top N most common domains by TLD"""
        tld_count = {}
        
        for domain in self.iocs['domains']:
            tld = domain.split('.')[-1]
            tld_count[tld] = tld_count.get(tld, 0) + 1
        
        return sorted(tld_count.items(), key=lambda x: x[1], reverse=True)[:n]


def main():
    """Main execution function"""
    collector = ThreatIntelCollector()
    
    print("""
╔═══════════════════════════════════════════════════════════╗
║     CYBER THREAT INTELLIGENCE COLLECTION TOOL             ║
║     Automated IOC Collection from OSINT Sources           ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    # Collect from all sources
    collector.collect_intelligence()
    
    # Export results
    print("\n" + "="*60)
    print("EXPORTING RESULTS")
    print("="*60)
    
    collector.export_to_json()
    collector.export_to_csv()
    
    # Show top TLDs
    print("\n" + "="*60)
    print("TOP 10 TLDs IN COLLECTED DOMAINS")
    print("="*60)
    
    top_tlds = collector.get_top_domains(10)
    for tld, count in top_tlds:
        print(f"  .{tld:<10} {count:>5} domains")
    
    print("\n[+] Collection complete!")
    print("[*] Review the exported JSON and CSV files for full results")


if __name__ == "__main__":
    main()