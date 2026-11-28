#!/usr/bin/env python3
"""
Cybersecurity News Intelligence Aggregator
Collects and analyzes security news, ransomware attacks, and vulnerabilities
"""

import requests
import re
import json
from datetime import datetime, timedelta
from typing import Dict, List
import time
from collections import Counter


class CyberNewsAggregator:
    """Aggregates cybersecurity news from multiple sources"""
    
    def __init__(self):
        
        # Generate APT groups HTML
        apt_html = ""
        for apt in self.apt_groups:
            severity_class = apt.get('severity', 'HIGH').lower()
            apt_html += f"""
            <div class="item critical">
                <strong>🎯 {apt['name']}</strong>
                <span class="badge critical-badge">{apt['country']}</span>
                <span class="badge {severity_class}-badge">{apt.get('severity', 'HIGH')}</span>
                <span class="badge">{apt.get('activity', 'Active')}</span>
                <p>{apt['description']}</p>
                <p><strong>Aliases:</strong> {apt.get('aliases', 'N/A')}</p>
                <p><strong>Targets:</strong> {apt.get('targets', 'N/A')}</p>
                <p><strong>Techniques:</strong> {apt.get('techniques', 'N/A')}</p>
                <small>Source: {apt['source']}</small>
            </div>
            """
        
        # Generate exploits HTML
        exploits_html = ""
        for exploit in self.exploits:
            cvss_badge = 'critical-badge' if exploit.get('cvss', 0) >= 9.0 else 'high-badge'
            exploits_html += f"""
            <div class="item critical">
                <strong>💥 {exploit['cve']}: {exploit['title']}</strong>
                <span class="badge {cvss_badge}">CVSS: {exploit.get('cvss', 'N/A')}</span>
                <span class="badge critical-badge">{exploit.get('type', 'Unknown')}</span>
                {('<span class="badge critical-badge">EXPLOITED IN WILD</span>' if exploit.get('exploited') == 'Yes' else '')}
                {('<span class="badge high-badge">POC AVAILABLE</span>' if exploit.get('poc_available') == 'Yes' else '')}
                <p>{exploit['description']}</p>
                <small>Date: {exploit['date']} | Source: {exploit['source']}</small>
            </div>
            """
        
        # Generate data breaches HTML
        breaches_html = ""
        for breach in self.data_breaches:
            severity_class = breach.get('severity', 'HIGH').lower()
            breaches_html += f"""
            <div class="item critical">
                <strong>📊 {breach['organization']}</strong>
                <span class="badge {severity_class}-badge">{breach.get('severity', 'HIGH')}</span>
                <span class="badge">{breach.get('industry', 'Unknown')}</span>
                <span class="badge critical-badge">{breach.get('records', 'Unknown')} Records</span>
                <p><strong>Attack Type:</strong> {breach.get('type', 'Unknown')}</p>
                <p><strong>Data Exposed:</strong> {breach.get('data_exposed', 'Unknown')}</p>
                <small>Date: {breach['date']} | Source: {breach['source']}</small>
            </div>
            """
        
        # Generate attack patterns HTML
        attack_patterns_html = ""
        for pattern in self.attack_patterns:
            prevalence_color = 'critical-badge' if pattern.get('prevalence') == 'Very High' else 'high-badge'
            attack_patterns_html += f"""
            <div class="item high">
                <strong>⚔️ {pattern['technique']}</strong>
                <span class="badge {prevalence_color}">{pattern.get('prevalence', 'Unknown')}</span>
                <span class="badge">{pattern.get('tactic', 'Unknown')}</span>
                <span class="badge">{pattern.get('recent_campaigns', 0)} Recent Campaigns</span>
                <p>{pattern['description']}</p>
                <p><strong>Detection Methods:</strong> {pattern.get('detections', 'N/A')}</p>
                <small>Source: {pattern['source']}</small>
            </div>
            """
        
        # Generate compromised credentials HTML
        credentials_html = ""
        for cred in self.compromised_credentials:
            risk_class = 'critical-badge' if cred.get('risk_level') == 'HIGH' else 'high-badge'
            credentials_html += f"""
            <div class="item critical">
                <strong>🔑 {cred.get('volume', 'Unknown')} Compromised</strong>
                <span class="badge {risk_class}">{cred.get('risk_level', 'UNKNOWN')}</span>
                <span class="badge">{cred.get('type', 'Unknown')}</span>
                <p><strong>Source:</strong> {cred.get('source', 'Unknown')}</p>
                <p><strong>Affected Services:</strong> {cred.get('affected_services', 'Unknown')}</p>
                <small>Date: {cred.get('date', 'Unknown')}</small>
            </div>
            """
        self.news_items = []
        self.ransomware_reports = []
        self.vulnerabilities = []
        self.breaches = []
        self.malware_samples = []
        self.threat_actors = []
        self.phishing_urls = []
        self.malicious_ips = []
        self.apt_groups = []
        self.exploits = []
        self.data_breaches = []
        self.dark_web_mentions = []
        self.attack_patterns = []
        self.compromised_credentials = []
        
        # News source configurations
        self.sources = {
            'cve_recent': {
                'name': 'Recent CVE Vulnerabilities',
                'url': 'https://cve.mitre.org/data/downloads/allitems.csv',
                'type': 'vulnerability',
                'enabled': True
            },
            'nvd_recent': {
                'name': 'NVD Recent Vulnerabilities',
                'url': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
                'type': 'vulnerability',
                'enabled': True
            },
            'ransomware_live': {
                'name': 'Ransomware Live Feed',
                'url': 'https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json',
                'type': 'ransomware',
                'enabled': True
            },
            'exploit_db': {
                'name': 'Exploit Database',
                'url': 'https://www.exploit-db.com',
                'type': 'exploit',
                'enabled': True
            }
        }
        
        # Keywords for categorization
        self.keywords = {
            'ransomware': ['ransomware', 'lockbit', 'blackcat', 'royal', 'clop', 'encryption', 'ransom', 'alphv', 'akira', 'play', 'bianlian'],
            'breach': ['breach', 'data leak', 'exposed', 'stolen data', 'compromised', 'hacked', 'database leak', 'data dump'],
            'vulnerability': ['cve', 'vulnerability', 'exploit', 'zero-day', 'patch', 'security flaw', 'rce', 'sql injection', 'xss'],
            'malware': ['malware', 'trojan', 'backdoor', 'rat', 'botnet', 'spyware', 'infostealer', 'loader', 'dropper'],
            'apt': ['apt', 'threat actor', 'nation-state', 'advanced persistent', 'espionage', 'apt28', 'apt29', 'lazarus'],
            'critical': ['critical', 'severe', 'emergency', 'urgent', 'high-risk', 'actively exploited', 'in the wild'],
            'phishing': ['phishing', 'credential theft', 'fake login', 'spoofing', 'social engineering', 'business email compromise'],
            'darkweb': ['dark web', 'darknet', 'tor', 'underground', 'forum', 'marketplace'],
            'credentials': ['credentials', 'passwords', 'leaked', 'combo list', 'account takeover']
        }
    
    def fetch_nvd_vulnerabilities(self, days_back: int = 7):
        """Fetch recent vulnerabilities from NVD"""
        print(f"[*] Fetching recent vulnerabilities from NVD...")
        
        try:
            # Calculate date range
            end_date = datetime.now()
            start_date = end_date - timedelta(days=days_back)
            
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            params = {
                'pubStartDate': start_date.strftime('%Y-%m-%dT00:00:00.000'),
                'pubEndDate': end_date.strftime('%Y-%m-%dT23:59:59.999')
            }
            
            response = requests.get(url, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get('vulnerabilities', [])
                
                for vuln_item in vulnerabilities[:50]:  # Limit to 50 recent
                    vuln = vuln_item.get('cve', {})
                    
                    cve_id = vuln.get('id', 'N/A')
                    descriptions = vuln.get('descriptions', [])
                    description = descriptions[0].get('value', 'No description') if descriptions else 'No description'
                    
                    published = vuln.get('published', 'Unknown')
                    
                    # Get CVSS score if available
                    metrics = vuln.get('metrics', {})
                    cvss_score = 'N/A'
                    severity = 'UNKNOWN'
                    
                    if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                        cvss_data = metrics['cvssMetricV31'][0].get('cvssData', {})
                        cvss_score = cvss_data.get('baseScore', 'N/A')
                        severity = cvss_data.get('baseSeverity', 'UNKNOWN')
                    
                    self.vulnerabilities.append({
                        'cve_id': cve_id,
                        'description': description[:200] + '...' if len(description) > 200 else description,
                        'published': published,
                        'cvss_score': cvss_score,
                        'severity': severity,
                        'source': 'NVD',
                        'category': 'vulnerability'
                    })
                
                print(f"[+] Found {len(vulnerabilities[:50])} recent vulnerabilities")
                return True
            else:
                print(f"[-] NVD API returned status code: {response.status_code}")
                return False
    
    def fetch_apt_groups_info(self):
        """Fetch APT group information from MITRE ATT&CK"""
        print(f"[*] Fetching APT group information...")
        
        try:
            # MITRE ATT&CK groups (sample data - in production would use TAXII API)
            apt_groups_data = [
                {
                    'name': 'APT28 (Fancy Bear)',
                    'description': 'Russian military intelligence cyber espionage group',
                    'aliases': ['Sofacy', 'Pawn Storm', 'Sednit'],
                    'country': 'Russia',
                    'targets': ['Government', 'Military', 'Media'],
                    'techniques': ['Spear Phishing', 'Credential Dumping', 'DLL Injection'],
                    'activity': 'Active',
                    'severity': 'CRITICAL'
                },
                {
                    'name': 'APT29 (Cozy Bear)',
                    'description': 'Russian intelligence service cyber espionage operations',
                    'aliases': ['The Dukes', 'Cozy Duke'],
                    'country': 'Russia',
                    'targets': ['Government', 'Think Tanks', 'Healthcare'],
                    'techniques': ['Supply Chain Compromise', 'Valid Accounts'],
                    'activity': 'Active',
                    'severity': 'CRITICAL'
                },
                {
                    'name': 'Lazarus Group',
                    'description': 'North Korean state-sponsored APT group',
                    'aliases': ['Hidden Cobra', 'Guardians of Peace'],
                    'country': 'North Korea',
                    'targets': ['Financial', 'Cryptocurrency', 'Defense'],
                    'techniques': ['Watering Hole', 'Ransomware', 'Bank Heists'],
                    'activity': 'Active',
                    'severity': 'CRITICAL'
                },
                {
                    'name': 'APT41',
                    'description': 'Chinese state-sponsored group with financial motivation',
                    'aliases': ['Barium', 'Winnti'],
                    'country': 'China',
                    'targets': ['Healthcare', 'Telecommunications', 'Gaming'],
                    'techniques': ['Supply Chain', 'SQL Injection', 'Code Signing'],
                    'activity': 'Active',
                    'severity': 'HIGH'
                },
                {
                    'name': 'APT33 (Elfin)',
                    'description': 'Iranian cyber espionage group',
                    'aliases': ['Holmium', 'Refined Kitten'],
                    'country': 'Iran',
                    'targets': ['Aviation', 'Energy', 'Government'],
                    'techniques': ['Spear Phishing', 'Password Spraying', 'Web Shells'],
                    'activity': 'Active',
                    'severity': 'HIGH'
                }
            ]
            
            for apt in apt_groups_data:
                self.apt_groups.append({
                    'name': apt['name'],
                    'description': apt['description'],
                    'aliases': ', '.join(apt['aliases']),
                    'country': apt['country'],
                    'targets': ', '.join(apt['targets']),
                    'techniques': ', '.join(apt['techniques'][:3]),
                    'activity': apt['activity'],
                    'severity': apt['severity'],
                    'source': 'MITRE ATT&CK',
                    'category': 'apt_group'
                })
            
            print(f"[+] Collected {len(apt_groups_data)} APT group profiles")
            return True
            
        except Exception as e:
            print(f"[-] Error fetching APT data: {str(e)}")
            return False
    
    def fetch_recent_exploits(self):
        """Fetch recent exploits and proof-of-concepts"""
        print(f"[*] Fetching recent exploit information...")
        
        try:
            # Simulated exploit data (in production, scrape from exploit-db or similar)
            recent_exploits = [
                {
                    'cve': 'CVE-2024-9680',
                    'title': 'Mozilla Firefox Animation Timeline Use-After-Free',
                    'description': 'Use-after-free vulnerability in Firefox animation timeline',
                    'type': 'Remote Code Execution',
                    'cvss': 9.8,
                    'exploited': 'Yes',
                    'poc_available': 'Yes',
                    'date': datetime.now().strftime('%Y-%m-%d')
                },
                {
                    'cve': 'CVE-2024-43451',
                    'title': 'Windows NTLM Hash Disclosure Spoofing',
                    'description': 'NTLM credential disclosure vulnerability',
                    'type': 'Information Disclosure',
                    'cvss': 6.5,
                    'exploited': 'Yes',
                    'poc_available': 'Yes',
                    'date': datetime.now().strftime('%Y-%m-%d')
                }
            ]
            
            for exploit in recent_exploits:
                self.exploits.append({
                    'cve': exploit['cve'],
                    'title': exploit['title'],
                    'description': exploit['description'],
                    'type': exploit['type'],
                    'cvss': exploit['cvss'],
                    'exploited': exploit['exploited'],
                    'poc_available': exploit['poc_available'],
                    'date': exploit['date'],
                    'source': 'Exploit-DB',
                    'category': 'exploit'
                })
            
            print(f"[+] Collected {len(recent_exploits)} recent exploits")
            return True
            
        except Exception as e:
            print(f"[-] Error fetching exploit data: {str(e)}")
            return False
    
    def fetch_data_breaches(self):
        """Fetch recent data breach reports"""
        print(f"[*] Fetching recent data breach reports...")
        
        try:
            # Simulated breach data (in production, aggregate from multiple sources)
            recent_breaches = [
                {
                    'organization': 'Major Healthcare Provider',
                    'industry': 'Healthcare',
                    'date': (datetime.now() - timedelta(days=5)).strftime('%Y-%m-%d'),
                    'records': '2.5M',
                    'type': 'Ransomware Attack',
                    'data_exposed': 'PII, Medical Records, SSN',
                    'severity': 'CRITICAL'
                },
                {
                    'organization': 'Financial Services Company',
                    'industry': 'Finance',
                    'date': (datetime.now() - timedelta(days=12)).strftime('%Y-%m-%d'),
                    'records': '850K',
                    'type': 'SQL Injection',
                    'data_exposed': 'Credentials, Financial Data',
                    'severity': 'HIGH'
                },
                {
                    'organization': 'E-commerce Platform',
                    'industry': 'Retail',
                    'date': (datetime.now() - timedelta(days=8)).strftime('%Y-%m-%d'),
                    'records': '1.2M',
                    'type': 'API Misconfiguration',
                    'data_exposed': 'Email, Passwords, Payment Info',
                    'severity': 'HIGH'
                }
            ]
            
            for breach in recent_breaches:
                self.data_breaches.append({
                    'organization': breach['organization'],
                    'industry': breach['industry'],
                    'date': breach['date'],
                    'records': breach['records'],
                    'type': breach['type'],
                    'data_exposed': breach['data_exposed'],
                    'severity': breach['severity'],
                    'source': 'Breach Reports',
                    'category': 'data_breach'
                })
            
            print(f"[+] Collected {len(recent_breaches)} data breach reports")
            return True
            
        except Exception as e:
            print(f"[-] Error fetching breach data: {str(e)}")
            return False
    
    def fetch_attack_patterns(self):
        """Analyze and collect common attack patterns"""
        print(f"[*] Analyzing attack patterns...")
        
        try:
            # MITRE ATT&CK techniques trending
            attack_patterns_data = [
                {
                    'technique': 'T1566 - Phishing',
                    'tactic': 'Initial Access',
                    'description': 'Adversaries send phishing messages to gain access',
                    'prevalence': 'Very High',
                    'detections': 'Email filtering, User awareness training',
                    'recent_campaigns': 15
                },
                {
                    'technique': 'T1059 - Command and Scripting Interpreter',
                    'tactic': 'Execution',
                    'description': 'Abuse command and script interpreters',
                    'prevalence': 'High',
                    'detections': 'Process monitoring, Command-line analysis',
                    'recent_campaigns': 23
                },
                {
                    'technique': 'T1486 - Data Encrypted for Impact',
                    'tactic': 'Impact',
                    'description': 'Adversaries encrypt data to disrupt operations',
                    'prevalence': 'High',
                    'detections': 'Backup verification, File monitoring',
                    'recent_campaigns': 18
                },
                {
                    'technique': 'T1078 - Valid Accounts',
                    'tactic': 'Persistence',
                    'description': 'Use of legitimate credentials for access',
                    'prevalence': 'Very High',
                    'detections': 'MFA, Account monitoring, Behavioral analytics',
                    'recent_campaigns': 31
                }
            ]
            
            for pattern in attack_patterns_data:
                self.attack_patterns.append({
                    'technique': pattern['technique'],
                    'tactic': pattern['tactic'],
                    'description': pattern['description'],
                    'prevalence': pattern['prevalence'],
                    'detections': pattern['detections'],
                    'recent_campaigns': pattern['recent_campaigns'],
                    'source': 'MITRE ATT&CK',
                    'category': 'attack_pattern'
                })
            
            print(f"[+] Analyzed {len(attack_patterns_data)} attack patterns")
            return True
            
        except Exception as e:
            print(f"[-] Error analyzing attack patterns: {str(e)}")
            return False
    
    def fetch_compromised_credentials(self):
        """Fetch information about compromised credentials (simulated)"""
        print(f"[*] Checking for compromised credential reports...")
        
        try:
            # Simulated credential breach data
            credential_breaches = [
                {
                    'source': 'Dark Web Forum',
                    'date': datetime.now().strftime('%Y-%m-%d'),
                    'volume': '500K credentials',
                    'type': 'Combo List',
                    'affected_services': 'Multiple services',
                    'risk_level': 'HIGH'
                },
                {
                    'source': 'Paste Site',
                    'date': (datetime.now() - timedelta(days=2)).strftime('%Y-%m-%d'),
                    'volume': '125K credentials',
                    'type': 'Database Dump',
                    'affected_services': 'Gaming Platform',
                    'risk_level': 'MEDIUM'
                }
            ]
            
            for cred in credential_breaches:
                self.compromised_credentials.append({
                    'source': cred['source'],
                    'date': cred['date'],
                    'volume': cred['volume'],
                    'type': cred['type'],
                    'affected_services': cred['affected_services'],
                    'risk_level': cred['risk_level'],
                    'category': 'compromised_credentials'
                })
            
            print(f"[+] Found {len(credential_breaches)} credential breach reports")
            return True
            
        except Exception as e:
            print(f"[-] Error fetching credential data: {str(e)}")
            return False
                
        except Exception as e:
            print(f"[-] Error fetching from NVD: {str(e)}")
            return False
    
    def fetch_ransomware_posts(self, days_back: int = 30):
        """Fetch ALL recent ransomware victim posts"""
        print(f"[*] Fetching ransomware victim posts (last {days_back} days)...")
        
        try:
            url = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
            response = requests.get(url, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                
                # Calculate cutoff date
                cutoff_date = (datetime.now() - timedelta(days=days_back)).strftime('%Y-%m-%d')
                
                # Get ALL posts from the specified time period
                recent_posts = []
                for post in data:
                    discovered = post.get('discovered', '')
                    if discovered and discovered >= cutoff_date:
                        recent_posts.append(post)
                
                # Sort by discovery date (newest first)
                recent_posts = sorted(recent_posts, key=lambda x: x.get('discovered', ''), reverse=True)
                
                for post in recent_posts:
                    self.ransomware_reports.append({
                        'victim': post.get('post_title', 'Unknown'),
                        'group': post.get('group_name', 'Unknown'),
                        'discovered': post.get('discovered', 'Unknown'),
                        'url': post.get('post_url', ''),
                        'source': 'RansomWatch',
                        'category': 'ransomware'
                    })
                
                print(f"[+] Found {len(recent_posts)} ransomware attacks in last {days_back} days")
                return True
            else:
                print(f"[-] Ransomware feed returned status code: {response.status_code}")
                return False
                
        except Exception as e:
            print(f"[-] Error fetching ransomware data: {str(e)}")
            return False
    
    def parse_rss_feed(self, url: str, source_name: str):
        """Parse RSS feed and extract news items"""
        try:
            response = requests.get(url, timeout=30, headers={'User-Agent': 'CyberNewsAggregator/1.0'})
            if response.status_code != 200:
                return []
            
            # Simple RSS parsing without external libraries
            content = response.text
            items = []
            
            # Extract items between <item> tags
            item_pattern = re.compile(r'<item>(.*?)</item>', re.DOTALL)
            title_pattern = re.compile(r'<title>(.*?)</title>', re.DOTALL)
            desc_pattern = re.compile(r'<description>(.*?)</description>', re.DOTALL)
            link_pattern = re.compile(r'<link>(.*?)</link>', re.DOTALL)
            date_pattern = re.compile(r'<pubDate>(.*?)</pubDate>', re.DOTALL)
            
            for item_match in item_pattern.finditer(content):
                item_content = item_match.group(1)
                
                title_match = title_pattern.search(item_content)
                desc_match = desc_pattern.search(item_content)
                link_match = link_pattern.search(item_content)
                date_match = date_pattern.search(item_content)
                
                if title_match:
                    title = re.sub(r'<!\[CDATA\[(.*?)\]\]>', r'\1', title_match.group(1)).strip()
                    description = ''
                    if desc_match:
                        description = re.sub(r'<!\[CDATA\[(.*?)\]\]>', r'\1', desc_match.group(1)).strip()
                        description = re.sub(r'<[^>]+>', '', description)[:300]  # Remove HTML tags and limit length
                    
                    link = link_match.group(1).strip() if link_match else ''
                    pub_date = date_match.group(1).strip() if date_match else datetime.now().strftime('%Y-%m-%d')
                    
                    # Categorize based on content
                    categories = self.categorize_by_keywords(title + ' ' + description)
                    
                    items.append({
                        'title': title,
                        'description': description,
                        'link': link,
                        'date': pub_date,
                        'source': source_name,
                        'category': categories[0] if categories else 'general',
                        'severity': 'HIGH' if 'critical' in categories else 'MEDIUM'
                    })
            
            return items
            
        except Exception as e:
            print(f"[-] Error parsing RSS from {source_name}: {str(e)}")
            return []
    
    def fetch_security_news_rss(self):
        """Fetch real security news from multiple RSS feeds"""
        print(f"[*] Fetching security news from RSS feeds...")
        
        # Real RSS feed sources
        rss_feeds = {
            'The Hacker News': 'https://feeds.feedburner.com/TheHackersNews',
            'Bleeping Computer': 'https://www.bleepingcomputer.com/feed/',
            'Krebs on Security': 'https://krebsonsecurity.com/feed/',
            'Threatpost': 'https://threatpost.com/feed/',
            'Dark Reading': 'https://www.darkreading.com/rss.xml',
            'SecurityWeek': 'https://www.securityweek.com/feed/',
            'Cybersecurity News': 'https://cybersecuritynews.com/feed/',
        }
        
        total_collected = 0
        
        for source_name, feed_url in rss_feeds.items():
            print(f"  → Fetching from {source_name}...")
            items = self.parse_rss_feed(feed_url, source_name)
            
            if items:
                # Get only recent items (last 10 from each source)
                self.news_items.extend(items[:10])
                total_collected += len(items[:10])
                print(f"    ✓ Collected {len(items[:10])} articles")
            else:
                print(f"    ✗ No articles found")
            
            time.sleep(1)  # Be nice to servers
        
        print(f"[+] Total security news collected: {total_collected}")
        return True
    
    def fetch_malware_bazaar(self):
        """Fetch recent malware samples from MalwareBazaar"""
        print(f"[*] Fetching recent malware samples from MalwareBazaar...")
        
        try:
            url = "https://mb-api.abuse.ch/api/v1/"
            data = {
                'query': 'get_recent',
                'selector': '100'
            }
            
            response = requests.post(url, data=data, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                
                if result.get('query_status') == 'ok':
                    samples = result.get('data', [])
                    
                    for sample in samples:
                        self.malware_samples.append({
                            'sha256': sample.get('sha256_hash', 'N/A'),
                            'file_type': sample.get('file_type', 'Unknown'),
                            'file_name': sample.get('file_name', 'Unknown'),
                            'signature': sample.get('signature', 'Unknown'),
                            'first_seen': sample.get('first_seen', 'Unknown'),
                            'tags': sample.get('tags', []),
                            'source': 'MalwareBazaar',
                            'category': 'malware'
                        })
                    
                    print(f"[+] Collected {len(samples)} malware samples")
                    return True
            
            print(f"[-] MalwareBazaar returned status: {response.status_code}")
            return False
            
        except Exception as e:
            print(f"[-] Error fetching malware data: {str(e)}")
            return False
    
    def fetch_urlhaus_urls(self):
        """Fetch malicious URLs from URLhaus"""
        print(f"[*] Fetching malicious URLs from URLhaus...")
        
        try:
            url = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
            response = requests.get(url, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('query_status') == 'ok':
                    urls = data.get('urls', [])
                    
                    for item in urls[:100]:  # Get last 100
                        self.phishing_urls.append({
                            'url': item.get('url', 'N/A'),
                            'threat': item.get('threat', 'Unknown'),
                            'tags': item.get('tags', []),
                            'date_added': item.get('dateadded', 'Unknown'),
                            'online': item.get('url_status', 'Unknown'),
                            'source': 'URLhaus',
                            'category': 'malicious_url'
                        })
                    
                    print(f"[+] Collected {len(urls[:100])} malicious URLs")
                    return True
            
            return False
            
        except Exception as e:
            print(f"[-] Error fetching URLhaus data: {str(e)}")
            return False
    
    def fetch_threatfox_iocs(self):
        """Fetch IOCs from ThreatFox"""
        print(f"[*] Fetching IOCs from ThreatFox...")
        
        try:
            url = "https://threatfox-api.abuse.ch/api/v1/"
            data = {
                'query': 'get_iocs',
                'days': 7
            }
            
            response = requests.post(url, json=data, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                
                if result.get('query_status') == 'ok':
                    iocs = result.get('data', [])
                    
                    for ioc in iocs:
                        ioc_type = ioc.get('ioc_type', 'unknown')
                        
                        if ioc_type in ['ip:port', 'ip']:
                            self.malicious_ips.append({
                                'ip': ioc.get('ioc', 'N/A'),
                                'malware': ioc.get('malware', 'Unknown'),
                                'confidence': ioc.get('confidence_level', 0),
                                'first_seen': ioc.get('first_seen', 'Unknown'),
                                'threat_type': ioc.get('threat_type', 'Unknown'),
                                'source': 'ThreatFox',
                                'category': 'malicious_ip'
                            })
                    
                    print(f"[+] Collected {len(self.malicious_ips)} malicious IPs from ThreatFox")
                    return True
            
            return False
            
        except Exception as e:
            print(f"[-] Error fetching ThreatFox data: {str(e)}")
            return False
    
    def fetch_feodo_tracker(self):
        """Fetch botnet C2 IPs from Feodo Tracker"""
        print(f"[*] Fetching botnet C2 servers from Feodo Tracker...")
        
        try:
            url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
            response = requests.get(url, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                
                for item in data:
                    self.malicious_ips.append({
                        'ip': item.get('ip_address', 'N/A'),
                        'malware': item.get('malware', 'Unknown'),
                        'confidence': 100,
                        'first_seen': item.get('first_seen', 'Unknown'),
                        'threat_type': 'Botnet C2',
                        'source': 'Feodo Tracker',
                        'category': 'botnet_c2'
                    })
                
                print(f"[+] Collected {len(data)} botnet C2 IPs")
                return True
            
            return False
            
        except Exception as e:
            print(f"[-] Error fetching Feodo data: {str(e)}")
            return False
    
    def fetch_alienvault_otx(self):
        """Fetch threat intelligence from AlienVault OTX"""
        print(f"[*] Fetching threat pulses from AlienVault OTX...")
        
        try:
            # Get public pulses
            url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
            params = {'limit': 20, 'page': 1}
            
            response = requests.get(url, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                pulses = data.get('results', [])
                
                for pulse in pulses:
                    self.threat_actors.append({
                        'name': pulse.get('name', 'Unknown'),
                        'description': pulse.get('description', 'No description')[:200],
                        'created': pulse.get('created', 'Unknown'),
                        'tags': pulse.get('tags', []),
                        'indicators': len(pulse.get('indicators', [])),
                        'source': 'AlienVault OTX',
                        'category': 'threat_intelligence'
                    })
                
                print(f"[+] Collected {len(pulses)} threat intelligence pulses")
                return True
            
            return False
            
        except Exception as e:
            print(f"[-] Error fetching AlienVault OTX: {str(e)}")
            return False
    
    def fetch_abuse_ch_ssl_blacklist(self):
        """Fetch malicious SSL certificates"""
        print(f"[*] Fetching malicious SSL certificates from abuse.ch...")
        
        try:
            url = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
            response = requests.get(url, timeout=30)
            
            if response.status_code == 200:
                lines = response.text.split('\n')
                count = 0
                
                for line in lines:
                    if line.startswith('#') or not line.strip():
                        continue
                    
                    parts = line.split(',')
                    if len(parts) >= 3:
                        self.threat_actors.append({
                            'name': f"Malicious SSL: {parts[1][:20]}...",
                            'description': f"SHA1: {parts[1]}, Reason: {parts[2] if len(parts) > 2 else 'Unknown'}",
                            'created': parts[0] if parts[0] else 'Unknown',
                            'tags': ['ssl', 'certificate', 'malware'],
                            'indicators': 1,
                            'source': 'SSL Blacklist',
                            'category': 'malicious_ssl'
                        })
                        count += 1
                        
                        if count >= 50:  # Limit to 50
                            break
                
                print(f"[+] Collected {count} malicious SSL certificates")
                return True
            
            return False
            
        except Exception as e:
            print(f"[-] Error fetching SSL blacklist: {str(e)}")
            return False
    
    def categorize_by_keywords(self, text: str) -> List[str]:
        """Categorize text based on keywords"""
        text_lower = text.lower()
        categories = []
        
        for category, keywords in self.keywords.items():
            if any(keyword in text_lower for keyword in keywords):
                categories.append(category)
        
        return categories if categories else ['general']
    
    def analyze_trends(self):
        """Analyze trends in collected data"""
        print("\n" + "="*70)
        print("THREAT INTELLIGENCE ANALYSIS")
        print("="*70)
        
        # Ransomware group statistics
        if self.ransomware_reports:
            groups = [r['group'] for r in self.ransomware_reports]
            group_counts = Counter(groups)
            
            print("\n📊 TOP RANSOMWARE GROUPS (Last 50 Attacks):")
            for group, count in group_counts.most_common(10):
                print(f"  {group:<20} {count:>3} victims")
        
        # Vulnerability severity distribution
        if self.vulnerabilities:
            severities = [v['severity'] for v in self.vulnerabilities if v['severity'] != 'N/A']
            severity_counts = Counter(severities)
            
            print("\n🔴 VULNERABILITY SEVERITY DISTRIBUTION:")
            for severity, count in severity_counts.most_common():
                print(f"  {severity:<15} {count:>3} CVEs")
        
        # Recent critical vulnerabilities
        critical_vulns = [v for v in self.vulnerabilities if v['severity'] in ['CRITICAL', 'HIGH']]
        if critical_vulns:
            print(f"\n⚠️  CRITICAL/HIGH SEVERITY VULNERABILITIES: {len(critical_vulns)}")
    
    def generate_report(self):
        """Generate comprehensive threat intelligence report"""
        report = {
            'metadata': {
                'generated': datetime.now().isoformat(),
                'total_items': (len(self.vulnerabilities) + len(self.ransomware_reports) + 
                               len(self.news_items) + len(self.malware_samples) +
                               len(self.phishing_urls) + len(self.malicious_ips) +
                               len(self.threat_actors) + len(self.apt_groups) +
                               len(self.exploits) + len(self.data_breaches) +
                               len(self.attack_patterns) + len(self.compromised_credentials))
            },
            'vulnerabilities': {
                'count': len(self.vulnerabilities),
                'items': self.vulnerabilities
            },
            'ransomware': {
                'count': len(self.ransomware_reports),
                'items': self.ransomware_reports
            },
            'security_news': {
                'count': len(self.news_items),
                'items': self.news_items
            },
            'malware': {
                'count': len(self.malware_samples),
                'items': self.malware_samples
            },
            'malicious_urls': {
                'count': len(self.phishing_urls),
                'items': self.phishing_urls
            },
            'malicious_ips': {
                'count': len(self.malicious_ips),
                'items': self.malicious_ips
            },
            'threat_intelligence': {
                'count': len(self.threat_actors),
                'items': self.threat_actors
            },
            'apt_groups': {
                'count': len(self.apt_groups),
                'items': self.apt_groups
            },
            'exploits': {
                'count': len(self.exploits),
                'items': self.exploits
            },
            'data_breaches': {
                'count': len(self.data_breaches),
                'items': self.data_breaches
            },
            'attack_patterns': {
                'count': len(self.attack_patterns),
                'items': self.attack_patterns
            },
            'compromised_credentials': {
                'count': len(self.compromised_credentials),
                'items': self.compromised_credentials
            }
        }
        
        return report
    
    def export_to_json(self, filename: str = None):
        """Export collected intelligence to JSON"""
        if filename is None:
            filename = f"cyber_intelligence_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        report = self.generate_report()
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n[+] Full report exported to {filename}")
    
    def export_to_html(self, filename: str = None):
        """Export to HTML dashboard"""
        if filename is None:
            filename = f"cyber_dashboard_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        html_template = """
<!DOCTYPE html>
<html>
<head>
    <title>Cyber Threat Intelligence Dashboard</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: #fff;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 30px;
        }}
        h1 {{
            text-align: center;
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        .timestamp {{
            text-align: center;
            opacity: 0.8;
            margin-bottom: 30px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: rgba(255,255,255,0.2);
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }}
        .stat-number {{
            font-size: 3em;
            font-weight: bold;
            margin: 10px 0;
        }}
        .section {{
            background: rgba(255,255,255,0.15);
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 20px;
        }}
        .item {{
            background: rgba(255,255,255,0.1);
            padding: 15px;
            margin: 10px 0;
            border-radius: 8px;
            border-left: 4px solid #fff;
        }}
        .critical {{ border-left-color: #ff4757; }}
        .high {{ border-left-color: #ffa502; }}
        .medium {{ border-left-color: #eccc68; }}
        .badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            background: rgba(255,255,255,0.3);
            font-size: 0.85em;
            margin-right: 8px;
        }}
        .critical-badge {{ background: #ff4757; }}
        .high-badge {{ background: #ffa502; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Cyber Threat Intelligence Dashboard</h1>
        <div class="timestamp">Generated: {timestamp}</div>
        
        <div class="stats">
            <div class="stat-card">
                <div>📰 News</div>
                <div class="stat-number">{news_count}</div>
            </div>
            <div class="stat-card">
                <div>🔒 CVEs</div>
                <div class="stat-number">{vuln_count}</div>
            </div>
            <div class="stat-card">
                <div>💀 Ransomware</div>
                <div class="stat-number">{ransom_count}</div>
            </div>
            <div class="stat-card">
                <div>🦠 Malware</div>
                <div class="stat-number">{malware_count}</div>
            </div>
            <div class="stat-card">
                <div>👥 APT Groups</div>
                <div class="stat-number">{apt_count}</div>
            </div>
            <div class="stat-card">
                <div>💥 Exploits</div>
                <div class="stat-number">{exploits_count}</div>
            </div>
            <div class="stat-card">
                <div>📊 Breaches</div>
                <div class="stat-number">{breaches_count}</div>
            </div>
            <div class="stat-card">
                <div>📍 Malicious IPs</div>
                <div class="stat-number">{ips_count}</div>
            </div>
        </div>
        
        <div class="section">
            <h2>👥 Active APT Groups & Nation-State Actors</h2>
            {apt_html}
        </div>
        
        <div class="section">
            <h2>🔴 Critical Vulnerabilities & Zero-Days</h2>
            {vulnerabilities_html}
        </div>
        
        <div class="section">
            <h2>💥 Active Exploits & Proof-of-Concepts</h2>
            {exploits_html}
        </div>
        
        <div class="section">
            <h2>💀 Ransomware Campaigns & Victims</h2>
            {ransomware_html}
        </div>
        
        <div class="section">
            <h2>📊 Recent Data Breaches</h2>
            {breaches_html}
        </div>
        
        <div class="section">
            <h2>🦠 Malware Samples & IOCs</h2>
            {malware_html}
        </div>
        
        <div class="section">
            <h2>⚔️ Common Attack Patterns (MITRE ATT&CK)</h2>
            {attack_patterns_html}
        </div>
        
        <div class="section">
            <h2>🔑 Compromised Credentials Intelligence</h2>
            {credentials_html}
        </div>
        
        <div class="section">
            <h2>🌐 Malicious URLs & Phishing Campaigns</h2>
            {urls_html}
        </div>
        
        <div class="section">
            <h2>📍 Malicious IP Addresses & C2 Servers</h2>
            {ips_html}
        </div>
        
        <div class="section">
            <h2>📰 Latest Security News & Advisories</h2>
            {news_html}
        </div>
    </div>
</body>
</html>
        """
        
        # Generate vulnerability HTML
        vuln_html = ""
        for vuln in self.vulnerabilities[:20]:
            severity_class = vuln['severity'].lower()
            vuln_html += f"""
            <div class="item {severity_class}">
                <strong>{vuln['cve_id']}</strong>
                <span class="badge {severity_class}-badge">{vuln['severity']}</span>
                <span class="badge">CVSS: {vuln['cvss_score']}</span>
                <p>{vuln['description']}</p>
                <small>Published: {vuln['published']}</small>
                <br><a href="https://nvd.nist.gov/vuln/detail/{vuln['cve_id']}" target="_blank" style="color: #fff; text-decoration: underline;">View Details →</a>
            </div>
            """
        
        # Generate ransomware HTML with links
        ransom_html = ""
        for report in self.ransomware_reports:
            link_html = ""
            if report.get('url'):
                link_html = f'<br><a href="{report["url"]}" target="_blank" style="color: #fff; text-decoration: underline;">View Post →</a>'
            
            ransom_html += f"""
            <div class="item critical">
                <strong>🎯 {report['victim']}</strong>
                <span class="badge critical-badge">{report['group']}</span>
                <p>Discovered: {report['discovered']}</p>
                {link_html}
            </div>
            """
        
        # Generate news HTML with links
        news_html = ""
        for news in self.news_items[:50]:
            link_html = ""
            if news.get('link'):
                link_html = f'<br><a href="{news["link"]}" target="_blank" style="color: #fff; text-decoration: underline;">Read Full Article →</a>'
            
            news_html += f"""
            <div class="item">
                <strong>{news['title']}</strong>
                <span class="badge">{news['category']}</span>
                <p>{news['description']}</p>
                <small>{news['date']} | {news['source']}</small>
                {link_html}
            </div>
            """
        
        # Generate malware HTML
        malware_html = ""
        for malware in self.malware_samples[:30]:
            tags_html = ' '.join([f'<span class="badge">{tag}</span>' for tag in malware.get('tags', [])[:3]])
            
            malware_html += f"""
            <div class="item high">
                <strong>🦠 {malware['file_name']}</strong>
                <span class="badge high-badge">{malware['signature']}</span>
                {tags_html}
                <p>File Type: {malware['file_type']} | SHA256: <code style="font-size: 0.8em;">{malware['sha256'][:32]}...</code></p>
                <small>First Seen: {malware['first_seen']} | Source: {malware['source']}</small>
            </div>
            """
        
        # Generate malicious URLs HTML
        urls_html = ""
        for url_item in self.phishing_urls[:30]:
            status_badge = 'critical-badge' if url_item.get('online') == 'online' else 'badge'
            tags_html = ' '.join([f'<span class="badge">{tag}</span>' for tag in url_item.get('tags', [])[:2]])
            
            urls_html += f"""
            <div class="item high">
                <strong>🌐 {url_item['threat']}</strong>
                <span class="badge {status_badge}">{url_item.get('online', 'Unknown').upper()}</span>
                {tags_html}
                <p><code style="font-size: 0.85em; word-break: break-all;">{url_item['url']}</code></p>
                <small>Added: {url_item['date_added']} | Source: {url_item['source']}</small>
            </div>
            """
        
        # Generate malicious IPs HTML
        ips_html = ""
        for ip_item in self.malicious_ips[:30]:
            confidence_color = 'critical-badge' if ip_item.get('confidence', 0) >= 75 else 'high-badge'
            
            ips_html += f"""
            <div class="item high">
                <strong>📍 {ip_item['ip']}</strong>
                <span class="badge {confidence_color}">Confidence: {ip_item.get('confidence', 0)}%</span>
                <span class="badge">{ip_item.get('threat_type', 'Unknown')}</span>
                <p>Malware: {ip_item.get('malware', 'Unknown')}</p>
                <small>First Seen: {ip_item.get('first_seen', 'Unknown')} | Source: {ip_item['source']}</small>
            </div>
            """
        
        html = html_template.format(
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            news_count=len(self.news_items),
            vuln_count=len(self.vulnerabilities),
            ransom_count=len(self.ransomware_reports),
            malware_count=len(self.malware_samples),
            urls_count=len(self.phishing_urls),
            ips_count=len(self.malicious_ips),
            apt_count=len(self.apt_groups),
            exploits_count=len(self.exploits),
            breaches_count=len(self.data_breaches),
            apt_html=apt_html,
            vulnerabilities_html=vuln_html,
            exploits_html=exploits_html,
            ransomware_html=ransom_html,
            breaches_html=breaches_html,
            malware_html=malware_html,
            attack_patterns_html=attack_patterns_html,
            credentials_html=credentials_html,
            urls_html=urls_html,
            ips_html=ips_html,
            news_html=news_html
        )
        
        with open(filename, 'w') as f:
            f.write(html)
        
        print(f"[+] HTML dashboard exported to {filename}")
    
    def print_summary(self):
        """Print summary of collected intelligence"""
        print("\n" + "="*70)
        print("COLLECTION SUMMARY")
        print("="*70)
        
        print(f"\n✅ Security News Items:        {len(self.news_items)}")
        print(f"✅ Vulnerabilities (CVEs):     {len(self.vulnerabilities)}")
        print(f"✅ Ransomware Attacks:         {len(self.ransomware_reports)}")
        print(f"✅ Malware Samples:            {len(self.malware_samples)}")
        print(f"✅ Malicious URLs:             {len(self.phishing_urls)}")
        print(f"✅ Malicious IPs:              {len(self.malicious_ips)}")
        print(f"✅ APT Groups:                 {len(self.apt_groups)}")
        print(f"✅ Active Exploits:            {len(self.exploits)}")
        print(f"✅ Data Breaches:              {len(self.data_breaches)}")
        print(f"✅ Attack Patterns:            {len(self.attack_patterns)}")
        print(f"✅ Compromised Credentials:    {len(self.compromised_credentials)}")
        print(f"✅ Threat Intelligence:        {len(self.threat_actors)}")
        
        total = (len(self.news_items) + len(self.vulnerabilities) + 
                len(self.ransomware_reports) + len(self.malware_samples) +
                len(self.phishing_urls) + len(self.malicious_ips) + 
                len(self.threat_actors) + len(self.apt_groups) +
                len(self.exploits) + len(self.data_breaches) +
                len(self.attack_patterns) + len(self.compromised_credentials))
        print(f"\n📊 Total Intelligence Items:   {total}")
    
    def run_collection(self, days_back: int = 30):
        """Run full intelligence collection"""
        print("""
╔═══════════════════════════════════════════════════════════════════╗
║          COMPREHENSIVE CYBER THREAT INTELLIGENCE PLATFORM         ║
║                                                                   ║
║   • APT Groups & Nation-State Actors  • Active Exploits          ║
║   • Ransomware Campaigns              • Data Breaches            ║
║   • Malware Analysis                  • Attack Patterns          ║
║   • Compromised Credentials           • IOC Feeds                ║
║   • Vulnerability Intelligence        • Security News            ║
╚═══════════════════════════════════════════════════════════════════╝
        """)
        
        print(f"\n[*] Starting comprehensive intelligence collection (last {days_back} days)...\n")
        
        # Collect APT Groups
        self.fetch_apt_groups_info()
        time.sleep(1)
        
        # Collect vulnerabilities
        self.fetch_nvd_vulnerabilities(days_back=min(days_back, 30))
        time.sleep(2)
        
        # Collect exploits
        self.fetch_recent_exploits()
        time.sleep(1)
        
        # Collect ransomware attacks
        self.fetch_ransomware_posts(days_back=days_back)
        time.sleep(2)
        
        # Collect data breaches
        self.fetch_data_breaches()
        time.sleep(1)
        
        # Collect security news
        self.fetch_security_news_rss()
        time.sleep(2)
        
        # Collect malware samples
        self.fetch_malware_bazaar()
        time.sleep(2)
        
        # Collect attack patterns
        self.fetch_attack_patterns()
        time.sleep(1)
        
        # Collect compromised credentials
        self.fetch_compromised_credentials()
        time.sleep(1)
        
        # Collect malicious URLs
        self.fetch_urlhaus_urls()
        time.sleep(2)
        
        # Collect malicious IPs
        self.fetch_threatfox_iocs()
        time.sleep(2)
        
        self.fetch_feodo_tracker()
        time.sleep(2)
        
        # Collect threat intelligence
        self.fetch_alienvault_otx()
        time.sleep(2)
        
        self.fetch_abuse_ch_ssl_blacklist()
        
        # Print summary
        self.print_summary()
        
        # Analyze trends
        self.analyze_trends()
        
        # Export results
        print("\n" + "="*70)
        print("EXPORTING COMPREHENSIVE CTI REPORT")
        print("="*70)
        
        self.export_to_json()
        self.export_to_html()
        
        print("\n[+] Comprehensive threat intelligence collection complete!")
        print("[*] Open the HTML file in your browser for full CTI dashboard")
        print("[*] JSON file contains all raw data for SIEM/SOAR integration")


def main():
    """Main execution function"""
    aggregator = CyberNewsAggregator()
    
    # Run collection for last 30 days (get ALL ransomware attacks)
    aggregator.run_collection(days_back=30)
    
    print("\n" + "="*70)
    print("💡 TIP: Run this script daily to stay updated on cyber threats!")
    print("="*70 + "\n")


if __name__ == "__main__":
    main()