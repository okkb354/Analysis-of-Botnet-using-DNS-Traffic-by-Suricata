import json
import math
import re
import time
from collections import defaultdict, Counter
from datetime import datetime, timedelta
import hashlib
import socket
import struct

class DNSAnalyzer:
    """Advanced DNS analyzer for botnet detection"""
    
    def __init__(self):
        self.query_stats = defaultdict(list)
        self.domain_entropy_cache = {}
        self.nxdomain_stats = defaultdict(int)
        self.fast_flux_candidates = defaultdict(set)
        self.suspicious_patterns = []
        self.whitelist_domains = self._load_whitelist()
        self.blacklist_domains = self._load_blacklist()
        
        # Detection settings
        self.entropy_threshold = 3.5
        self.nxdomain_threshold = 0.2  # 20%
        self.query_frequency_threshold = 100  # queries per minute
        self.dga_length_threshold = 15
        
    def _load_whitelist(self):
        """Loads whitelisted domains"""
        whitelist = {
            'google.com', 'microsoft.com', 'amazon.com', 'facebook.com',
            'apple.com', 'netflix.com', 'youtube.com', 'twitter.com',
            'linkedin.com', 'instagram.com', 'github.com', 'stackoverflow.com',
            'wikipedia.org', 'cloudflare.com', 'akamai.com', 'fastly.com'
        }
        return whitelist
    
    def _load_blacklist(self):
        """Loads blacklisted domains"""
        blacklist = {
            'malware.com', 'botnet.net', 'c2server.org',
            'suspicious.tk', 'malicious.ml'
        }
        return blacklist
    
    def calculate_entropy(self, domain):
        """Calculates entropy for a domain name"""
        if domain in self.domain_entropy_cache:
            return self.domain_entropy_cache[domain]
        
        # Remove TLD to focus on the main part
        domain_parts = domain.split('.')
        if len(domain_parts) > 1:
            main_domain = domain_parts[0]
        else:
            main_domain = domain
        
        # Calculate entropy
        if not main_domain:
            return 0
        
        char_counts = Counter(main_domain.lower())
        domain_length = len(main_domain)
        
        entropy = 0
        for count in char_counts.values():
            probability = count / domain_length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        self.domain_entropy_cache[domain] = entropy
        return entropy
    
    def is_dga_domain(self, domain):
        """Detects DGA (Domain Generation Algorithm) domains"""
        # Check length
        domain_parts = domain.split('.')
        if len(domain_parts) < 2:
            return False
        
        main_domain = domain_parts[0]
        
        # Check suspicious length
        if len(main_domain) < self.dga_length_threshold:
            return False
        
        # Check entropy
        entropy = self.calculate_entropy(domain)
        if entropy < self.entropy_threshold:
            return False
        
        # Check suspicious patterns
        suspicious_patterns = [
            r'^[a-z]{8,12}$',  # letters only of a certain length
            r'^[a-z]+[0-9]+[a-z]+$',  # letters then numbers then letters
            r'^[bcdfghjklmnpqrstvwxyz]{8,}$',  # consonants only
        ]
        
        for pattern in suspicious_patterns:
            if re.match(pattern, main_domain, re.IGNORECASE):
                return True
        
        return False
    
    def detect_dns_tunneling(self, query_data):
        """Detects DNS Tunneling"""
        suspicious_indicators = []
        
        # Check query size
        if query_data.get('query_length', 0) > 200:
            suspicious_indicators.append("Large query size")
        
        # Check uncommon record types
        record_type = query_data.get('record_type', 'A')
        if record_type in ['TXT', 'NULL', 'CNAME'] and query_data.get('query_length', 0) > 100:
            suspicious_indicators.append(f"Suspicious {record_type} record with large payload")
        
        # Check long subdomains
        domain = query_data.get('domain', '')
        if '.' in domain:
            subdomain = domain.split('.')[0]
            if len(subdomain) > 30:
                suspicious_indicators.append("Long subdomain (possible tunneling)")
        
        # Check encrypted patterns (Base64-like)
        if re.match(r'^[A-Za-z0-9+/]{20,}={0,2}', domain):
            suspicious_indicators.append("Base64-like encoding detected")
        
        return suspicious_indicators
    
    def detect_fast_flux(self, domain, ip_addresses):
        """Detects Fast Flux Networks"""
        if not ip_addresses:
            return False
        
        # Add IP addresses for the domain
        self.fast_flux_candidates[domain].update(ip_addresses)
        
        # Check number of different IP addresses
        unique_ips = len(self.fast_flux_candidates[domain])
        
        # If the domain has a large number of different IP addresses
        if unique_ips > 10:
            return True
        
        return False
    
    def analyze_nxdomain_rate(self, source_ip, is_nxdomain=False):
        """Analyzes NXDomain rate"""
        current_time = time.time()
        
        # Add query to statistics
        if source_ip not in self.query_stats:
            self.query_stats[source_ip] = []
        
        self.query_stats[source_ip].append({
            'timestamp': current_time,
            'is_nxdomain': is_nxdomain
        })
        
        # Clean up old data (older than 10 minutes)
        cutoff_time = current_time - 600  # 10 minutes
        self.query_stats[source_ip] = [
            query for query in self.query_stats[source_ip]
            if query['timestamp'] > cutoff_time
        ]
        
        # Calculate NXDomain rate
        total_queries = len(self.query_stats[source_ip])
        nxdomain_queries = sum(1 for q in self.query_stats[source_ip] if q['is_nxdomain'])
        
        if total_queries > 10:  # Minimum queries for analysis
            nxdomain_rate = nxdomain_queries / total_queries
            return nxdomain_rate > self.nxdomain_threshold
        
        return False
    
    def analyze_query_frequency(self, source_ip):
        """Analyzes query frequency"""
        current_time = time.time()
        cutoff_time = current_time - 60  # 1 minute
        
        if source_ip not in self.query_stats:
            return False
        
        recent_queries = [
            query for query in self.query_stats[source_ip]
            if query['timestamp'] > cutoff_time
        ]
        
        return len(recent_queries) > self.query_frequency_threshold
    
    def detect_suspicious_tlds(self, domain):
        """Detects suspicious Top-Level Domains (TLDs)"""
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.pw', '.cc']
        
        for tld in suspicious_tlds:
            if domain.endswith(tld):
                return True
        
        return False
    
    def analyze_temporal_patterns(self, source_ip):
        """Analyzes temporal patterns of queries"""
        if source_ip not in self.query_stats:
            return []
        
        suspicious_patterns = []
        current_hour = datetime.now().hour
        
        # Check activity during unusual hours (midnight - 6 AM)
        if 0 <= current_hour <= 6:
            recent_queries = [
                q for q in self.query_stats[source_ip]
                if time.time() - q['timestamp'] < 3600  # Last hour
            ]
            if len(recent_queries) > 50:
                suspicious_patterns.append("High activity during night hours")
        
        # Check for regular patterns (heartbeat)
        timestamps = [q['timestamp'] for q in self.query_stats[source_ip]]
        if len(timestamps) > 5:
            intervals = [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]
            avg_interval = sum(intervals) / len(intervals)
            
            # If intervals are very regular (±5 seconds)
            regular_intervals = sum(1 for interval in intervals if abs(interval - avg_interval) < 5)
            if regular_intervals / len(intervals) > 0.8:
                suspicious_patterns.append("Regular heartbeat pattern detected")
        
        return suspicious_patterns
    
    def generate_risk_score(self, analysis_results):
        """Calculates a risk score"""
        risk_score = 0
        
        # DGA detection
        if analysis_results.get('is_dga', False):
            risk_score += 30
        
        # DNS Tunneling
        tunneling_indicators = analysis_results.get('tunneling_indicators', [])
        risk_score += len(tunneling_indicators) * 15
        
        # Fast Flux
        if analysis_results.get('is_fast_flux', False):
            risk_score += 25
        
        # High NXDomain rate
        if analysis_results.get('high_nxdomain_rate', False):
            risk_score += 20
        
        # High query frequency
        if analysis_results.get('high_query_frequency', False):
            risk_score += 15
        
        # Suspicious TLD
        if analysis_results.get('suspicious_tld', False):
            risk_score += 10
        
        # Temporal patterns
        temporal_patterns = analysis_results.get('temporal_patterns', [])
        risk_score += len(temporal_patterns) * 10
        
        # Blacklisted domain
        if analysis_results.get('blacklisted', False):
            risk_score += 50
        
        return min(risk_score, 100)  # Max 100
    
    def analyze_dns_query(self, query_data):
        """Comprehensive analysis of a DNS query"""
        domain = query_data.get('domain', '')
        source_ip = query_data.get('source_ip', '')
        is_nxdomain = query_data.get('is_nxdomain', False)
        ip_addresses = query_data.get('ip_addresses', [])
        
        analysis_results = {
            'domain': domain,
            'source_ip': source_ip,
            'timestamp': datetime.now().isoformat(),
            'is_dga': False,
            'tunneling_indicators': [],
            'is_fast_flux': False,
            'high_nxdomain_rate': False,
            'high_query_frequency': False,
            'suspicious_tld': False,
            'temporal_patterns': [],
            'blacklisted': False,
            'whitelisted': False,
            'entropy': 0,
            'risk_score': 0
        }
        
        # Check whitelist and blacklist
        if any(whitelist_domain in domain for whitelist_domain in self.whitelist_domains):
            analysis_results['whitelisted'] = True
            analysis_results['risk_score'] = 0
            return analysis_results
        
        if any(blacklist_domain in domain for blacklist_domain in self.blacklist_domains):
            analysis_results['blacklisted'] = True
        
        # DGA analysis
        analysis_results['is_dga'] = self.is_dga_domain(domain)
        analysis_results['entropy'] = self.calculate_entropy(domain)
        
        # DNS Tunneling analysis
        analysis_results['tunneling_indicators'] = self.detect_dns_tunneling(query_data)
        
        # Fast Flux analysis
        analysis_results['is_fast_flux'] = self.detect_fast_flux(domain, ip_addresses)
        
        # NXDomain analysis
        analysis_results['high_nxdomain_rate'] = self.analyze_nxdomain_rate(source_ip, is_nxdomain)
        
        # Query frequency analysis
        analysis_results['high_query_frequency'] = self.analyze_query_frequency(source_ip)
        
        # Check suspicious TLDs
        analysis_results['suspicious_tld'] = self.detect_suspicious_tlds(domain)
        
        # Temporal patterns analysis
        analysis_results['temporal_patterns'] = self.analyze_temporal_patterns(source_ip)
        
        # Calculate risk score
        analysis_results['risk_score'] = self.generate_risk_score(analysis_results)
        
        return analysis_results
    
    def generate_report(self):
        """Generates a comprehensive report"""
        report = {
            'timestamp': datetime.now().isoformat(),
            'total_domains_analyzed': len(self.domain_entropy_cache),
            'suspicious_domains': [],
            'top_risky_ips': [],
            'statistics': {
                'high_entropy_domains': 0,
                'potential_dga_domains': 0,
                'fast_flux_candidates': len(self.fast_flux_candidates),
                'high_nxdomain_sources': 0
            }
        }
        
        # Analyze high entropy domains
        for domain, entropy in self.domain_entropy_cache.items():
            if entropy > self.entropy_threshold:
                report['statistics']['high_entropy_domains'] += 1
                if self.is_dga_domain(domain):
                    report['statistics']['potential_dga_domains'] += 1
                    report['suspicious_domains'].append({
                        'domain': domain,
                        'entropy': entropy,
                        'type': 'Potential DGA'
                    })
        
        return report
    
    def save_analysis_log(self, analysis_result, filename='dns_analysis.log'):
        """Saves analysis results to a log file"""
        with open(filename, 'a', encoding='utf-8') as f:
            f.write(json.dumps(analysis_result, ensure_ascii=False, indent=2) + '\n')

def main():
    """Main function to test the analyzer"""
    analyzer = DNSAnalyzer()
    
    # Example DNS queries for testing
    test_queries = [
        {
            'domain': 'google.com',
            'source_ip': '192.168.1.100',
            'is_nxdomain': False,
            'query_length': 50,
            'record_type': 'A',
            'ip_addresses': ['8.8.8.8']
        },
        {
            'domain': 'abcdefghijklmnop123.com',
            'source_ip': '192.168.1.101',
            'is_nxdomain': False,
            'query_length': 80,
            'record_type': 'A',
            'ip_addresses': ['1.2.3.4']
        },
        {
            'domain': 'randomstring12345.tk',
            'source_ip': '192.168.1.102',
            'is_nxdomain': True,
            'query_length': 60,
            'record_type': 'A',
            'ip_addresses': []
        },
        {
            'domain': 'VGVzdERhdGFGb3JETVNUZXN0aW5n.suspicious.com',
            'source_ip': '192.168.1.103',
            'is_nxdomain': False,
            'query_length': 250,
            'record_type': 'TXT',
            'ip_addresses': ['5.6.7.8']
        }
    ]
    
    print("=== Innovative Botnet DNS Analyzer ===")
    print("Running analysis tests...\n")
    
    for i, query in enumerate(test_queries, 1):
        print(f"--- Analyzing Query {i} ---")
        result = analyzer.analyze_dns_query(query)
        
        print(f"Domain: {result['domain']}")
        print(f"Source IP: {result['source_ip']}")
        print(f"Risk Score: {result['risk_score']}/100")
        print(f"Entropy: {result['entropy']:.2f}")
        
        if result['is_dga']:
            print("⚠️  Suspicious Domain (Potential DGA)")
        
        if result['tunneling_indicators']:
            print(f"⚠️  DNS Tunneling Indicators: {', '.join(result['tunneling_indicators'])}")
        
        if result['suspicious_tld']:
            print("⚠️  Suspicious TLD")
        
        if result['blacklisted']:
            print("🚫 Domain Blacklisted")
        
        if result['whitelisted']:
            print("✅ Domain Whitelisted")
        
        print()
    
    # Generate comprehensive report
    print("=== Comprehensive Analysis Report ===")
    report = analyzer.generate_report()
    print(json.dumps(report, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()


