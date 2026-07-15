import random
import string
import time
import json
from datetime import datetime, timedelta
import socket
import struct

class DNSTrafficSimulator:
    """DNS Traffic Simulator"""
    
    def __init__(self):
        self.legitimate_domains = [
            'google.com', 'facebook.com', 'youtube.com', 'twitter.com',
            'instagram.com', 'linkedin.com', 'github.com', 'stackoverflow.com',
            'wikipedia.org', 'amazon.com', 'microsoft.com', 'apple.com',
            'netflix.com', 'spotify.com', 'reddit.com', 'whatsapp.com'
        ]
        
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.pw', '.cc']
        self.common_tlds = ['.com', '.net', '.org', '.info', '.biz']
        
        self.source_ips = [
            f'192.168.1.{i}' for i in range(100, 200)
        ] + [
            f'10.0.0.{i}' for i in range(50, 100)
        ]
        
        self.dns_servers = ['8.8.8.8', '1.1.1.1', '208.67.222.222']
        
    def generate_legitimate_query(self):
        """Generates a legitimate DNS query"""
        domain = random.choice(self.legitimate_domains)
        return {
            'timestamp': datetime.now().isoformat(),
            'event_type': 'dns',
            'src_ip': random.choice(self.source_ips),
            'dest_ip': random.choice(self.dns_servers),
            'src_port': random.randint(32768, 65535),
            'dest_port': 53,
            'proto': 'UDP',
            'dns': {
                'query': [{
                    'rrname': domain,
                    'rrtype': random.choice(['A', 'AAAA', 'CNAME'])
                }],
                'rcode': 'NOERROR'
            }
        }
    
    def generate_dga_domain(self):
        """Generates a DGA (Domain Generation Algorithm) domain"""
        # Pattern 1: random characters
        if random.random() < 0.4:
            length = random.randint(12, 20)
            domain_name = ''.join(random.choices(string.ascii_lowercase, k=length))
        
        # Pattern 2: letters then numbers
        elif random.random() < 0.7:
            letters = ''.join(random.choices(string.ascii_lowercase, k=random.randint(8, 12)))
            numbers = ''.join(random.choices(string.digits, k=random.randint(2, 4)))
            domain_name = letters + numbers
        
        # Pattern 3: consonants only
        else:
            consonants = 'bcdfghjklmnpqrstvwxyz'
            length = random.randint(10, 16)
            domain_name = ''.join(random.choices(consonants, k=length))
        
        tld = random.choice(self.common_tlds + self.suspicious_tlds)
        return domain_name + tld
    
    def generate_dga_query(self):
        """Generates a DGA query"""
        domain = self.generate_dga_domain()
        return {
            'timestamp': datetime.now().isoformat(),
            'event_type': 'dns',
            'src_ip': random.choice(self.source_ips),
            'dest_ip': random.choice(self.dns_servers),
            'src_port': random.randint(32768, 65535),
            'dest_port': 53,
            'proto': 'UDP',
            'dns': {
                'query': [{
                    'rrname': domain,
                    'rrtype': 'A'
                }],
                'rcode': random.choice(['NXDOMAIN', 'NOERROR'])
            }
        }
    
    def generate_dns_tunneling_query(self):
        """Generates a DNS Tunneling query"""
        # Create encoded data (simulation)
        encoded_data = ''.join(random.choices(string.ascii_letters + string.digits + '+/', k=random.randint(30, 100)))
        if len(encoded_data) % 4 != 0:
            encoded_data += '=' * (4 - len(encoded_data) % 4)
        
        base_domain = random.choice(['tunnel.com', 'data.net', 'exfil.org'])
        full_domain = f"{encoded_data}.{base_domain}"
        
        return {
            'timestamp': datetime.now().isoformat(),
            'event_type': 'dns',
            'src_ip': random.choice(self.source_ips),
            'dest_ip': random.choice(self.dns_servers),
            'src_port': random.randint(32768, 65535),
            'dest_port': 53,
            'proto': 'UDP',
            'dns': {
                'query': [{
                    'rrname': full_domain,
                    'rrtype': random.choice(['TXT', 'NULL', 'CNAME'])
                }],
                'rcode': 'NOERROR'
            }
        }
    
    def generate_fast_flux_queries(self, count=5):
        """Generates Fast Flux queries"""
        domain = f"fastflux{random.randint(1, 100)}.com"
        queries = []
        
        for _ in range(count):
            query = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'dns',
                'src_ip': random.choice(self.source_ips),
                'dest_ip': random.choice(self.dns_servers),
                'src_port': random.randint(32768, 65535),
                'dest_port': 53,
                'proto': 'UDP',
                'dns': {
                    'query': [{
                        'rrname': domain,
                        'rrtype': 'A'
                    }],
                    'answer': [{
                        'rrname': domain,
                        'rrtype': 'A',
                        'rdata': f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
                        'ttl': random.randint(1, 60)  # Low TTL
                    }],
                    'rcode': 'NOERROR'
                }
            }
            queries.append(query)
            time.sleep(0.1)  # Short delay between queries
        
        return queries
    
    def generate_nxdomain_burst(self, count=10):
        """Generates a burst of NXDomain queries"""
        source_ip = random.choice(self.source_ips)
        queries = []
        
        for i in range(count):
            random_domain = f"nonexistent{random.randint(1000, 9999)}.com"
            query = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'dns',
                'src_ip': source_ip,  # Same source
                'dest_ip': random.choice(self.dns_servers),
                'src_port': random.randint(32768, 65535),
                'dest_port': 53,
                'proto': 'UDP',
                'dns': {
                    'query': [{
                        'rrname': random_domain,
                        'rrtype': 'A'
                    }],
                    'rcode': 'NXDOMAIN'
                }
            }
            queries.append(query)
        
        return queries
    
    def generate_suspicious_tld_queries(self, count=5):
        """Generates queries for suspicious TLDs"""
        queries = []
        
        for _ in range(count):
            domain_name = ''.join(random.choices(string.ascii_lowercase, k=random.randint(8, 15)))
            tld = random.choice(self.suspicious_tlds)
            domain = domain_name + tld
            
            query = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'dns',
                'src_ip': random.choice(self.source_ips),
                'dest_ip': random.choice(self.dns_servers),
                'src_port': random.randint(32768, 65535),
                'dest_port': 53,
                'proto': 'UDP',
                'dns': {
                    'query': [{
                        'rrname': domain,
                        'rrtype': 'A'
                    }],
                    'rcode': random.choice(['NOERROR', 'NXDOMAIN'])
                }
            }
            queries.append(query)
        
        return queries
    
    def generate_c2_heartbeat(self, count=10):
        """Generates regular C2 heartbeats"""
        c2_domain = f"c2server{random.randint(1, 50)}.com"
        source_ip = random.choice(self.source_ips)
        queries = []
        
        for i in range(count):
            query = {
                'timestamp': (datetime.now() + timedelta(seconds=i*30)).isoformat(),  # Every 30 seconds
                'event_type': 'dns',
                'src_ip': source_ip,
                'dest_ip': random.choice(self.dns_servers),
                'src_port': random.randint(32768, 65535),
                'dest_port': 53,
                'proto': 'UDP',
                'dns': {
                    'query': [{
                        'rrname': c2_domain,
                        'rrtype': 'A'
                    }],
                    'rcode': 'NOERROR'
                }
            }
            queries.append(query)
        
        return queries
    
    def generate_mixed_traffic(self, total_queries=100):
        """Generates mixed traffic"""
        queries = []
        
        # Distribution of query types
        legitimate_ratio = 0.7  # 70% legitimate
        dga_ratio = 0.1        # 10% DGA
        tunneling_ratio = 0.05  # 5% DNS Tunneling
        nxdomain_ratio = 0.1    # 10% NXDomain
        suspicious_tld_ratio = 0.05  # 5% suspicious TLDs
        
        for i in range(total_queries):
            rand = random.random()
            
            if rand < legitimate_ratio:
                queries.append(self.generate_legitimate_query())
            elif rand < legitimate_ratio + dga_ratio:
                queries.append(self.generate_dga_query())
            elif rand < legitimate_ratio + dga_ratio + tunneling_ratio:
                queries.append(self.generate_dns_tunneling_query())
            elif rand < legitimate_ratio + dga_ratio + tunneling_ratio + nxdomain_ratio:
                # Add NXDomain burst sometimes
                if random.random() < 0.3:
                    queries.extend(self.generate_nxdomain_burst(5))
                else:
                    query = self.generate_dga_query()
                    query['dns']['rcode'] = 'NXDOMAIN'
                    queries.append(query)
            else:
                queries.extend(self.generate_suspicious_tld_queries(1))
        
        # Add some Fast Flux and C2 patterns
        if random.random() < 0.3:
            queries.extend(self.generate_fast_flux_queries())
        
        if random.random() < 0.2:
            queries.extend(self.generate_c2_heartbeat(5))
        
        # Randomize order of queries
        random.shuffle(queries)
        
        return queries
    
    def save_to_file(self, queries, filename='simulated_dns_traffic.json'):
        """Saves queries to a file"""
        with open(filename, 'w', encoding='utf-8') as f:
            for query in queries:
                f.write(json.dumps(query, ensure_ascii=False) + '\n')
        
        print(f"Saved {len(queries)} DNS queries to file: {filename}")
    
    def generate_suricata_alerts(self, queries):
        """Generates simulated Suricata alerts"""
        alerts = []
        
        for query in queries:
            domain = query['dns']['query'][0]['rrname']
            
            # DGA check
            if self._is_dga_like(domain):
                alert = {
                    'timestamp': query['timestamp'],
                    'event_type': 'alert',
                    'src_ip': query['src_ip'],
                    'dest_ip': query['dest_ip'],
                    'src_port': query['src_port'],
                    'dest_port': query['dest_port'],
                    'proto': query['proto'],
                    'alert': {
                        'signature': 'INNOVATIVE BOTNET DGA - Long Random Domain Detected',
                        'signature_id': 3000001,
                        'severity': 2,
                        'category': 'trojan-activity'
                    },
                    'dns': query['dns']
                }
                alerts.append(alert)
            
            # DNS Tunneling check
            if len(domain) > 50 or query['dns']['query'][0]['rrtype'] in ['TXT', 'NULL']:
                alert = {
                    'timestamp': query['timestamp'],
                    'event_type': 'alert',
                    'src_ip': query['src_ip'],
                    'dest_ip': query['dest_ip'],
                    'src_port': query['src_port'],
                    'dest_port': query['dest_port'],
                    'proto': query['proto'],
                    'alert': {
                        'signature': 'INNOVATIVE BOTNET DNS Tunneling - Large Query Size',
                        'signature_id': 3000005,
                        'severity': 1,
                        'category': 'policy-violation'
                    },
                    'dns': query['dns']
                }
                alerts.append(alert)
            
            # Suspicious TLD check
            if any(domain.endswith(tld) for tld in self.suspicious_tlds):
                alert = {
                    'timestamp': query['timestamp'],
                    'event_type': 'alert',
                    'src_ip': query['src_ip'],
                    'dest_ip': query['dest_ip'],
                    'src_port': query['src_port'],
                    'dest_port': query['dest_port'],
                    'proto': query['proto'],
                    'alert': {
                        'signature': 'INNOVATIVE BOTNET Suspicious TLD - Free Domain Usage',
                        'signature_id': 3000014,
                        'severity': 2,
                        'category': 'trojan-activity'
                    },
                    'dns': query['dns']
                }
                alerts.append(alert)
        
        return alerts
    
    def _is_dga_like(self, domain):
        """Checks if a domain resembles DGA"""
        domain_parts = domain.split('.')
        if len(domain_parts) < 2:
            return False
        
        main_domain = domain_parts[0]
        
        # Check length
        if len(main_domain) < 12:
            return False
        
        # Check randomness (consonant ratio)
        consonants = 'bcdfghjklmnpqrstvwxyz'
        consonant_count = sum(1 for char in main_domain.lower() if char in consonants)
        consonant_ratio = consonant_count / len(main_domain)
        
        return consonant_ratio > 0.7 or len(main_domain) > 15

def main():
    """Main function for testing"""
    simulator = DNSTrafficSimulator()
    
    print("=== DNS Traffic Simulator for Testing ===")
    print("Generating mixed traffic...")
    
    # Generate mixed traffic
    queries = simulator.generate_mixed_traffic(200)
    
    print(f"Generated {len(queries)} DNS queries")
    
    # Save queries
    simulator.save_to_file(queries, 'simulated_dns_traffic.json')
    
    # Generate Suricata alerts
    alerts = simulator.generate_suricata_alerts(queries)
    
    print(f"Generated {len(alerts)} Suricata alerts")
    
    # Save alerts
    simulator.save_to_file(alerts, 'simulated_suricata_alerts.json')
    
    # Statistics
    dns_types = {}
    for query in queries:
        qtype = query['dns']['query'][0]['rrtype']
        dns_types[qtype] = dns_types.get(qtype, 0) + 1
    
    nxdomain_count = sum(1 for q in queries if q['dns']['rcode'] == 'NXDOMAIN')
    
    print("\n=== Simulated Traffic Statistics ===")
    print(f"Total Queries: {len(queries)}")
    print(f"NXDomain Responses: {nxdomain_count}")
    print(f"NXDomain Rate: {nxdomain_count/len(queries)*100:.1f}%")
    print(f"Total Alerts: {len(alerts)}")
    print("\nDNS Query Types:")
    for qtype, count in dns_types.items():
        print(f"  {qtype}: {count}")
    
    print("\nFiles saved:")
    print("  - simulated_dns_traffic.json (DNS queries)")
    print("  - simulated_suricata_alerts.json (Suricata alerts)")

if __name__ == "__main__":
    main()


