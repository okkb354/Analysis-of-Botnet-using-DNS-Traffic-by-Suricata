import json
import re
from datetime import datetime, timedelta
from collections import defaultdict, Counter
# import geoip2.database
# import geoip2.errors

class SuricataLogProcessor:
    """Advanced Suricata log processor"""
    
    def __init__(self):
        self.alerts = []
        self.dns_logs = []
        self.flow_logs = []
        self.stats = defaultdict(int)
        self.ip_reputation = {}
        self.domain_reputation = {}
        
        # GeoIP database setup (optional)
        self.geoip_db = None
        try:
            # GeoIP database can be loaded if available
            # self.geoip_db = geoip2.database.Reader('GeoLite2-City.mmdb')
            pass
        except:
            pass
    
    def parse_suricata_log(self, log_line):
        """Parses a Suricata log line"""
        try:
            log_entry = json.loads(log_line.strip())
            return log_entry
        except json.JSONDecodeError:
            return None
    
    def process_alert(self, alert_data):
        """Processes a Suricata alert"""
        if alert_data.get('event_type') != 'alert':
            return
        
        alert_info = {
            'timestamp': alert_data.get('timestamp'),
            'src_ip': alert_data.get('src_ip'),
            'dest_ip': alert_data.get('dest_ip'),
            'src_port': alert_data.get('src_port'),
            'dest_port': alert_data.get('dest_port'),
            'proto': alert_data.get('proto'),
            'alert': alert_data.get('alert', {}),
            'dns': alert_data.get('dns', {}),
            'severity': alert_data.get('alert', {}).get('severity', 3),
            'signature_id': alert_data.get('alert', {}).get('signature_id'),
            'category': alert_data.get('alert', {}).get('category', 'Unknown')
        }
        
        self.alerts.append(alert_info)
        self.stats['total_alerts'] += 1
        
        # Categorize alerts by type
        if 'DGA' in alert_info['alert'].get('signature', ''):
            self.stats['dga_alerts'] += 1
        elif 'DNS Tunneling' in alert_info['alert'].get('signature', ''):
            self.stats['tunneling_alerts'] += 1
        elif 'Fast Flux' in alert_info['alert'].get('signature', ''):
            self.stats['fast_flux_alerts'] += 1
        elif 'NXDomain' in alert_info['alert'].get('signature', ''):
            self.stats['nxdomain_alerts'] += 1
        
        # Update IP reputation
        src_ip = alert_info['src_ip']
        if src_ip not in self.ip_reputation:
            self.ip_reputation[src_ip] = {'alerts': 0, 'severity_sum': 0, 'categories': set()}
        
        self.ip_reputation[src_ip]['alerts'] += 1
        self.ip_reputation[src_ip]['severity_sum'] += alert_info['severity']
        self.ip_reputation[src_ip]['categories'].add(alert_info['category'])
    
    def process_dns_log(self, dns_data):
        """Processes a DNS log entry"""
        if dns_data.get('event_type') != 'dns':
            return
        
        dns_info = {
            'timestamp': dns_data.get('timestamp'),
            'src_ip': dns_data.get('src_ip'),
            'dest_ip': dns_data.get('dest_ip'),
            'dns': dns_data.get('dns', {}),
            'query': dns_data.get('dns', {}).get('query', [{}])[0] if dns_data.get('dns', {}).get('query') else {},
            'answer': dns_data.get('dns', {}).get('answer', [])
        }
        
        self.dns_logs.append(dns_info)
        self.stats['total_dns_queries'] += 1
        
        # Analyze query type
        query_type = dns_info['query'].get('rrtype', 'A')
        self.stats[f'dns_{query_type.lower()}_queries'] += 1
        
        # Analyze domains
        domain = dns_info['query'].get('rrname', '')
        if domain:
            if domain not in self.domain_reputation:
                self.domain_reputation[domain] = {'queries': 0, 'sources': set(), 'nxdomain': 0}
            
            self.domain_reputation[domain]['queries'] += 1
            self.domain_reputation[domain]['sources'].add(dns_info['src_ip'])
            
            # Check NXDomain
            if dns_info['dns'].get('rcode') == 'NXDOMAIN':
                self.domain_reputation[domain]['nxdomain'] += 1
                self.stats['nxdomain_responses'] += 1
    
    def analyze_ip_behavior(self, ip_address):
        """Analyzes IP address behavior"""
        if ip_address not in self.ip_reputation:
            return {'risk_level': 'Low', 'score': 0, 'details': []}
        
        ip_data = self.ip_reputation[ip_address]
        risk_score = 0
        details = []
        
        # Alert count
        alert_count = ip_data['alerts']
        if alert_count > 10:
            risk_score += 30
            details.append(f"High alert count: {alert_count}")
        elif alert_count > 5:
            risk_score += 15
            details.append(f"Moderate alert count: {alert_count}")
        
        # Average severity
        avg_severity = ip_data['severity_sum'] / alert_count if alert_count > 0 else 0
        if avg_severity <= 2:
            risk_score += 25
            details.append(f"High severity alerts (avg: {avg_severity:.1f})")
        elif avg_severity <= 3:
            risk_score += 10
            details.append(f"Medium severity alerts (avg: {avg_severity:.1f})")
        
        # Category diversity
        category_count = len(ip_data['categories'])
        if category_count > 3:
            risk_score += 20
            details.append(f"Multiple attack categories: {category_count}")
        
        # Determine risk level
        if risk_score >= 50:
            risk_level = 'Critical'
        elif risk_score >= 30:
            risk_level = 'High'
        elif risk_score >= 15:
            risk_level = 'Medium'
        else:
            risk_level = 'Low'
        
        return {
            'risk_level': risk_level,
            'score': min(risk_score, 100),
            'details': details,
            'alert_count': alert_count,
            'categories': list(ip_data['categories'])
        }
    
    def analyze_domain_behavior(self, domain):
        """Analyzes domain behavior"""
        if domain not in self.domain_reputation:
            return {'risk_level': 'Low', 'score': 0, 'details': []}
        
        domain_data = self.domain_reputation[domain]
        risk_score = 0
        details = []
        
        # Query count
        query_count = domain_data['queries']
        if query_count > 100:
            risk_score += 20
            details.append(f"High query count: {query_count}")
        
        # Number of different sources
        source_count = len(domain_data['sources'])
        if source_count > 20:
            risk_score += 25
            details.append(f"Many different sources: {source_count}")
        
        # NXDomain rate
        nxdomain_rate = domain_data['nxdomain'] / query_count if query_count > 0 else 0
        if nxdomain_rate > 0.5:
            risk_score += 30
            details.append(f"High NXDomain rate: {nxdomain_rate:.2%}")
        elif nxdomain_rate > 0.2:
            risk_score += 15
            details.append(f"Moderate NXDomain rate: {nxdomain_rate:.2%}")
        
        # Check suspicious domain patterns
        if self._is_suspicious_domain(domain):
            risk_score += 25
            details.append("Suspicious domain pattern")
        
        # Determine risk level
        if risk_score >= 50:
            risk_level = 'Critical'
        elif risk_score >= 30:
            risk_level = 'High'
        elif risk_score >= 15:
            risk_level = 'Medium'
        else:
            risk_level = 'Low'
        
        return {
            'risk_level': risk_level,
            'score': min(risk_score, 100),
            'details': details,
            'query_count': query_count,
            'source_count': source_count,
            'nxdomain_rate': nxdomain_rate
        }
    
    def _is_suspicious_domain(self, domain):
        """Checks for suspicious domains"""
        suspicious_patterns = [
            r'^[a-z0-9]{15,}\.(com|net|org)$',  # Long random domains
            r'\\.(tk|ml|ga|cf|pw)$',  # Suspicious TLDs
            r'^[bcdfghjklmnpqrstvwxyz]{8,}'  # Consonants only
            r'[0-9]{3,}'  # Many digits
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, domain, re.IGNORECASE):
                return True
        
        return False
    
    def generate_timeline_analysis(self, hours=24):
        """Analyzes activity timeline"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        
        timeline = defaultdict(lambda: defaultdict(int))
        
        for alert in self.alerts:
            try:
                alert_time = datetime.fromisoformat(alert['timestamp'].replace('Z', '+00:00'))
                if alert_time >= cutoff_time:
                    hour_key = alert_time.strftime('%Y-%m-%d %H:00')
                    timeline[hour_key]['alerts'] += 1
                    timeline[hour_key][alert['category']] += 1
            except (ValueError, TypeError):
                continue
        
        return dict(timeline)
    
    def generate_top_threats(self, limit=10):
        """Generates a list of top threats"""
        # Top suspicious IPs
        top_ips = []
        for ip, data in self.ip_reputation.items():
            analysis = self.analyze_ip_behavior(ip)
            if analysis['score'] > 0:
                top_ips.append({
                    'ip': ip,
                    'risk_score': analysis['score'],
                    'risk_level': analysis['risk_level'],
                    'alert_count': analysis['alert_count'],
                    'categories': analysis['categories']
                })
        
        top_ips.sort(key=lambda x: x['risk_score'], reverse=True)
        
        # Top suspicious domains
        top_domains = []
        for domain, data in self.domain_reputation.items():
            analysis = self.analyze_domain_behavior(domain)
            if analysis['score'] > 0:
                top_domains.append({
                    'domain': domain,
                    'risk_score': analysis['score'],
                    'risk_level': analysis['risk_level'],
                    'query_count': analysis['query_count'],
                    'source_count': analysis['source_count']
                })
        
        top_domains.sort(key=lambda x: x['risk_score'], reverse=True)
        
        return {
            'top_ips': top_ips[:limit],
            'top_domains': top_domains[:limit]
        }
    
    def generate_comprehensive_report(self):
        """Generates a comprehensive report"""
        report = {
            'timestamp': datetime.now().isoformat(),
            'summary': {
                'total_alerts': self.stats['total_alerts'],
                'total_dns_queries': self.stats['total_dns_queries'],
                'unique_source_ips': len(self.ip_reputation),
                'unique_domains': len(self.domain_reputation),
                'nxdomain_responses': self.stats['nxdomain_responses']
            },
            'alert_breakdown': {
                'dga_alerts': self.stats['dga_alerts'],
                'tunneling_alerts': self.stats['tunneling_alerts'],
                'fast_flux_alerts': self.stats['fast_flux_alerts'],
                'nxdomain_alerts': self.stats['nxdomain_alerts']
            },
            'dns_query_types': {
                key: value for key, value in self.stats.items()
                if key.startswith('dns_') and key.endswith('_queries')
            },
            'timeline_analysis': self.generate_timeline_analysis(),
            'top_threats': self.generate_top_threats(),
            'recommendations': self._generate_recommendations()
        }
        
        return report
    
    def _generate_recommendations(self):
        """Generates security recommendations"""
        recommendations = []
        
        if self.stats['dga_alerts'] > 10:
            recommendations.append({
                'priority': 'High',
                'category': 'DGA Detection',
                'description': 'High number of DGA alerts detected. Consider implementing additional DNS filtering.',
                'action': 'Review and block suspicious domains, update DNS blacklists'
            })
        
        if self.stats['tunneling_alerts'] > 5:
            recommendations.append({
                'priority': 'High',
                'category': 'DNS Tunneling',
                'description': 'DNS tunneling activity detected. Implement payload inspection.',
                'action': 'Monitor large DNS queries, implement DNS query size limits'
            })
        
        if self.stats['nxdomain_responses'] > self.stats['total_dns_queries'] * 0.1:
            recommendations.append({
                'priority': 'Medium',
                'category': 'NXDomain Rate',
                'description': 'High rate of NXDomain responses may indicate scanning or DGA activity.',
                'action': 'Investigate sources with high NXDomain rates'
            })
        
        # General recommendations
        if len(self.ip_reputation) > 100:
            recommendations.append({
                'priority': 'Medium',
                'category': 'Network Monitoring',
                'description': 'Large number of unique source IPs generating alerts.',
                'action': 'Consider network segmentation and enhanced monitoring'
            })
        
        return recommendations
    
    def save_report(self, report, filename='suricata_analysis_report.json'):
        """Saves the report to a file"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    
    def process_log_file(self, log_file_path):
        """Processes a full Suricata log file"""
        try:
            with open(log_file_path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    if line.strip():
                        log_entry = self.parse_suricata_log(line)
                        if log_entry:
                            if log_entry.get('event_type') == 'alert':
                                self.process_alert(log_entry)
                            elif log_entry.get('event_type') == 'dns':
                                self.process_dns_log(log_entry)
                        
                        # Show progress every 1000 lines
                        if line_num % 1000 == 0:
                            print(f"Processing line {line_num}...")
            
            print(f"Finished processing {line_num} lines")
            
        except FileNotFoundError:
            print(f"Error: File not found {log_file_path}")
        except Exception as e:
            print(f"Error processing file: {e}")

def main():
    """Main function to test the processor"""
    processor = SuricataLogProcessor()
    
    # Create sample data for testing
    sample_alerts = [
        {
            'timestamp': '2025-08-12T12:00:00.000000+0000',
            'event_type': 'alert',
            'src_ip': '192.168.1.100',
            'dest_ip': '8.8.8.8',
            'src_port': 54321,
            'dest_port': 53,
            'proto': 'UDP',
            'alert': {
                'signature': 'INNOVATIVE BOTNET DGA - Long Random Domain Detected',
                'signature_id': 3000001,
                'severity': 2,
                'category': 'trojan-activity'
            },
            'dns': {
                'query': [{'rrname': 'abcdefghijklmnop.com', 'rrtype': 'A'}]
            }
        },
        {
            'timestamp': '2025-08-12T12:05:00.000000+0000',
            'event_type': 'alert',
            'src_ip': '192.168.1.101',
            'dest_ip': '1.1.1.1',
            'src_port': 12345,
            'dest_port': 53,
            'proto': 'UDP',
            'alert': {
                'signature': 'INNOVATIVE BOTNET DNS Tunneling - Large Query Size',
                'signature_id': 3000005,
                'severity': 1,
                'category': 'policy-violation'
            }
        }
    ]
    
    sample_dns_logs = [
        {
            'timestamp': '2025-08-12T12:01:00.000000+0000',
            'event_type': 'dns',
            'src_ip': '192.168.1.100',
            'dest_ip': '8.8.8.8',
            'dns': {
                'type': 'query',
                'rrname': 'example.com',
                'rrtype': 'A',
                'rcode': 'NOERROR'
            }
        },
        {
            'timestamp': '2025-08-12T12:02:00.000000+0000',
            'event_type': 'dns',
            'src_ip': '192.168.1.102',
            'dest_ip': '8.8.4.4',
            'dns': {
                'type': 'query',
                'rrname': 'nonexistent.com',
                'rrtype': 'A',
                'rcode': 'NXDOMAIN'
            }
        }
    ]
    
    print("=== Innovative Suricata Log Processor ===")
    print("Processing sample alerts...\n")
    for alert in sample_alerts:
        processor.process_alert(alert)
    
    print("Processing sample DNS logs...\n")
    for dns_log in sample_dns_logs:
        processor.process_dns_log(dns_log)
        
    print("\n=== Comprehensive Report ===")
    report = processor.generate_comprehensive_report()
    print(json.dumps(report, indent=2))
    
    # Example of processing a log file (replace with your actual log file path)
    # print("\n=== Processing a log file ===")
    # processor.process_log_file('/var/log/suricata/eve.json')
    
if __name__ == "__main__":
    main()


