    from flask import Flask, render_template, jsonify, request
    from flask_cors import CORS
    import json
    import os
    from datetime import datetime, timedelta
    from dns_analyzer import DNSAnalyzer
    from log_processor import SuricataLogProcessor

    app = Flask(__name__)
    CORS(app)  # Allow CORS requests

    # Create instances of analyzers
    dns_analyzer = DNSAnalyzer()
    log_processor = SuricataLogProcessor()

    # Sample data for display
    sample_data = {
        'alerts': [
            {
                'timestamp': '2025-08-12T12:00:00',
                'type': 'DGA Detection',
                'severity': 'High',
                'source_ip': '192.168.1.100',
                'domain': 'abcdefghijklmnop.com',
                'description': 'Suspicious domain with high entropy detected'
            },
            {
                'timestamp': '2025-08-12T12:05:00',
                'type': 'DNS Tunneling',
                'severity': 'Critical',
                'source_ip': '192.168.1.101',
                'domain': 'VGVzdERhdGE.suspicious.com',
                'description': 'Large DNS query with base64-like encoding'
            },
            {
                'timestamp': '2025-08-12T12:10:00',
                'type': 'Fast Flux',
                'severity': 'Medium',
                'source_ip': '192.168.1.102',
                'domain': 'malicious.tk',
                'description': 'Domain with multiple IP addresses detected'
            }
        ],
        'statistics': {
            'total_queries': 15420,
            'suspicious_queries': 127,
            'blocked_queries': 45,
            'unique_domains': 8934,
            'high_entropy_domains': 23,
            'nxdomain_rate': 12.5
        },
        'top_threats': {
            'domains': [
                {'domain': 'malicious-c2.tk', 'risk_score': 95, 'queries': 234},
                {'domain': 'randomstring123.com', 'risk_score': 87, 'queries': 156},
                {'domain': 'suspicious-dga.net', 'risk_score': 82, 'queries': 89}
            ],
            'ips': [
                {'ip': '192.168.1.100', 'risk_score': 78, 'alerts': 12},
                {'ip': '10.0.0.50', 'risk_score': 65, 'alerts': 8},
                {'ip': '172.16.1.25', 'risk_score': 58, 'alerts': 6}
            ]
        }
    }

    @app.route('/')
    def dashboard():
        """Main dashboard page"""
        return render_template('dashboard.html')

    @app.route('/api/alerts')
    def get_alerts():
        """Get list of alerts"""
        return jsonify(sample_data['alerts'])

    @app.route('/api/statistics')
    def get_statistics():
        """Get general statistics"""
        return jsonify(sample_data['statistics'])

    @app.route('/api/top-threats')
    def get_top_threats():
        """Get top threats"""
        return jsonify(sample_data['top_threats'])

    @app.route('/api/analyze-domain', methods=['POST'])
    def analyze_domain():
        """Analyze a specific domain"""
        data = request.get_json()
        domain = data.get('domain', '')
    
        if not domain:
            return jsonify({'error': 'Domain is required'}), 400
    
        # Analyze domain using DNS analyzer
        query_data = {
            'domain': domain,
            'source_ip': '192.168.1.1',
            'is_nxdomain': False,
            'query_length': len(domain),
            'record_type': 'A',
            'ip_addresses': []
        }
    
        result = dns_analyzer.analyze_dns_query(query_data)
    
        return jsonify({
            'domain': domain,
            'risk_score': result['risk_score'],
            'entropy': result['entropy'],
            'is_dga': result['is_dga'],
            'tunneling_indicators': result['tunneling_indicators'],
            'suspicious_tld': result['suspicious_tld'],
            'analysis_time': datetime.now().isoformat()
        })

    @app.route('/api/live-data')
    def get_live_data():
        """Get live data"""
        # Simulate live data
        import random
    
        current_time = datetime.now()
        live_data = {
            'timestamp': current_time.isoformat(),
            'current_queries_per_minute': random.randint(800, 1200),
            'suspicious_queries_per_minute': random.randint(5, 25),
            'active_threats': random.randint(2, 8),
            'system_health': 'Good' if random.random() > 0.2 else 'Warning',
            'recent_alerts': [
                {
                    'time': (current_time - timedelta(minutes=random.randint(1, 30))).strftime('%H:%M'),
                    'type': random.choice(['DGA', 'Tunneling', 'Fast Flux', 'NXDomain']),
                    'severity': random.choice(['Low', 'Medium', 'High', 'Critical'])
                }
                for _ in range(random.randint(1, 5))
            ]
        }
    
        return jsonify(live_data)

    @app.route('/api/export-report')
    def export_report():
        """Export comprehensive report"""
        report = {
            'generated_at': datetime.now().isoformat(),
            'summary': sample_data['statistics'],
            'alerts': sample_data['alerts'],
            'top_threats': sample_data['top_threats'],
            'recommendations': [
                {
                    'priority': 'High',
                    'category': 'DGA Detection',
                    'description': 'Multiple DGA domains detected. Consider updating DNS filtering rules.',
                    'action': 'Review and block suspicious domains'
                },
                {
                    'priority': 'Medium',
                    'category': 'DNS Tunneling',
                    'description': 'Large DNS queries detected. Monitor for data exfiltration.',
                    'action': 'Implement DNS query size limits'
                }
            ]
        }
    
        return jsonify(report)

  def create_html_template():
        """Create HTML template for the dashboard"""
        html_content = '''<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Botnet Monitoring Dashboard</title>
        <style>
            * {
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }
        
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: #333;
                min-height: 100vh;
            }
        
            .container {
                max-width: 1200px;
                margin: 0 auto;
                padding: 20px;
            }
        
            .header {
                background: rgba(255, 255, 255, 0.95);
                padding: 20px;
                border-radius: 10px;
                margin-bottom: 20px;
                box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            }
        
            .header h1 {
                color: #2c3e50;
                text-align: center;
                margin-bottom: 10px;
            }
        
            .header p {
                text-align: center;
                color: #7f8c8d;
            }
        
            .stats-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
                gap: 20px;
                margin-bottom: 30px;
            }
        
            .stat-card {
                background: rgba(255, 255, 255, 0.95);
                padding: 20px;
                border-radius: 10px;
                box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
                text-align: center;
            }
        
            .stat-card h3 {
                color: #2c3e50;
                margin-bottom: 10px;
            }
        
            .stat-value {
                font-size: 2em;
                font-weight: bold;
                color: #3498db;
                margin-bottom: 5px;
            }
        
            .stat-value.danger {
                color: #e74c3c;
            }
        
            .stat-value.warning {
                color: #f39c12;
            }
        
            .stat-value.success {
                color: #27ae60;
            }
        
            .main-content {
                display: grid;
                grid-template-columns: 2fr 1fr;
                gap: 20px;
            }
        
            .alerts-section, .threats-section {
                background: rgba(255, 255, 255, 0.95);
                padding: 20px;
                border-radius: 10px;
                box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            }
        
            .section-title {
                color: #2c3e50;
                margin-bottom: 15px;
                padding-bottom: 10px;
                border-bottom: 2px solid #ecf0f1;
            }
        
            .alert-item {
                padding: 15px;
                margin-bottom: 10px;
                border-left: 4px solid #3498db;
                border-radius: 5px;
            }
        
            .alert-item.high {
                border-left-color: #e74c3c;
                background: #fdf2f2;
            }
        
            .alert-item.critical {
                border-left-color: #c0392b;
                background: #fbeaea;
            }
        
            .alert-item.medium {
                border-left-color: #f39c12;
                background: #fef9e7;
            }
        
            .alert-time {
                font-size: 0.9em;
                color: #7f8c8d;
                margin-bottom: 5px;
            }
        
            .alert-type {
                font-weight: bold;
                margin-bottom: 5px;
            }
        
            .threat-item {
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 10px;
                margin-bottom: 10px;
                background: #f8f9fa;
                border-radius: 5px;
            }
        
            .threat-score {
                background: #e74c3c;
                color: white;
                padding: 5px 10px;
                border-radius: 15px;
                font-size: 0.9em;
                font-weight: bold;
            }
        
            .controls {
                margin: 20px 0;
                text-align: center;
            }
        
            .btn {
                background: #3498db;
                color: white;
                border: none;
                padding: 10px 20px;
                border-radius: 5px;
                cursor: pointer;
                margin: 0 10px;
                transition: background 0.3s;
            }
        
            .btn:hover {
                background: #2980b9;
            }
        
            .btn.danger {
                background: #e74c3c;
            }
        
            .btn.danger:hover {
                background: #c0392b;
            }
        
            .domain-analyzer {
                background: rgba(255, 255, 255, 0.95);
                padding: 20px;
                border-radius: 10px;
                margin-top: 20px;
                box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            }
        
            .input-group {
                display: flex;
                gap: 10px;
                margin-bottom: 15px;
            }
        
            .input-group input {
                flex: 1;
                padding: 10px;
                border: 1px solid #ddd;
                border-radius: 5px;
            }
        
            .analysis-result {
                background: #f8f9fa;
                padding: 15px;
                border-radius: 5px;
                margin-top: 15px;
                display: none;
            }
        
            .status-indicator {
                display: inline-block;
                width: 10px;
                height: 10px;
                border-radius: 50%;
                margin-left: 5px;
            }
        
            .status-good {
                background: #27ae60;
            }
        
            .status-warning {
                background: #f39c12;
            }
        
            .status-danger {
                background: #e74c3c;
            }
        
            @media (max-width: 768px) {
                .main-content {
                    grid-template-columns: 1fr;
                }
            
                .stats-grid {
                    grid-template-columns: 1fr;
                }
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🛡️ Innovative Botnet Monitoring Dashboard</h1>
                <p>An advanced system for detecting and monitoring botnet activities via DNS Traffic analysis using Suricata</p>
                <div class="controls">
                    <button class="btn" onclick="refreshData()">🔄 Refresh Data</button>
                    <button class="btn" onclick="exportReport()">📊 Export Report</button>
                    <button class="btn danger" onclick="clearAlerts()">🗑️ Clear Alerts</button>
                </div>
            </div>
        
            <div class="stats-grid" id="statsGrid">
                <!-- Statistics will be populated here by JavaScript -->
            </div>
        
            <div class="main-content">
                <div class="alerts-section">
                    <h2 class="section-title">🚨 Recent Alerts</h2>
                    <div id="alertsList">
                        <!-- Alerts will be populated here by JavaScript -->
                    </div>
                </div>
            
                <div class="threats-section">
                    <h2 class="section-title">⚠️ Top Threats</h2>
                    <div id="threatsList">
                        <!-- Threats will be populated here by JavaScript -->
                    </div>
                </div>
            </div>
        
            <div class="domain-analyzer">
                <h2 class="section-title">🔍 Domain Analyzer</h2>
                <div class="input-group">
                    <input type="text" id="domainInput" placeholder="Enter domain name for analysis (e.g., suspicious-domain.com)">
                    <button class="btn" onclick="analyzeDomain()">Analyze</button>
                </div>
                <div id="analysisResult" class="analysis-result">
                    <!-- Analysis results will be displayed here -->
                </div>
            </div>
        </div>
    
        <script>
            // Refresh data every 30 seconds
            setInterval(loadData, 30000);
        
            // Load data on startup
            loadData();
        
            function loadData() {
                loadStatistics();
                loadAlerts();
                loadThreats();
            }
        
            function loadStatistics() {
                fetch('/api/statistics')
                    .then(response => response.json())
                    .then(data => {
                        const statsGrid = document.getElementById('statsGrid');
                        statsGrid.innerHTML = `
                            <div class="stat-card">
                                <h3>Total Queries</h3>
                                <div class="stat-value success">${data.total_queries.toLocaleString()}</div>
                                <small>DNS Queries</small>
                            </div>
                            <div class="stat-card">
                                <h3>Suspicious Queries</h3>
                                <div class="stat-value warning">${data.suspicious_queries}</div>
                                <small>Require Review</small>
                            </div>
                            <div class="stat-card">
                                <h3>Blocked Queries</h3>
                                <div class="stat-value danger">${data.blocked_queries}</div>
                                <small>Blocked</small>
                            </div>
                            <div class="stat-card">
                                <h3>Unique Domains</h3>
                                <div class="stat-value">${data.unique_domains.toLocaleString()}</div>
                                <small>Different Domains</small>
                            </div>
                            <div class="stat-card">
                                <h3>High Entropy Domains</h3>
                                <div class="stat-value warning">${data.high_entropy_domains}</div>
                                <small>Suspicious</small>
                            </div>
                            <div class="stat-card">
                                <h3>NXDomain Rate</h3>
                                <div class="stat-value ${data.nxdomain_rate > 15 ? 'danger' : 'warning'}">${data.nxdomain_rate}%</div>
                                <small>Non-existent Domains</small>
                            </div>
                        `;
                    })
                    .catch(error => console.error('Error loading statistics:', error));
            }
        
            function loadAlerts() {
                fetch('/api/alerts')
                    .then(response => response.json())
                    .then(data => {
                        const alertsList = document.getElementById('alertsList');
                        alertsList.innerHTML = data.map(alert => `
                            <div class="alert-item ${alert.severity.toLowerCase()}">
                                <div class="alert-time">${new Date(alert.timestamp).toLocaleString('en-US')}</div>
                                <div class="alert-type">${alert.type} - ${alert.severity}</div>
                                <div class="alert-details">Source IP: ${alert.source_ip} | Domain: ${alert.domain}</div>
                                <p>${alert.description}</p>
                            </div>
                        `).join('');
                    })
                    .catch(error => console.error('Error loading alerts:', error));
            }
        
            function loadThreats() {
                fetch('/api/top-threats')
                    .then(response => response.json())
                    .then(data => {
                        const threatsList = document.getElementById('threatsList');
                        threatsList.innerHTML = `
                            <h3>Top Domains</h3>
                            ${data.domains.map(domain => `
                                <div class="threat-item">
                                    <span>${domain.domain}</span>
                                    <span class="threat-score">Risk: ${domain.risk_score}</span>
                                </div>
                            `).join('')}
                            <h3>Top IPs</h3>
                            ${data.ips.map(ip => `
                                <div class="threat-item">
                                    <span>${ip.ip}</span>
                                    <span class="threat-score">Risk: ${ip.risk_score}</span>
                                </div>
                            `).join('')}
                        `;
                    })
                    .catch(error => console.error('Error loading threats:', error));
            }
        
            function analyzeDomain() {
                const domain = document.getElementById('domainInput').value;
                if (!domain) {
                    alert('Please enter a domain to analyze.');
                    return;
                }
            
                fetch('/api/analyze-domain', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ domain: domain }),
                })
                .then(response => response.json())
                .then(data => {
                    const analysisResult = document.getElementById('analysisResult');
                    analysisResult.style.display = 'block';
                    analysisResult.innerHTML = `
                        <h4>Analysis Results for: ${data.domain}</h4>
                        <p><strong>Risk Score:</strong> ${data.risk_score}</p>
                        <p><strong>Entropy:</strong> ${data.entropy.toFixed(2)}</p>
                        <p><strong>Is DGA:</strong> ${data.is_dga ? 'Yes' : 'No'}</p>
                        <p><strong>Tunneling Indicators:</strong> ${data.tunneling_indicators.length > 0 ? data.tunneling_indicators.join(', ') : 'None'}</p>
                        <p><strong>Suspicious TLD:</strong> ${data.suspicious_tld ? 'Yes' : 'No'}</p>
                        <p><strong>Analysis Time:</strong> ${new Date(data.analysis_time).toLocaleString('en-US')}</p>
                    `;
                })
                .catch(error => {
                    console.error('Error analyzing domain:', error);
                    const analysisResult = document.getElementById('analysisResult');
                    analysisResult.style.display = 'block';
                    analysisResult.innerHTML = `<p style="color: red;">Error analyzing domain. Please try again.</p>`;
                });
            }
        
            function refreshData() {
                loadData();
                alert('Data refreshed!');
            }
        
            function exportReport() {
                fetch('/api/export-report')
                    .then(response => response.json())
                    .then(data => {
                        const reportJson = JSON.stringify(data, null, 2);
                        const blob = new Blob([reportJson], { type: 'application/json' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = 'botnet_analysis_report.json';
                        document.body.appendChild(a);
                        a.click();
                        document.body.removeChild(a);
                        URL.revokeObjectURL(url);
                        alert('Report exported as botnet_analysis_report.json');
                    })
                    .catch(error => console.error('Error exporting report:', error));
            }
        
            function clearAlerts() {
                // This would typically involve a backend call to clear alerts from a database.
                // For this example, we'll just clear the displayed alerts.
                document.getElementById('alertsList').innerHTML = '<p>No recent alerts.</p>';
                alert('Alerts cleared from display. (Note: This does not clear backend data)');
            }
        </script>
    </body>
    </html>'''
        return html_content

    if __name__ == '__main__':
        # Ensure the templates directory exists and dashboard.html is created inside it
        templates_dir = os.path.join(os.path.dirname(__file__), 'templates')
        os.makedirs(templates_dir, exist_ok=True)
    
        dashboard_html_path = os.path.join(templates_dir, 'dashboard.html')
        with open(dashboard_html_path, 'w', encoding='utf-8') as f:
            f.write(create_html_template())
    
        app.run(debug=True, host='0.0.0.0', port=5000)


