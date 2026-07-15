# مشروع PSM المبتكر لكشف البوت نت عبر DNS Traffic باستخدام Suricata

## نظرة عامة

هذا المشروع يطور نظاماً مبتكراً لكشف أنشطة البوت نت من خلال تحليل حركة مرور DNS باستخدام Suricata IDS، مع التركيز على الحلول غير المعتمدة على الذكاء الاصطناعي. يتضمن المشروع قواعد Suricata مخصصة، محللات DNS متقدمة، ولوحة تحكم تفاعلية لمراقبة التهديدات.

## الميزات المبتكرة

### 1. قواعد Suricata المتقدمة
- **كشف DGA (Domain Generation Algorithms)**: قواعد متخصصة لكشف النطاقات المولدة خوارزمياً
- **كشف DNS Tunneling**: رصد الاستعلامات الكبيرة والأنماط المشبوهة
- **كشف Fast Flux Networks**: مراقبة التغييرات السريعة في عناوين IP
- **تحليل NXDomain**: كشف الأنماط غير الطبيعية في الاستجابات
- **كشف C2 Communication**: رصد أنماط الاتصال المنتظمة

### 2. محلل DNS المتقدم
- **تحليل الإنتروبيا**: حساب عشوائية أسماء النطاقات
- **التحليل السلوكي**: مراقبة أنماط الاستعلامات
- **التحليل الزمني**: كشف الأنماط المشبوهة في التوقيت
- **نظام تسجيل النقاط**: تقييم مستوى المخاطر

### 3. معالج سجلات Suricata
- **تحليل شامل للسجلات**: معالجة تنبيهات وسجلات DNS
- **تقييم سمعة IP والنطاقات**: تتبع السلوك المشبوه
- **تحليل الجدول الزمني**: رصد الاتجاهات
- **توليد التوصيات**: اقتراحات أمنية تلقائية

### 4. لوحة تحكم تفاعلية
- **مراقبة مباشرة**: عرض البيانات في الوقت الفعلي
- **تحليل النطاقات**: أداة تحليل تفاعلية
- **تصدير التقارير**: إنشاء تقارير شاملة
- **واجهة عربية**: دعم كامل للغة العربية

### 5. محاكي حركة المرور
- **بيانات اختبار واقعية**: محاكاة أنواع مختلفة من التهديدات
- **سيناريوهات متنوعة**: DGA، DNS Tunneling، Fast Flux
- **إحصائيات مفصلة**: تحليل شامل للبيانات المحاكاة

## هيكل المشروع

```
innovative_botnet_detection/
├── suricata_rules.rules          # قواعد Suricata المبتكرة
├── dns_analyzer.py               # محلل DNS المتقدم
├── log_processor.py              # معالج سجلات Suricata
├── dashboard.py                  # لوحة التحكم التفاعلية
├── traffic_simulator.py          # محاكي حركة المرور
├── templates/
│   └── dashboard.html           # قالب لوحة التحكم
├── simulated_dns_traffic.json   # بيانات DNS محاكاة
├── simulated_suricata_alerts.json # تنبيهات Suricata محاكاة
└── README.md                    # هذا الملف
```

## متطلبات النظام

- Python 3.7+
- Flask
- Flask-CORS
- Suricata IDS (للبيئة الإنتاجية)

## التثبيت والإعداد

### 1. تثبيت المتطلبات

```bash
pip3 install flask flask-cors
```

### 2. تشغيل المحاكي (للاختبار)

```bash
python3 traffic_simulator.py
```

### 3. تشغيل لوحة التحكم

```bash
python3 dashboard.py
```

ثم افتح المتصفح على: `http://localhost:5000`

### 4. اختبار المحللات

```bash
# اختبار محلل DNS
python3 dns_analyzer.py

# اختبار معالج السجلات
python3 log_processor.py
```

## استخدام قواعد Suricata

### 1. نسخ القواعد إلى Suricata

```bash
sudo cp suricata_rules.rules /etc/suricata/rules/
```

### 2. تحديث إعدادات Suricata

أضف السطر التالي إلى `/etc/suricata/suricata.yaml`:

```yaml
rule-files:
  - suricata_rules.rules
```

### 3. إعادة تشغيل Suricata

```bash
sudo systemctl restart suricata
```

## الاستخدام المتقدم

### تحليل سجلات Suricata الحقيقية

```python
from log_processor import SuricataLogProcessor

processor = SuricataLogProcessor()
processor.process_log_file('/var/log/suricata/eve.json')
report = processor.generate_comprehensive_report()
processor.save_report(report, 'analysis_report.json')
```

### تحليل نطاق محدد

```python
from dns_analyzer import DNSAnalyzer

analyzer = DNSAnalyzer()
query_data = {
    'domain': 'suspicious-domain.com',
    'source_ip': '192.168.1.100',
    'is_nxdomain': False,
    'query_length': 50,
    'record_type': 'A',
    'ip_addresses': []
}

result = analyzer.analyze_dns_query(query_data)
print(f"Risk Score: {result['risk_score']}/100")
```

## أنواع التهديدات المكتشفة

### 1. Domain Generation Algorithms (DGA)
- النطاقات الطويلة العشوائية
- الأنماط الخوارزمية المعروفة
- النطاقات عالية الإنتروبيا

### 2. DNS Tunneling
- الاستعلامات كبيرة الحجم
- أنواع السجلات غير الشائعة (TXT، NULL)
- البيانات المشفرة في النطاقات الفرعية

### 3. Fast Flux Networks
- التغييرات السريعة في عناوين IP
- قيم TTL منخفضة
- عدد كبير من عناوين IP لنطاق واحد

### 4. C2 Communication
- الأنماط المنتظمة للاستعلامات
- النطاقات المشبوهة
- الاتصالات الدورية

## التخصيص والتطوير

### إضافة قواعد جديدة

```suricata
alert dns any any -> any any (msg:"Custom Rule - Suspicious Pattern"; dns.query; pcre:"/pattern/i"; sid:4000001; rev:1;)
```

### تخصيص عتبات الكشف

```python
analyzer = DNSAnalyzer()
analyzer.entropy_threshold = 4.0  # زيادة حساسية الإنتروبيا
analyzer.nxdomain_threshold = 0.15  # تقليل عتبة NXDomain
```

## مراقبة الأداء

### مقاييس الأداء الرئيسية
- **معدل الكشف**: نسبة التهديدات المكتشفة
- **الإيجابيات الكاذبة**: نسبة التنبيهات الخاطئة
- **زمن الاستجابة**: سرعة الكشف
- **استهلاك الموارد**: CPU وذاكرة النظام

### تحسين الأداء
- ضبط عتبات الكشف
- تحديث القوائم البيضاء والسوداء
- تحسين قواعد Suricata
- مراقبة استهلاك الموارد

## الأمان والخصوصية

- **تشفير البيانات**: حماية السجلات الحساسة
- **التحكم في الوصول**: قيود على لوحة التحكم
- **تدوير السجلات**: إدارة تلقائية للسجلات القديمة
- **الامتثال**: اتباع معايير الخصوصية

## استكشاف الأخطاء

### مشاكل شائعة وحلولها

1. **عدم ظهور التنبيهات**
   - تحقق من إعدادات Suricata
   - راجع صحة القواعد
   - تأكد من مرور حركة المرور

2. **إيجابيات كاذبة كثيرة**
   - ضبط عتبات الكشف
   - تحديث القائمة البيضاء
   - مراجعة القواعد

3. **بطء في الأداء**
   - تحسين قواعد Suricata
   - زيادة موارد النظام
   - تحسين خوارزميات التحليل

## المساهمة والتطوير

### إضافة ميزات جديدة
1. Fork المشروع
2. إنشاء branch جديد
3. تطوير الميزة
4. اختبار شامل
5. إرسال Pull Request

### معايير الكود
- اتباع PEP 8 لـ Python
- اختبارات شاملة
- توثيق واضح


## الدعم والمساعدة

للحصول على المساعدة أو الإبلاغ عن مشاكل:
- راجع الوثائق
- تحقق من السجلات
- اختبر في بيئة معزولة

---