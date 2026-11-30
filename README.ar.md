# SOC Toolkit v2.0

أداة سطح مكتب (Python + Tkinter) لمحلل SOC بمستوياته الثلاثة. **ما بتحتاج تنزّل أي مكتبة**، بتشتغل بالمكتبات المدمجة مع Python (3.8+).

## التشغيل
- Windows: كبسة مزدوجة على `run.bat` (أو `py run.py`)
- Linux/macOS: `./run.sh` (على Ubuntu: `sudo apt install python3-tk` إذا tkinter مو موجود)

## الواجهة
قائمة جانبية بأيقونات، **كل أداة بصفحة لحالها** (31 صفحة)، ملوّنة حسب القسم.

| القسم | الصفحات |
|---|---|
| General | Dashboard |
| **Level 1** | Cases, Triage Scorer, IOC Toolkit, Log Analyzer, Email/Phishing, Decoder, Hash Tools, Timestamps, Regex Tester, IP/CIDR |
| **Level 2** | Event Timeline (Windows XML/Sysmon/JSON/CSV), Sigma Hunter, Beacon Detector, Login Anomalies, DNS/DGA, Response Actions |
| **Level 3** | Threat Hunting, Malware Static (PE), YARA Scanner (lite), Threat Intel (IOC DB + STIX + sweep), Detection Lab |
| **AI & Quality** | AI Assistant, Accuracy Lab |
| Reference | Windows Event IDs, Logon Types, MITRE ATT&CK, Ports, Playbooks, Severity Guide |
| System | Settings |

## الذكاء الاصطناعي
- مزودات: Anthropic / Ollama (محلي) / أي endpoint متوافق مع OpenAI. المفتاح من صفحة Settings.
- **Redaction** قبل الإرسال (IPs، إيميلات، hostnames داخلية، usernames، أسرار)، وبتشوف الـ prompt وبتوافق على كل طلب.
- الرد بيتفحص: أي IOC بالرد مو موجود بالدليل بينعلّم كـ "ممكن تلفيق".
- في **Offline summary** بدون أي AI أو إنترنت.
- مخرجات الـ AI استشارية فقط، ما في أي إجراء تلقائي.

## ملفات الأحداث (L2/L3)
- مدعوم: Windows Event **XML** (`wevtutil qe Security /f:xml > out.xml`)، Sysmon XML، JSON lines (Winlogbeat/Elastic)، CSV فيه EventID، نص `EventID: 4625 | key: value`.
- **ملفات `.evtx` الثنائية غير مدعومة مباشرة**: حوّلها لـ XML أولاً بالأمر فوق.
- `sample_data/` فيه ملفات جاهزة للتجربة (اضغط "Load sample data" بصفحة Event Timeline).

## الاختبارات
- `python -m unittest discover tests` (أو زر "Run unit tests" بصفحة Accuracy Lab)
- `python dev/smoke_gui.py` : اختبار واجهة بدون شاشة (tkinter وهمي، للتطوير فقط)
- `python dev/lint_names.py` : فحص الأسماء غير المعرّفة

## تنبيهات مهمة
- أرقام الدقة بـ Accuracy Lab مبنية على بيانات صغيرة كتبتها أنا؛ تفاؤلية. تحقق على datasets عامة قبل الاعتماد على الكشف بالإنتاج.
- Response Actions بتولّد **نص أوامر فقط** (ما بتنفّذ شي) وبتتحقق صارم من المدخلات.
- تحليل البرمجيات الخبيثة ساكن (بدون تشغيل)؛ استخدم VM معزول.
- مكان التخزين: `~/.soc_l1_toolkit/` (cases.db, intel.db, settings.json). المفاتيح بتنحفظ كنص عادي.
