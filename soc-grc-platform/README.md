# SOC-GRC Platform

**[العربية](#العربية) · [English](#english)**

> ⚠️ **Demo only / للعرض التجريبي فقط.** Do not deploy this site publicly with the demo accounts.
> لا تنشر هذا الموقع علناً بالحسابات التجريبية.

**[Live Demo / العرض التجريبي](https://talal-alshammari054.github.io/soc-portfolio/soc-grc-platform/demo/)**: static pages with fictional data, no server and no login (صفحات ثابتة ببيانات وهمية، بدون خادم وبدون تسجيل دخول).

---

## العربية

### الفكرة

فريق مركز العمليات الأمنية (SOC) يتكلم بلغة تقنية: عناوين IP، أرقام أحداث، تقنيات MITRE.
فريق الحوكمة والمخاطر والالتزام (GRC) يحتاج لغة أعمال: ماذا حدث، ولماذا يهم، وأي ضابط تمت مخالفته، وما المطلوب.

هذه المنصة تترجم بين الفريقين في الاتجاهين، مع **رقم مرجعي واحد** لكل حادثة يراه الطرفان:

- **SOC ← GRC:** الحادثة التقنية تتحول إلى نص واضح مع الضابط والخطورة. مثال:
  > الحادثة رقم #12: محاولات دخول غير مصرح بها متكررة على حساب (sara)، وتخالف ضابط إدارة الهوية والوصول. الخطورة: عالية.
- **GRC ← SOC:** طلب بلغة عادية (مثل «قفل الحساب بعد 5 محاولات») يتحول إلى خطوات تقنية مرقّمة تظهر كمهمة لفريق SOC، وحالتها تعود إلى GRC.

الترجمة تتم **بقوالب وقواعد ثابتة فقط، دون أي ذكاء اصطناعي ودون أي اتصال خارجي**. تُنشأ مرة واحدة عند إنشاء الحادثة وتُحفظ في قاعدة البيانات.

### كيف تعمل

```mermaid
flowchart LR
    A["سجلات الدخول<br/>CSV / JSON / نص / XML"] --> B["محلل SOC<br/>رفع وتحليل"]
    B --> C["الكشف<br/>تخمين كلمة المرور · وقت غير معتاد · موقع غير معتاد"]
    C --> D["حادثة #رقم<br/>أولوية 0-100 + خط زمني تقني"]
    D -- "ترجمة بالقوالب<br/>(تُحفظ عند الإنشاء)" --> E["واجهة GRC<br/>نص واضح + ضابط + خطورة"]
    E --> F["سجل المخاطر<br/>وتقرير PDF"]
    E -- "طلب بلغة عادية" --> G["مهمة تقنية لـ SOC<br/>خطوات مرقّمة"]
    G -- "تحديث الحالة" --> E
```

### الميزات

| | واجهة SOC | واجهة GRC |
|---|---|---|
| المدخلات | رفع سجلات CSV / JSON / نص / XML (تُحلَّل في الذاكرة ولا تُحفظ) | — |
| الكشف | تخمين كلمة المرور (5 محاولات خلال 10 دقائق)، دخول في وقت غير معتاد (00:00-04:59)، دخول من موقع غير معتاد، وقواعد login-analyzer الأخرى | — |
| العرض | الحوادث مرتبة بدرجة أولوية مع سببها، وخط زمني تقني (IP، حساب، جهاز) | الحوادث بلغة واضحة: ماذا حدث، هل هو خطير ولماذا، ما المطلوب |
| الضوابط | — | ربط بمجالات مستوحاة من ECC: إدارة الهوية والوصول، سجلات الأحداث والمراقبة، إدارة الحوادث |
| التعاون | مهام قادمة من GRC مع زر تحديث الحالة، وملاحظات GRC للقراءة | إرسال طلبات وملاحظات، ومتابعة حالتها |
| المخاطر والتقارير | — | سجل مخاطر (الخطر، الضابط، الخطورة، التوصية، الحالة) وتقرير PDF أو HTML قابل للطباعة |

- كل دور يرى واجهته فقط؛ فتح صفحات الدور الآخر يعيد **403**.
- كلمات المرور مشفّرة (werkzeug)، وكل النماذج محمية بـ CSRF، والواجهة بالعربية (من اليمين لليسار) مع زر للإنجليزية.
- منطق الكشف يُعاد استخدامه من [`login-analyzer`](../login-analyzer/) عبر importlib دون تعديله.

### التشغيل

يحتاج Python 3.12 أو أحدث. من مجلد `soc-grc-platform`:

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env             # Windows  (Linux/macOS: cp .env.example .env)
# عدّل SECRET_KEY في .env إلى قيمة عشوائية طويلة
python seed.py                     # ينشئ قاعدة البيانات والحسابات التجريبية (وضع التطوير فقط)
flask --app app run
```

ثم افتح `http://127.0.0.1:5000`. للتجربة السريعة، ادخل بحساب SOC واضغط أحد أزرار البيانات التجريبية (`auth_sample.csv` مثلاً)، ثم ادخل بحساب GRC.

تشغيل الاختبارات: `python -m unittest discover -s tests -t .`

**العرض التجريبي الثابت:** `python build_demo.py` يعيد بناء مجلد [`demo/`](demo/) من القوالب نفسها، على قاعدة بيانات مؤقتة ببيانات وهمية، بالعربية والإنجليزية. الصفحات لا تحتاج خادماً، والنماذج فيها معطّلة، وعليها شريط «عرض تجريبي ببيانات وهمية».

### الحسابات التجريبية

| الحساب | الدور | كلمة المرور الافتراضية |
|---|---|---|
| `soc_analyst` | SOC | `soc-demo-only` (أو قيمة `SEED_SOC_PASSWORD`) |
| `grc_officer` | GRC | `grc-demo-only` (أو قيمة `SEED_GRC_PASSWORD`) |

> ⚠️ **تحذير:** هذه الحسابات للتجربة المحلية فقط. **لا تنشر الموقع علناً بها.**
> `seed.py` يرفض العمل إلا عند `APP_ENV=development`، والحسابات التجريبية مُعلَّمة `is_demo` ولا يمكنها الدخول عند `APP_ENV=production`.
> للنشر الحقيقي: أنشئ حسابات حقيقية بكلمات مرور قوية، واضبط `SECRET_KEY`، واستخدم HTTPS (ملفات تعريف الجلسة آمنة `Secure` في وضع الإنتاج).

### الخصوصية والقيود

- **كل البيانات وهمية:** أسماء مختلقة، وعناوين IP من نطاقات التوثيق RFC 5737 فقط، والمواقع في `data/ip_locations.json` خيالية.
- **ملفات السجلات المرفوعة لا تُحفظ:** تُحفظ نتائج الكشف وسجل الحادثة فقط.
- **لا ذكاء اصطناعي ولا اتصالات خارجية:** الترجمة بقوالب ثابتة في `app/translation.py`.
- **ربط الضوابط** مستوحى من مجالات الضوابط الأساسية للأمن السيبراني (ECC) الصادرة عن الهيئة الوطنية للأمن السيبراني، بأسماء عامة دون أرقام ضوابط، **ويحتاج مراجعة مقابل الوثيقة الرسمية** قبل أي استخدام حقيقي.
- **قاعدة البيانات** (`instance/platform.db`) لا تُرفع إلى git، وأي قاعدة قديمة تُحدَّث تلقائياً عند التشغيل دون إعادة `seed.py`.
- **الخطوط** (Noto Naskh Arabic و Noto Sans) من مصادر Noto الرسمية، برخصة SIL Open Font License؛ انظر [`static/fonts/`](static/fonts/).

---

## English

### The idea

A SOC team speaks in technical terms: IP addresses, event IDs, MITRE techniques.
A GRC team needs business language: what happened, why it matters, which control was broken, and what to do.

This platform translates between the two teams in both directions, with **one shared reference ID** per incident:

- **SOC → GRC:** a technical incident becomes plain text with the control and a business severity, e.g.
  > Incident #12: repeated unauthorised logon attempts on one account (sara), which breaks the Identity and Access Management control. Severity: High.
- **GRC → SOC:** a plain-language request (e.g. "lock accounts after 5 failed attempts") becomes numbered technical steps on the SOC task list, and its status flows back to GRC.

Translation uses **fixed templates and rules only: no AI and no external calls**. It is generated once, when the incident is created, and stored in the database.

### How it works

```mermaid
flowchart LR
    A["Logon logs<br/>CSV / JSON / text / XML"] --> B["SOC analyst<br/>upload and analyse"]
    B --> C["Detections<br/>brute force · off-hours · unusual location"]
    C --> D["Incident #ID<br/>priority 0-100 + technical timeline"]
    D -- "template translation<br/>(stored at creation)" --> E["GRC view<br/>plain text + control + severity"]
    E --> F["Risk register<br/>and PDF report"]
    E -- "plain-language request" --> G["SOC technical task<br/>numbered steps"]
    G -- "status update" --> E
```

### Features

| | SOC interface | GRC interface |
|---|---|---|
| Input | Upload CSV / JSON / text / XML logs (analysed in memory, never stored) | — |
| Detection | Brute force (5 failures in 10 minutes), off-hours logons (00:00-04:59), logons from unusual locations, plus login-analyzer's other rules | — |
| View | Incidents ranked by an explained priority score, with a technical timeline (IP, account, host) | Incidents in plain language: what happened, is it dangerous and why, what to do |
| Controls | — | Mapped to ECC-inspired domains: Identity and Access Management, Event Logs and Monitoring, Incident Management |
| Collaboration | Tasks from GRC with a status-update button; GRC notes (read-only) | Send requests and notes, follow their status |
| Risk and reporting | — | Risk register (risk, control, severity, recommendation, status) and a PDF or printable HTML report |

- Each role sees only its own interface; the other role's pages return **403**.
- Hashed passwords (werkzeug), CSRF tokens on every form, Arabic (right-to-left) UI with an English toggle.
- Detection logic is reused from [`login-analyzer`](../login-analyzer/) via importlib, without modifying it.

### Running it

Requires Python 3.12+. From the `soc-grc-platform` folder:

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env             # Windows  (Linux/macOS: cp .env.example .env)
# set SECRET_KEY in .env to a long random value
python seed.py                     # creates the database and demo accounts (development only)
flask --app app run
```

Open `http://127.0.0.1:5000`. For a quick tour, log in as the SOC account and click a demo-data button (e.g. `auth_sample.csv`), then log in as the GRC account.

Run the tests: `python -m unittest discover -s tests -t .`

**Static demo:** `python build_demo.py` rebuilds the [`demo/`](demo/) folder from the same templates, on a temporary database with fictional data, in Arabic and English. The pages need no server, their forms are disabled, and each carries a "Demo with fictional data" banner.

### Demo accounts

| Account | Role | Default password |
|---|---|---|
| `soc_analyst` | SOC | `soc-demo-only` (or `SEED_SOC_PASSWORD`) |
| `grc_officer` | GRC | `grc-demo-only` (or `SEED_GRC_PASSWORD`) |

> ⚠️ **Warning:** these accounts are for local demos only. **Never deploy the site publicly with them.**
> `seed.py` refuses to run unless `APP_ENV=development`, and demo accounts are flagged `is_demo` and cannot log in when `APP_ENV=production`.
> For a real deployment: create real accounts with strong passwords, set `SECRET_KEY`, and serve over HTTPS (session cookies are `Secure` in production).

### Privacy and limits

- **All data is fictional:** made-up names, IPs from the RFC 5737 documentation ranges only, and the locations in `data/ip_locations.json` are invented.
- **Uploaded log files are never stored:** only detection results and the incident record are saved.
- **No AI and no external calls:** translation is fixed templates in `app/translation.py`.
- **The control mapping** is inspired by the domains of the NCA Essential Cybersecurity Controls (ECC), uses general names without control numbers, and **must be reviewed against the official document** before any real use.
- **The database** (`instance/platform.db`) is never committed; an older database is upgraded automatically on start, without re-running `seed.py`.
- **Fonts** (Noto Naskh Arabic and Noto Sans) come from the official Noto sources under the SIL Open Font License; see [`static/fonts/`](static/fonts/).
