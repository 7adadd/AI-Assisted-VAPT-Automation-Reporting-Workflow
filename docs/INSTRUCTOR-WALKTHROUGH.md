# CYVEX: Walkthrough للعرض قدام الانستراكتور

> مدة العرض حوالي 15 دقيقة، وبعده أسئلة. كل الملفات اللي هتعرضها في `demo-pack/`، وعمرها ما اتحمّلت في الداتابيز.
> أسماء الأزرار والتابات مكتوبة بالإنجليزي زي ما بتظهر في البرنامج بالظبط.
> Active Mode موجود داخل كل Engagement. اضغط Open Active Mode أو افتح التبويب من شريط الجلسة. التفاصيل في القسم 10b — اعرضه لو الجهاز عليه WSL فيه الأدوات، أو استخدم مسار الـ import الآمن اللي مش بيكلم أي هدف.

---

## 0. قبل العرض بـ 10 دقايق (Checklist)

| # | اعمل كده | اتأكد إن |
|---|---|---|
| 1 | شغّل Ollama (افتحه من الـ tray) | `ollama list` بيطلع فيه `qwen2.5:3b` |
| 1b | سخّن الموديل: `ollama run qwen2.5:3b "hi"` | يرد في ثواني. أول استدعاء بعد كده في العرض مش هيستنى تحميل الموديل |
| 2 | اقفل أي نسخة قديمة من البرنامج شغالة على port 8000 | مفيش شباك `python run_gui.py` قديم مفتوح |
| 3 | من فولدر المشروع شغّل: `python run_gui.py --demo` (أو اعمل double-click على `demo-pack/start-demo.ps1`) | يظهر السطر `Engagement database: ...demo-session.db`، وده معناه إنك شغال على داتابيز فاضية |
| 4 | افتح http://127.0.0.1:8000/#engagements واضغط **Ctrl+F5** | جنب اسم البرنامج مكتوب **v1.5**، وفوق على اليمين في شارة بنفسجي **Presentation workspace · fresh DB** |
| 5 | افتح فولدر `demo-pack` في File Explorer جنب المتصفح | هتحتاجه علشان تعمل drag & drop |
| 6 | (اختياري) خلّي الثيم Dark من زر القمر اللي فوق | — |
| 7 | (اختياري للـ Active Mode) في PowerShell: `wsl.exe --exec which nmap subfinder httpx-toolkit dalfox katana arjun enum4linux-ng smbmap ldapdomaindump bloodhound-python certipy-ad` | الأدوات المطلوبة ظاهرة. لو ناقصة، استخدم **Import Active / Hexstrike output** بدل الـ scan |

> **ليه `--demo`؟** الأمر ده بيمسح `demo-pack/demo-session.db` في كل تشغيل، فالانستراكتور هيشوف إن مفيش أي نتيجة محفوظة من قبل وإن كل حاجة بتتحسب قدامه. الداتابيز الأصلية `lab/aegis_vapt.db` مش بتتلمس.

---

## 1. المقدمة (دقيقة واحدة)

**قول:**
- "CYVEX منصة لمراجعة أدلة الـ VAPT. السيرفر والموديل شغالين **محلياً**: الواجهة على `127.0.0.1:8000` والـ AI على Ollama على نفس الجهاز، من غير ما يحتاجوا إنترنت."
- "الوضع الأساسي بيحلل ملفات اتجمعت قبل كده (APK، Nmap، BloodHound، HTTP)، وفيه كمان **Active Mode** اختياري بيجمع الأدلة بنفسه من أهداف متصرّح بيها ومحددة في scope محفوظ. مفيش exploitation ولا أوامر shell حرة في الحالتين."
- "التحليل بيمشي على مرحلتين:
  - **Stage 1** قواعد deterministic بتطلّع كل finding ومعاه `file:line` حقيقي، في أقل من 200ms.
  - **Stage 2** موديل AI محلي بيحسّن صياغة الـ impact والـ remediation، وعليه **Grounding Guard** بيرفض أي معلومة مش موجودة في الدليل."
- "ومفيش finding بيدخل التقرير غير لما الـ analyst يعمله Verified بنفسه."

---

## 2. إنشاء Engagement (30 ثانية)

1. اختار **Engagements** من الشريط الجانبي، أو اضغط زر `2`.
2. في كارت **New engagement** اكتب:
   - Name: `ACME Corp — Q4 assessment`
   - Client / lab: `ACME (training lab)`
3. اضغط **Create engagement**.

**هيحصل:** البرنامج هيفتح على تاب **Add evidence** لوحده، لأن الـ engagement لسه فاضي.

---

## 3. رفع كل الأدلة مرة واحدة (دقيقتين). ده أهم جزء

1. في **AI findings** اختار `Off (Stage 1 only)`. هنشغّل الـ AI لوحده بعدين.
2. من فولدر `demo-pack` اسحب الملفات دي مع بعض على المربع المنقّط **Drop evidence files here**:
   - `apks/ShopLite-insecure.apk`
   - `apks/NotesSecure-hardened.apk`
   - `network/acme-dmz-scan.xml`
   - `network/hardened-web.nmap`
   - `active-directory/acme-corp-bloodhound.json`
   - `web/02-product-sql-error.http`
   - `web/06-hardened-response.http`
3. الزرار هيتغير لـ **Analyze 7 files**. اضغطه.

**بص على الشاشة وقول:**
- "شوف الـ **pipeline stepper**: Parse ثم Stage 1 rules ثم Saved. النتيجة بتتحفظ في SQLite **قبل** أي استدعاء للـ AI."
- "كل ملف بيظهر جنبه نوعه اللي اتعرف أوتوماتيك، وعدد الـ findings، والوقت بالـ milliseconds."
- "الـ 7 ملفات خلصوا في حوالي **2–3 ثواني**."

**النتايج المتوقعة (موجودة كمان في `demo-pack/README.md`):**

| الملف | النتيجة |
|---|---|
| ShopLite-insecure.apk | Android · **19** findings |
| NotesSecure-hardened.apk | Android · **0** |
| acme-dmz-scan.xml | Nmap · **16** |
| hardened-web.nmap | Nmap · **0** |
| acme-corp-bloodhound.json | BloodHound / AD · **12** |
| 02-product-sql-error.http | HTTP · **2** |
| 06-hardened-response.http | HTTP · **0** |

**النقطة المهمة اللي تقولها:**
"كل ملف ضعيف معاه نسخة hardened من نفس النوع، والنسخ الـ hardened طلعت **صفر**. ده اختبار للقواعد على العينات المحددة. معدل الإنذارات الكاذبة على نطاق أوسع محتاج تقييم إضافي."

---

## 4. Overview (دقيقة ونص)

بعد ما الرفع يخلص البرنامج بيفتح **Overview** لوحده. لو ما فتحش، اضغط على التاب.

- **Exposure index**: مؤشر من 0 لـ 100، بيتحسب من أوزان الـ severity ومش بيحسب الـ Hallucination. **قول:** "ده مؤشر لترتيب الأولويات، مش CVSS"، والجملة دي مكتوبة على الشاشة.
- **Severity mix** و **Findings by track**: توزيع الـ findings حسب الخطورة وحسب نوع الدليل.
- **Analyst review**: لسه 0% reviewed. ده طبيعي لأن مفيش حاجة بتتعمل Verified لوحدها.
- **Top risks**: أخطر 6 findings. **اضغط على أول واحد** (Attack path to Tier-0 …).

---

## 5. الدليل لحد السطر (دقيقة)

الضغطة على Top risk هتنقلك لتاب **Findings**، والكارت هيكون مفتوح وفيه **Show in artifact** شغال.

**قول:** "كل finding مربوط بسطر حقيقي من الملف الأصلي. المربع الغامق بيعرض الملف المتخزن وفيه أرقام السطور، والسطر المذكور مظلّل. مفيش أي رقم سطر متألّف."

---

## 6. الـ APK بالتفصيل (3 دقايق)

1. في فلتر **All artifacts** اختار `ShopLite-insecure.apk`.
2. افتح الـ finding **SQL injection: query built by string concatenation from user input** واضغط **Show in artifact**.
   - هيظهر ملف `dex/com/depi/demo/shoplite/SearchActivity.smali`، والسطر المظلّل هو `invoke-virtual … SQLiteDatabase;->rawQuery(…)`.
   - **قول:** "البرنامج قرا الـ APK نفسه: فك الـ AndroidManifest الـ binary، وقرا الـ DEX bytecode وطلّع منه listing فيه أرقام السطور الأصلية من الـ debug info. ما استخدمناش jadx ولا apktool ولا موبايل، ومفيش أي كود بيتنفّذ."
3. افتح **Hardcoded secret compiled into the APK**.
   - **قول:** "القيمة نفسها بتظهر `[REDACTED]`. البرنامج عمره ما بيعرض أي secret، لا في الشاشة ولا في التقرير."
4. افتح **Debuggable application** أو **Exported content provider**.
   - **قول:** "دي من الـ manifest اللي اتفك، والسطر معاه."
5. **مقارنة:** "NotesSecure-hardened فيه نفس الخصايص، بس معمول صح: SQL بـ `?` parameters، وPBKDF2، وAES-GCM، ومفيش حاجة exported، وطلع **0**."

> **لو الانستراكتور سأل "طب على APK حقيقي؟":** اسحب `lab/mobile/diva-beta.apk`، وده DIVA، تطبيق تدريب مشهور. هيطلع **22** finding في أقل من ثانية، وبيغطّوا كل تحديات DIVA: Logging، Hardcoding، Insecure Storage 1–4، SQLi، WebView، وAccess Control.

---

## 7. Network: Nmap (دقيقة ونص)

فلتر `acme-dmz-scan.xml`:
- **Critical**: `vsFTPd 2.3.4 (backdoored release)` و`Unauthenticated redis access`.
- **Medium**: `SMB signing not required`، `SMBv1 enabled`، `Anonymous FTP login allowed`، `Deprecated TLS … TLSv1.0`، `RDP … without NLA enforcement`.

**قول:**
- "البرنامج قرا Nmap XML فيه 3 hosts، وقرا كمان مخرجات الـ NSE scripts."
- "مافيش port 80 أو 443 لوحده اتقيّم High. التقييم بيعتمد على الدليل نفسه."
- "وملف `hardened-web.nmap` بتاع `-oN` طلع صفر، لأن port 80 بيعمل redirect لـ HTTPS بس."

---

## 8. Active Directory: Attack paths (دقيقتين)

1. اضغط تاب **Attack paths**. التاب ده بيظهر بس لما يكون فيه ملف BloodHound.
2. اضغط على المسار `o.hassan@ACME.CORP → DOMAIN ADMINS@ACME.CORP` (6 hops).
   - **قول:** "ده أقصر مسار بـ BFS، ومشروح hop بـ hop: Help-desk ليهم ForceChangePassword على svc-sql. svc-sql عضو في Server Admins. Server Admins هم AdminTo على WS-SUPPORT07. وعلى الجهاز ده في session لـ Domain Admin."
3. **فخاخ الدقة (قولها، دي بتفرق جداً):**
   - "`SUPPORT-TIER1` عندها **GetChanges بس**، فما اتعلّمش DCSync. الـ DCSync محتاج GetChanges **و** GetChangesAll، وده موجود عند `svc-adsync` بس."
   - "`old.admin` عنده SPN، بس الحساب **disabled**، فمش Kerberoastable."
   - "`DC01` عليه unconstrained delegation، وده **طبيعي على Domain Controller**، فما اتعلّمش."

---

## 9. AI مباشر: Stage 2 (دقيقتين)

1. ارجع لتاب **Add evidence**.
2. في **AI findings** اختار `Top 3`، وخلّي الموديل `qwen2.5:3b`.
3. اسحب `web/05-fetch-preview-ssrf.http` واضغط **Analyze & save**.

**هيحصل قدامك:**
- Stage 1 هيخلص فوراً وهيطلّع SSRF وSSTI.
- بعدها **Stage 2 AI** هيشتغل، وهتشوف التوكنز بتتكتب live.
- لكل finding هيظهر **Accepted** أو **Rejected**، ومعاه الوقت والـ tok/s.
- لو الموديل ذكر port أو سطر أو host مش موجود في الدليل، هيظهر سطر أحمر مكتوب فيه **Guard: …** والحقل ده بيترفض.

**قول:** "الـ AI هنا بيحسّن الصياغة بس. الحقايق بتيجي من Stage 1، والـ guard بيمنع أي hallucination إنه يدخل الداتابيز. ولو Ollama وقع، الـ findings الـ deterministic بتفضل محفوظة زي ما هي."


---

## 10. مراجعة الـ analyst (دقيقة ونص)

في تاب **Findings**:
1. اضغط على أي كارت، وبعدين على الكيبورد:
   - **V** = Verified
   - **E** = Needs Edit
   - **H** = Hallucination
   - **↓/↑** للتنقل بين الكروت
2. افتح أي finding وعدّل **CVSS 3.1 vector**، مثلاً غيّر `AV:N` لـ `AV:A`، واضغط **Save edits**. الـ score والـ severity هيتحسبوا من جديد على السيرفر.
3. اضغط زر **Verify all "Confirmed" pending** علشان تعمل Verified لكل الـ findings اللي معاها proof مؤكد في الملف.

**قول:** "الـ analyst هو اللي بياخد القرار الأخير. وأي finding بيتعلّم Hallucination بيروح للـ appendix، ومش بيظهر في متن التقرير."

---

## 10b. Active Mode (اختياري — دقيقتين)

> اعرضه في **engagement جديد** اسمه `Active demo` علشان أرقام الـ 49 finding في القسم 3 تفضل زي ما هي.
> لو WSL ناقص أدوات، استخدم مسار الـ import في آخر القسم — مش بيكلم أي هدف.

1. من **Engagements** اعمل **New engagement** اسمه `Active demo` (وسيبه على الداتابيز المؤقتة)، وافتح تاب **Active scan**.
2. في **Platform / lab** اختار `Private lab`، وفي **Authorized scope** اكتب سطر واحد: IP اللاب بتاعك (مثلاً `10.10.1.5`) أو `192.168.56.0/24` أو hostname. لو عايز الساب-دومينات، اكتب `*.lab.local` صراحة أو استخدم CIDR بيغطي كل عناوين الـ DNS بتاعتها.
3. علّم checkbox التأكيد، واضغط **Save authorization & scope** → الشارة تتغيّر لـ **Scope authorized**.
4. **Network target** = نفس الهدف. **Web URL** إلزامي لو الهدف CIDR.
5. للعرض السريع سيب **nmap** بس مفعّل واضغط **Run authorized scan**. لو الوقت واللاب يسمحوا، فعّل **subfinder/httpx/enum4linux/ffuf**؛ و**sqlmap/nuclei** اختياريين.

**قول (ده أهم جزء — الحارسين):**
- "فيه **حارسين، مش حارس واحد**: **Scope Guard** بيشتغل **قبل** أي أمر WSL ويتأكد إن الهدف داخل الـ scope المحفوظ، وأي هدف برّه بيتلغى قبل التنفيذ. وبعد ما الملفات تدخل التحليل، **Grounding Guard** بيمنع الـ AI إنه يألّف حقائق."
- "مفيش shell حر: البرنامج بيبني arguments ثابتة وبينفّذها بـ `wsl.exe --exec` بترتيب ثابت: **subfinder → httpx → nmap -sV -sC**، و**enum4linux** بيشتغل بس لو Nmap شاف **TCP/445** مفتوح، وبعدين **ffuf**. **sqlmap** اختياري بـ `level=1 risk=1`، و**nuclei** اختياري و**interactsh مقفول**."
- "الـ httpx هنا هو **httpx-toolkit** بتاع ProjectDiscovery، مش مكتبة Python."
- "كل أمر بيتسجل في **Rules of Engagement audit**: الوقت، الأداة، الهدف، الحالة، والأمر الكامل. الجدول ده بيدخل الـ PDF والـ DOCX والـ Markdown."
- "الملفات اللي طلعت دخلت **نفس المسار**: Stage 1 ثم AI اختياري ثم Grounding Guard ثم مراجعة الـ analyst، والتقرير Verified بس. والـ findings دي واخدة شارة **Active** لوحدها جانب **Deterministic** و**AI-Enriched**."

**مسار آمن بدون WSL أو بدون شبكة:** في نفس التاب، **Import Active / Hexstrike output** → اختار ملف حفظته من قبل (Nmap XML أو nuclei JSONL أو sqlmap log) → **Import & analyze**. مفيش أمر بيتنفذ ومفيش MCP، والـ import بيتسجل في نفس الـ audit.

**بعد كده:** راجع Active finding وعلّمها **Verified** زي القسم 10، ثم كمّل القسم 11؛ هتلاقي **Rules of Engagement** في التقرير بالـ scope والأوامر.

---

## 10c. Web chain حقيقي على Loopback (اختياري — 3 دقايق)

1. من WSL شغّل fixture اللاب المقصود ضعيف، واللي بيسمع على `127.0.0.1` بس:
   ```bash
   cd /mnt/c/<USER>/<PROJECT>/
   python3 lab/active_web_lab.py 8765
   ```
2. في engagement جديد، احفظ scope بقيمة `127.0.0.1`، واكتب **Web URL** = `http://127.0.0.1:8765/search`.
3. من **Profiles** اضغط **Clear**، ثم فعّل **Arjun** و**Dalfox** بس للعرض السريع واضغط **Run authorized scan**.
4. ورّي ترتيب الأحداث: Arjun يكتشف `q`، والأمر التالي يكون `dalfox scan http://127.0.0.1:8765/search?q=1`، وبعدها finding بشارة **Active** ومعاها سطر JSON الذي أثبت XSS.
5. لو عايز SQLi، شغّل run تانية على `http://127.0.0.1:8765/item?id=1` مع **sqlmap** فقط. النتيجة المتوقعة: `SQLMAP-SQLI` مع `file:line` من الـ log.
6. للـ recon الأوسع: **Web chain** يضيف WhatWeb/WAFW00F وKatana/ffuf وNikto/nuclei. الـ crawlers والـ fingerprints بتطلع **Info**، مش vulnerabilities.

**قول:** "المسار هو discovery → parameters → vulnerability validation. مش كل URL أو parameter بيتحول finding؛ لازم دليل صريح. Dalfox v3 وsqlmap اتجرّبوا على fixture ده فعلاً."

> Gospider upstream مش بيقبل IP/localhost؛ لو استخدمته لازم FQDN داخل الـ scope زي `app.lab.local`. Katana هو الأنسب للـ IP labs.

---

## 10d. AD chain (حسب اللاب — دقيقتين)

1. اكتب IP الـ DC في **Network target**، وخلّي الـ scope محدد له فقط، واختار **AD chain**.
2. املأ **AD DNS domain / username / password**. الحقول per-run: الباسورد مش بيتخزن في SQLite أو الـ engagement.
3. شغّل وورّي إن الأمر في الـ audit مكتوب `-p [REDACTED]`، وإن الحقل بيتمسح بعد الانتهاء.
4. النواتج:
   - `enum4linux-ng` و`SMBMap --no-write-check` للـ SMB/RPC/shares.
   - `ldapdomaindump` للـ users/SPN/pre-auth/policy مع `file:line` لكل ملف JSON.
   - **BloodHound DCOnly** مع DC/GC/nameserver مثبتين على الهدف، والنتيجة بتفتح تاب **Attack paths**.
   - **Certipy -dc-only** لـ AD CS، و**DNSRecon** للـ standard/SRV records.
5. افتح الـ BloodHound artifact: ملفات `users.json` و`groups.json` محتفظة بسطورها الأصلية، والمسار بيتجمع cross-file بدل تحليل كل ملف لوحده.

**قول:** "اختيار BloodHound مش معناه الاتصال بكل أجهزة الدومين. DCOnly هو الوضع الافتراضي الصامت للأمان. وكلمة السر بتراجع في الـ command display والـ live log والتقرير كـ `[REDACTED]`."

---

## 11. التقرير (دقيقة)

1. افتح تاب **Report**. قائمة الجاهزية هتوضح كام finding هيتصدّر وكام لأ ولأي سبب.
2. اكتب اسمك في **Analyst name**.
3. اضغط **Build report**. في حوالي 3–5 ثواني هتظهر لينكات PDF وDOCX وMarkdown.
4. افتح الـ PDF وورّيه الغلاف، والـ executive summary، وإن كل finding معاه `file:line`.

---

## 12. أسئلة متوقعة وإجاباتها

| السؤال | الإجابة |
|---|---|
| إزاي بتقرا الـ APK من غير decompiler؟ | `scripts/ingest/apk_static.py` بيفك الـ binary XML بتاع الـ manifest (AXML)، وبيعمل parse لـ DEX format (string/type/method tables والـ bytecode والـ debug info). كله Python من غير أي dependency، وبيخلص في حوالي 40ms لـ DIVA. |
| إيه اللي يضمن إن الـ AI ما بيألّفش؟ | الـ Grounding Guard في `analysis_pipeline.py`. بيقارن كل port وhost وسطر وملف وAD node ذكرها الموديل بالحقايق اللي طلعت من Stage 1، وأي حاجة مش موجودة فيها بترفض الحقل كله. |
| ليه في findings عليها "Review Candidate"؟ | لأن الدليل لوحده مش كفاية يثبتها. مثلاً JWT `alg=none` ظاهر في الريكوست، بس الـ capture مش بيثبت إن السيرفر قبله. والأداة مش بتبالغ في الثقة. |
| فين البيانات؟ | SQLite محلي. في العرض بنستخدم `demo-pack/demo-session.db` وبيتمسح كل تشغيل، والشغل العادي بيتحفظ في `lab/aegis_vapt.db`. الواجهة والتحليل والـ AI المحلي مش بيعملوا أي اتصال بالإنترنت. **Active Mode** لوحده هو اللي بيكلم أهداف، وبيكلم بس اللي داخل الـ scope المحفوظ بعد تأكيد التصريح. |
| إيه الفرق بين Active Mode والتحليل العادي؟ | التحليل العادي بيقرا أدلة محفوظة. Active Mode بيجمع الأدلة بنفسه بأدوات ثابتة ومحدودة بعد ما تحفظ platform + scope + تصريح. الاتنين بيدخلوا نفس Stage 1 → AI اختياري → Grounding Guard → مراجعة → تقرير Verified. |
| هل Active Mode بيعمل exploitation؟ | مفيش autonomous exploitation أو data exfiltration. الأدوات ثابتة ومحدودة: Web validation بـ Dalfox/sqlmap level 1/risk 1/Nikto/nuclei بدون blind OOB، وAD collection بـ DCOnly/dc-only. مفيش shell حر أو payloads مخصّصة أو scope expansion، والـ analyst بيراجع كل finding. |
| هل باسورد AD بيتخزن؟ | لأ. الحقول per-run، والباسورد بيتشال من الـ command display والـ live logs والـ audit والتقرير كـ `[REDACTED]`، والحقل بيتمسح بعد التشغيل. راجع الـ Rules of Engagement قبل مشاركة التقرير. |
| BloodHound بيتصل بكل أجهزة الدومين؟ | لأ. الافتراضي `DCOnly` مع تثبيت DC/GC/nameserver على الـ target، وCertipy بـ `-dc-only`. أي whole-domain collection محتاج scope منفصل لكل جهاز ومش مفعّل هنا. |
| إزاي بتضمن إن Active Mode مش بيخرج برّه الـ scope؟ | الـ `ScopeGuard` بيرفض أي هدف مش مطابق لـ IP/CIDR/hostname محفوظ، وبيتأكد تاني **قبل كل أمر** WSL. الساب-دومينات مش مسموحة غير لو `*.domain` مكتوبة صراحة، أو كل عناوين الـ DNS بتاعتها داخل CIDR مصرّح بيه. وكل أمر متسجل في الـ audit. |
| CVSS بيتحسب إزاي؟ | CVSS 3.1 base score بيتحسب على السيرفر من الـ vector (`finding_common.cvss31`)، والـ severity بتطلع من الـ score، فالاتنين ما ينفعش يختلفوا. |
| لو رفعت نفس الملف مرتين؟ | الملفات بتتعرف بالـ sha256 فمفيش تكرار. ولو عملت تحليل تاني لنفس الملف، قرارات المراجعة بتفضل محفوظة. |
| الاختبارات؟ | **128 اختبار** بيشتغلوا offline. منهم `test_active_ingest.py` (27)، و`test_active_mode.py` (11 للـ scope والتنفيذ والأسرار والـ bundles)، و`test_active_web_ad.py` (11 لصيغ Web/AD والـ cross-file paths)، واختبارات Playwright. وفيه كمان live smoke على `lab/active_web_lab.py` أثبت Arjun→Dalfox وsqlmap وNikto على loopback. |

---

## 13. لو حاجة وقفت (Troubleshooting)

| المشكلة | الحل |
|---|---|
| الصفحة لسه بتظهر v1.2 أو v1.3 أو v1.4 | اضغط **Ctrl+F5** |
| `Port 8000 is already in use` | اقفل شباك السيرفر القديم، أو من PowerShell: `Get-NetTCPConnection -LocalPort 8000 -State Listen` وبعدين `Stop-Process -Id <PID>` |
| Stage 2 بيقول "model unavailable" | Ollama مش شغال. افتحه، أو كمّل العرض بـ `AI findings = Off`، لأن Stage 1 مش محتاج Ollama |
| التقرير فاضي | لازم يكون فيه finding واحد على الأقل Verified (شوف القسم 10) |
| أدوات Active Mode مكتوب عليها `Unavailable` | WSL مش شغال أو الأداة مش متسطّبة. شغّل `wsl.exe --exec which nmap subfinder httpx-toolkit` أو استخدم **Import Active / Hexstrike output** |
| Gospider بيتعمله Skip | upstream مش بيقبل IP/localhost. استخدم FQDN مصرّح بيه زي `app.lab.local` أو خلّيك على Katana |
| Active scan بيقول الهدف برّه الـ scope | الـ scope بيطابق بالظبط. ضيف الـ IP/CIDR/hostname الصح، ولو محتاج ساب-دومينات اكتب `*.domain` أو CIDR يغطي كل عناوينها |
| عايز تبدأ من الأول | اقفل السيرفر وشغّل `python run_gui.py --demo` تاني، والداتابيز هتتمسح |

---

## ملخص الأرقام (للحفظ)

- **7 ملفات** في رفعة واحدة، في حوالي **3 ثواني**، وطلع منها **49** finding.
- **3 ملفات hardened** طلعوا **0**، يعني مفيش إنذارات كاذبة.
- **APK**: 19 finding في ShopLite، و22 في DIVA الحقيقي، وكلهم بـ `file:line`.
- **AD**: أطول مسار لـ Domain Admins 6 hops، وفيه 3 حالات مقصودة تتشاف ومتتعلّمش.
- **AI**: محلي، streaming، وعليه Grounding Guard.
- **Active Mode**: تصريح + scope إلزامي، أمر WSL ثابت ومسجّل، والأدلة بتدخل نفس المسار.
- **Web**: Arjun → Dalfox أثبت XSS، وsqlmap أثبت SQLi، وNikto سجّل observations بأدلة.
- **AD**: LDAP/BloodHound bundles بتحتفظ بالسطور الأصلية، وBloodHound=DCOnly وCertipy=dc-only، والباسورد `[REDACTED]`.
- **التقرير**: Verified بس، وبيطلع PDF وDOCX وMD، وفيه Rules of Engagement بالـ scope والـ audit.
