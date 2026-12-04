# AegisVAPT: Walkthrough للعرض قدام الانستراكتور

> مدة العرض حوالي 15 دقيقة، وبعده أسئلة. كل الملفات اللي هتعرضها في `demo-pack/`، وعمرها ما اتحمّلت في الداتابيز.
> أسماء الأزرار والتابات مكتوبة بالإنجليزي زي ما بتظهر في البرنامج بالظبط.

---

## 0. قبل العرض بـ 10 دقايق (Checklist)

| # | اعمل كده | اتأكد إن |
|---|---|---|
| 1 | شغّل Ollama (افتحه من الـ tray) | `ollama list` بيطلع فيه `qwen2.5:3b` |
| 1b | سخّن الموديل: `ollama run qwen2.5:3b "hi"` | يرد في ثواني. أول استدعاء بعد كده في العرض مش هيستنى تحميل الموديل |
| 2 | اقفل أي نسخة قديمة من البرنامج شغالة على port 8000 | مفيش شباك `python run_gui.py` قديم مفتوح |
| 3 | من فولدر المشروع شغّل: `python run_gui.py --demo` (أو اعمل double-click على `demo-pack/start-demo.ps1`) | يظهر السطر `Engagement database: ...demo-session.db`، وده معناه إنك شغال على داتابيز فاضية |
| 4 | افتح http://127.0.0.1:8000/#engagements واضغط **Ctrl+F5** | جنب اسم البرنامج مكتوب **v1.3**، وفوق على اليمين في شارة بنفسجي **Presentation workspace · fresh DB** |
| 5 | افتح فولدر `demo-pack` في File Explorer جنب المتصفح | هتحتاجه علشان تعمل drag & drop |
| 6 | (اختياري) خلّي الثيم Dark من زر القمر اللي فوق | — |

> **ليه `--demo`؟** الأمر ده بيمسح `demo-pack/demo-session.db` في كل تشغيل، فالانستراكتور هيشوف إن مفيش أي نتيجة محفوظة من قبل وإن كل حاجة بتتحسب قدامه. الداتابيز الأصلية `lab/aegis_vapt.db` مش بتتلمس.

---

## 1. المقدمة (دقيقة واحدة)

**قول:**
- "AegisVAPT منصة لمراجعة أدلة الـ VAPT، وبتشتغل **offline بالكامل** على الجهاز: السيرفر على `127.0.0.1:8000` والموديل محلي على Ollama."
- "البرنامج **passive**: بيحلل ملفات اتجمعت قبل كده (APK، Nmap، BloodHound، HTTP). مش بيعمل scanning ولا exploitation."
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
"كل ملف ضعيف معاه نسخة hardened من نفس النوع، والنسخ الـ hardened طلعت **صفر**. يعني الأداة مش بتطلّع إنذارات كاذبة، والـ findings اللي ظهرت سببها أدلة حقيقية في الملفات."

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

> الوقت اللي اتقاس على اللابتوب ده: حوالي **11 ثانية** للـ 2 findings، يعني ~2 ثانية للـ finding بعد ما الموديل يتحمّل. لو اتأخر، اضغط **Stop**، فده مش بيمسح نتايج Stage 1.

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
| فين البيانات؟ | SQLite محلي. في العرض بنستخدم `demo-pack/demo-session.db` وبيتمسح كل تشغيل، والشغل العادي بيتحفظ في `lab/aegis_vapt.db`. مفيش أي اتصال بالإنترنت. |
| CVSS بيتحسب إزاي؟ | CVSS 3.1 base score بيتحسب على السيرفر من الـ vector (`finding_common.cvss31`)، والـ severity بتطلع من الـ score، فالاتنين ما ينفعش يختلفوا. |
| لو رفعت نفس الملف مرتين؟ | الملفات بتتعرف بالـ sha256 فمفيش تكرار. ولو عملت تحليل تاني لنفس الملف، قرارات المراجعة بتفضل محفوظة. |
| الاختبارات؟ | `tests/test_apk_and_demo_pack.py` بيتأكد من الأرقام اللي في الجدول. وفي كمان `test_engine_quality` و`test_engagements` واختبارات Playwright للواجهة، منها `tests/verify_engagement_ui_playwright.py` اللي بيعمل الـ demo ده كله أوتوماتيك. |

---

## 13. لو حاجة وقفت (Troubleshooting)

| المشكلة | الحل |
|---|---|
| الصفحة لسه بتظهر v1.2 | اضغط **Ctrl+F5** |
| `Port 8000 is already in use` | اقفل شباك السيرفر القديم، أو من PowerShell: `Get-NetTCPConnection -LocalPort 8000 -State Listen` وبعدين `Stop-Process -Id <PID>` |
| Stage 2 بيقول "model unavailable" | Ollama مش شغال. افتحه، أو كمّل العرض بـ `AI findings = Off`، لأن Stage 1 مش محتاج Ollama |
| التقرير فاضي | لازم يكون فيه finding واحد على الأقل Verified (شوف القسم 10) |
| عايز تبدأ من الأول | اقفل السيرفر وشغّل `python run_gui.py --demo` تاني، والداتابيز هتتمسح |

---

## ملخص الأرقام (للحفظ)

- **7 ملفات** في رفعة واحدة، في حوالي **3 ثواني**، وطلع منها **49** finding.
- **3 ملفات hardened** طلعوا **0**، يعني مفيش إنذارات كاذبة.
- **APK**: 19 finding في ShopLite، و22 في DIVA الحقيقي، وكلهم بـ `file:line`.
- **AD**: أطول مسار لـ Domain Admins 6 hops، وفيه 3 حالات مقصودة تتشاف ومتتعلّمش.
- **AI**: محلي، streaming، وعليه Grounding Guard.
- **التقرير**: Verified بس، وبيطلع PDF وDOCX وMD.
