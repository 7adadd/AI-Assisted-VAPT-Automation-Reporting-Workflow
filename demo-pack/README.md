# AegisVAPT demo pack: fresh evidence for a live demo

These files have never been loaded into `lab/aegis_vapt.db` and are not bundled samples. Upload them live in front of the
instructor, so the results come from the engine and not from a saved database.

Every file is a synthetic training fixture:
- IP addresses come from the documentation ranges `203.0.113.0/24` and `10.20.0.0/16`.
- Domains end in `.example` or `.corp`.
- No key or password in this pack is real.

Start a clean workspace before the demo. The `--demo` flag wipes `demo-pack/demo-session.db` on every launch:

```powershell
python run_gui.py --demo
```

Or double-click `demo-pack/start-demo.ps1`. Then open http://127.0.0.1:8000 and go to **Engagements** (key `2`).

## Answer key

These counts are what Stage 1 (the deterministic engine) produces. `tests/test_apk_and_demo_pack.py` asserts them, so
the instructor can compare the screen against this table.

| File | Track | Findings | What it proves |
|---|---|---|---|
| `apks/ShopLite-insecure.apk` | Android (compiled APK) | **19** (2 High, 14 Medium, 3 Low) | The APK is read directly: the binary manifest is decoded and the DEX bytecode is listed in-process. No decompiler or device is used. Each finding cites a `file:line` in the decoded output. |
| `apks/NotesSecure-hardened.apk` | Android | **0** | This is the same kind of app built safely: parameterised SQL, PBKDF2, AES-GCM, nothing exported, no backup. It shows the engine does not invent findings. |
| `network/acme-dmz-scan.xml` | Nmap XML (3 hosts) | **16** (2 Critical, 11 Medium, 3 Low) | Covers the vsFTPd 2.3.4 backdoor banner, unauthenticated Redis, anonymous FTP, SMBv1, SMB signing not required, TLS 1.0 with 3DES, weak SSH algorithms, RDP without NLA, and MySQL exposed. Ports 80 and 443 alone are never rated High. |
| `network/hardened-web.nmap` | Nmap `-oN` | **0** | Port 80 only redirects to HTTPS, TLS is 1.2/1.3 with A-grade ciphers, and OpenSSH is current, so nothing is reported. |
| `active-directory/acme-corp-bloodhound.json` | BloodHound | **12** (4 Critical, 6 High, 2 Medium) | Three BFS attack paths reach Tier-0. The longest is 6 hops: `o.hassan` → ForceChangePassword → `svc-sql` → Server Admins → AdminTo → WS-SUPPORT07 → session of a Domain Admin. It also finds DCSync for `svc-adsync`, Kerberoast, AS-REP roast and delegation. |
| `web/01-search-reflected-xss.http` | HTTP | 3 | Reflected XSS (the payload comes back unencoded), plus insecure cookie flags and missing security headers. |
| `web/02-product-sql-error.http` | HTTP | 2 | Error-based SQL injection on `id`, plus a verbose PHP/MySQL error. |
| `web/03-api-orders-jwt-none.http` | HTTP | 2 | JWT with `alg=none` and no `exp` claim. It is rated **Review Candidate**, because the capture does not prove the server accepted the token. |
| `web/04-login-insecure-cookie.http` | HTTP | 2 | Session cookies without the HttpOnly, Secure and SameSite flags. |
| `web/05-fetch-preview-ssrf.http` | HTTP | 2 | SSRF to the cloud metadata IP, and SSTI (`{{7*7}}` rendered as `49`). Use this file for the **live AI (Stage 2)** demo, because it is small and fast. |
| `web/06-hardened-response.http` | HTTP | **0** | HSTS, CSP, X-Frame-Options and a `__Host-` cookie with Secure, HttpOnly and SameSite=Strict are all present, so nothing is reported. |

### Precision traps to point out (deliberate non-findings)

- `SUPPORT-TIER1` has **GetChanges only**. It is not reported as DCSync, because DCSync needs GetChanges **and** GetChangesAll.
- `old.admin` has an SPN but is **disabled**, so it is not reported as Kerberoastable.
- `DC01` has unconstrained delegation, which is **expected on a Domain Controller**, so it is not reported.
- In ShopLite, `SearchActivity.onCreate` runs `execSQL("CREATE TABLE …")`, a constant query. Only the concatenated `rawQuery` in `search()` is reported as SQL injection.

## Also usable

`../lab/mobile/diva-beta.apk` is DIVA, the public "Damn Insecure and Vulnerable App" for Android training. It is a real
third-party APK. The review finds 22 issues in under 0.1 s, covering every DIVA challenge category: logging, hardcoding,
storage 1–4, SQL injection, WebView input validation and access control.

## Rebuilding the APKs

The Java sources are in `apk-src/`. To rebuild after editing them, you need a JDK and the Android SDK:

```powershell
python demo-pack/build_demo_apks.py
```
