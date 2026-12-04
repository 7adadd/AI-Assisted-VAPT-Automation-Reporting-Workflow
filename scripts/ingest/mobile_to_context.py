#!/usr/bin/env python3
"""Line-cited mobile context and deterministic, passive Android source review."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from xml.parsers import expat


ANDROID = "http://schemas.android.com/apk/res/android"
DANGEROUS_PERMISSIONS = frozenset({
    "ACCEPT_HANDOVER", "ACCESS_BACKGROUND_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_FINE_LOCATION", "ACCESS_MEDIA_LOCATION", "ACTIVITY_RECOGNITION",
    "ANSWER_PHONE_CALLS", "BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "CALL_PHONE",
    "CAMERA", "GET_ACCOUNTS", "NEARBY_WIFI_DEVICES", "POST_NOTIFICATIONS",
    "READ_CALENDAR", "READ_CALL_LOG", "READ_CONTACTS", "READ_EXTERNAL_STORAGE",
    "READ_MEDIA_AUDIO", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
    "READ_MEDIA_VISUAL_USER_SELECTED", "READ_PHONE_NUMBERS", "READ_PHONE_STATE",
    "READ_SMS", "RECEIVE_MMS", "RECEIVE_SMS", "RECEIVE_WAP_PUSH",
    "RECORD_AUDIO", "SEND_SMS", "USE_SIP", "UWB_RANGING", "WRITE_CALENDAR",
    "WRITE_CALL_LOG", "WRITE_CONTACTS", "WRITE_EXTERNAL_STORAGE",
})
_SECRET_NAME = re.compile(r"(?i)(?:api_?key|client_?secret|access_?token|auth_?token|password|passwd|secret|private_?key)")
_CREDENTIAL = re.compile(r"(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[ps]_[0-9A-Za-z]{36}|sk_live_[0-9A-Za-z]{24,})")
_ASSIGNMENT = re.compile(r"\b([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*[A-Za-z_][\w.<>?]*)?[ \t]*=")
_CRYPTO_CALL = re.compile(r"\b(Cipher|MessageDigest)\s*\.\s*getInstance\s*\(")
_SIMPLE_RULES = (
    (re.compile(r"\bLog\s*\.\s*[dv]\s*\("), "Verbose or debug logging", "Low", "CWE-532", "Debug output may expose runtime data to log readers.", "Remove sensitive logging and disable debug logs in release builds."),
    (re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"), "World-accessible file mode", "High", "CWE-732", "Other applications may access data written with this mode.", "Use private app storage and explicit, narrowly scoped sharing."),
    (re.compile(r"\bsetJavaScriptEnabled\s*\(\s*true\s*\)"), "WebView JavaScript enabled", "Medium", "CWE-749", "If untrusted content is loaded, JavaScript can enlarge the WebView attack surface.", "Disable JavaScript unless required and restrict content to trusted origins."),
    (re.compile(r"\baddJavascriptInterface\s*\("), "WebView JavaScript bridge", "Medium", "CWE-749", "Untrusted WebView content could reach exposed native methods.", "Avoid bridges for untrusted content; restrict origins and exposed methods."),
)


def format_mobile_context(file_path: Path, start_line: int = 1, end_line: int = 250) -> str:
    tag = "manifest" if file_path.name.lower() == "androidmanifest.xml" else f"jadx:{file_path.name}"
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for idx in range(max(1, start_line), min(len(lines), end_line) + 1):
        out.append(f"[{tag}:{idx}] {lines[idx - 1].rstrip()}")
    return "\n".join(out)


try:
    from .finding_common import evidence, make_finding, sort_findings, vector
except ImportError:  # imported as a top-level module
    from finding_common import evidence, make_finding, sort_findings, vector

# Third-party / framework code is not the app under test: skipping it removes
# hundreds of irrelevant hits (and most of the runtime) on decompiled APKs.
LIBRARY_PATH = re.compile(
    r"(?:^|/)(?:android/support|androidx|com/google|kotlin|kotlinx|okhttp3|okio|retrofit2|com/squareup|"
    r"org/apache|io/reactivex|com/facebook|org/jetbrains|org/intellij|com/fasterxml|dagger|butterknife|"
    r"com/bumptech|javax|java|org/json|org/xmlpull|com/airbnb|io/flutter|com/crashlytics|timber)/")
GENERATED_FILE = re.compile(r"(?:^|/)(?:R|R\$\w+|BuildConfig|Manifest)\.(?:java|kt)$")
SENSITIVE_WORD = re.compile(r"(?i)credit\s*card|\bcc(?:num|str|txt|number)?\b|cctxt|ccstr|passw(?:or)?d|\bpwd\b|\bpin\b|"
                            r"token|secret|\bssn\b|session|otp|cvv|api.?key")
USER_INPUT = re.compile(r"getText\s*\(\)|getIntent\s*\(|get\w*Extra\s*\(|getData\s*\(\)|getQueryParameter\s*\(|"
                        r"getLastPathSegment\s*\(|getPathSegments\s*\(|uri\.|selection\b|readLine\s*\(")
CRED_VAR = re.compile(r"(?i)\b(?:pwd|passw(?:or)?d|pass|pin|secret|token|credential)\w*\b")
SQL_SINK = re.compile(r"\b(rawQuery|execSQL|appendWhere|compileStatement)\s*\(")
TRUST_ALL = (
    (re.compile(r"void\s+checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}"), "TrustManager accepts every certificate"),
    (re.compile(r"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier"), "Hostname verification disabled"),
    (re.compile(r"boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;"), "HostnameVerifier always returns true"),
    (re.compile(r"onReceivedSslError\s*\([^)]*\)\s*\{[^}]{0,200}?\.proceed\s*\(\s*\)"), "WebView ignores TLS errors"),
)
SECRET_LITERAL = re.compile(r"(?i)\b(?:API\s*(?:Key|Password|Secret|Token)|client\s*secret|password|passwd)\s*[:=]\s*\S+")
HTTP_SINK = re.compile(r"new\s+URL\s*\(|loadUrl\s*\(|Uri\.parse\s*\(|\.url\s*\(|HttpGet\s*\(|HttpPost\s*\(|baseUrl\s*\(")
BENIGN_HTTP = re.compile(r"http://(?:schemas\.android\.com|www\.w3\.org|ns\.adobe\.com|xml\.org|localhost|127\.0\.0\.1|10\.0\.2\.2)")

V_DEBUGGABLE = vector(av="L", pr="L", c="H", i="H")         # 7.1 run-as / JDWP access to app data
V_BACKUP = vector(av="P", c="H")                            # 4.6 adb backup with physical access
V_CLEARTEXT = vector(av="A", ac="H", c="H", i="L")          # 5.9 on-path attacker on the same network
V_PROVIDER = vector(av="L", c="H", i="H")                   # 7.7 any installed app reads/writes provider data
V_COMPONENT = vector(av="L", c="L", i="L")                  # 4.4 any installed app can launch it
V_LOCAL_DATA = vector(av="L", pr="L", c="H")                # 5.5 local data readable with device/root/backup access
V_WORLD = vector(av="L", pr="L", c="H", i="H")              # 7.1 any app on device can read/write
V_EXTERNAL = vector(av="L", pr="L", c="H", i="L")           # 6.1 apps holding storage permission
V_SQLI = vector(av="L", c="H", i="L")                       # 6.8 local SQL injection
V_SECRET = vector(c="L", i="L")                             # 6.5 secret recoverable from the APK
V_WEBVIEW = vector(ui="R", c="L", i="L")                    # 5.4 user-driven script injection
V_TLS = vector(ac="H", c="H", i="H")                        # 7.4 MITM of TLS traffic
V_LOG = vector(av="L", pr="L", c="H")                       # 5.5 logcat readers


def _xml_line(text: str, start: int, attribute: str | None = None) -> int:
    """Locate an attribute within the actual opening tag (not the element body)."""
    if attribute is None:
        return start
    lines = text.splitlines()
    tag = ""
    quoted = None
    for part in lines[start - 1:]:
        tag += part + "\n"
        for char in part:
            if quoted:
                if char == quoted:
                    quoted = None
            elif char in "\"'":
                quoted = char
            elif char == ">":
                match = re.search(r"(?:^|\s)(?:[\w.-]+:)?" + re.escape(attribute) + r"\s*=", tag)
                return start + tag.count("\n", 0, match.start()) if match else start
        if len(tag) > 65536:
            break
    return start


def _sdk(value) -> int | None:
    return int(value) if value and str(value).isdigit() else None


def _manifest(path: str, text: str, findings: list[dict], warnings: list[str]) -> dict | None:
    parser = expat.ParserCreate(namespace_separator="}")
    lines = text.splitlines()
    summary: dict = {"package": None, "min_sdk": None, "target_sdk": None,
                     "application_flags": {}, "permissions": [], "dangerous_permissions": [],
                     "components": [], "network_security_config": None}
    components: list[dict] = []
    current: dict | None = None
    app_permission = None
    app_line = None
    sdk_line = None
    local_findings: list[dict] = []

    def attr(attrs: dict, key: str) -> str | None:
        return attrs.get(ANDROID + "}" + key)

    def local(name: str) -> str:
        return name.rsplit("}", 1)[-1]

    def ev(line: int):
        return evidence(path, lines, line)

    def refuse(*_args: object) -> None:
        raise ValueError("DTD and entities are not accepted in AndroidManifest.xml")

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = lambda *_args: refuse()

    def start(name: str, attrs: dict) -> None:
        nonlocal current, app_permission, app_line, sdk_line
        kind = local(name)
        line = parser.CurrentLineNumber
        if kind == "manifest":
            summary["package"] = attrs.get("package")
        elif kind == "uses-sdk":
            summary["min_sdk"] = attr(attrs, "minSdkVersion")
            summary["target_sdk"] = attr(attrs, "targetSdkVersion")
            sdk_line = line
        elif kind == "uses-permission":
            permission = attr(attrs, "name")
            if permission:
                summary["permissions"].append(permission)
                if permission.startswith("android.permission.") and permission.rsplit(".", 1)[-1] in DANGEROUS_PERMISSIONS:
                    summary["dangerous_permissions"].append(permission.rsplit(".", 1)[-1])
        elif kind == "application":
            app_permission = attr(attrs, "permission")
            app_line = line
            summary["network_security_config"] = attr(attrs, "networkSecurityConfig")
            for flag in ("debuggable", "allowBackup", "usesCleartextTraffic", "fullBackupContent", "dataExtractionRules"):
                value = attr(attrs, flag)
                if value is not None:
                    summary["application_flags"][flag] = value
                    summary["application_flags"][flag + "_line"] = _xml_line(text, line, flag)
        elif kind in {"activity", "activity-alias", "service", "receiver", "provider"}:
            current = {"type": kind, "name": attr(attrs, "name"), "line": line,
                       "exported": attr(attrs, "exported"), "enabled": attr(attrs, "enabled"),
                       "permission": attr(attrs, "permission"),
                       "read_permission": attr(attrs, "readPermission"),
                       "write_permission": attr(attrs, "writePermission"),
                       "authorities": attr(attrs, "authorities"),
                       "intent_filter": False, "intent_filter_line": None, "launcher": False,
                       "grant_uri_permissions": attr(attrs, "grantUriPermissions")}
            components.append(current)
        elif kind == "intent-filter" and current is not None:
            current["intent_filter"] = True
            if current["intent_filter_line"] is None:
                current["intent_filter_line"] = line
        elif kind in ("action", "category") and current is not None:
            if attr(attrs, "name") in ("android.intent.action.MAIN", "android.intent.category.LAUNCHER"):
                current["launcher"] = current["launcher"] or attr(attrs, "name").endswith("LAUNCHER")

    def end(name: str) -> None:
        nonlocal current
        if local(name) in {"activity", "activity-alias", "service", "receiver", "provider"}:
            current = None

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    try:
        parser.Parse(text, True)
    except (expat.ExpatError, ValueError) as exc:
        warnings.append(f"{path}: manifest rejected: {exc}")
        return None

    flags = summary["application_flags"]
    target = _sdk(summary["target_sdk"])
    min_sdk = _sdk(summary["min_sdk"])
    pkg = summary["package"]
    if flags.get("debuggable") == "true":
        local_findings.append(make_finding(
            "MOB-DEBUGGABLE", "Debuggable application (android:debuggable=true)", "CWE-489 / MASVS-RESILIENCE-4",
            [ev(flags["debuggable_line"])],
            "On any device with USB debugging, an attacker can attach a debugger (JDWP), use run-as to read the "
            "app's private files and databases, and alter runtime behaviour.",
            "Remove android:debuggable from the manifest and let the release build type set it to false "
            "(buildTypes.release.debuggable false); verify with aapt dump badging.", asset=pkg, cvss=V_DEBUGGABLE))
    if flags.get("allowBackup") == "true" or (flags.get("allowBackup") is None and app_line):
        explicit = flags.get("allowBackup") == "true"
        local_findings.append(make_finding(
            "MOB-BACKUP", "Application data backup enabled" + ("" if explicit else " (allowBackup default)"),
            "CWE-530 / MASVS-STORAGE-2",
            [ev(flags["allowBackup_line"] if explicit else app_line)],
            "With physical access and USB debugging, 'adb backup' copies the app's private storage "
            "(shared preferences, databases) — including the credentials this app stores in plaintext.",
            "Set android:allowBackup=\"false\" or restrict content with fullBackupContent / dataExtractionRules "
            "that exclude credential stores.", asset=pkg, cvss=V_BACKUP if explicit else None,
            severity="Low", confidence="Firm" if explicit else "Review Candidate"))
    if flags.get("usesCleartextTraffic") == "true":
        local_findings.append(make_finding(
            "MOB-CLEARTEXT", "Cleartext HTTP traffic permitted (usesCleartextTraffic=true)", "CWE-319 / MASVS-NETWORK-1",
            [ev(flags["usesCleartextTraffic_line"])],
            "Traffic sent over http:// can be read and modified by an attacker on the same network.",
            "Set usesCleartextTraffic=\"false\" and define a network_security_config that only permits TLS.",
            asset=pkg, cvss=V_CLEARTEXT))
    elif (flags.get("usesCleartextTraffic") is None and not summary["network_security_config"] and target
          and target < 28 and "android.permission.INTERNET" in summary["permissions"] and app_line):
        local_findings.append(make_finding(
            "MOB-CLEARTEXT-DEFAULT", f"Cleartext HTTP allowed by default (targetSdk {target} < 28)",
            "CWE-319 / MASVS-NETWORK-1", [ev(sdk_line or app_line)],
            "Apps targeting API < 28 permit cleartext traffic unless a network security config forbids it.",
            "Raise targetSdkVersion and/or add a networkSecurityConfig with cleartextTrafficPermitted=\"false\".",
            asset=pkg, severity="Low", confidence="Review Candidate"))
    if min_sdk is not None and min_sdk < 21 and sdk_line:
        local_findings.append(make_finding(
            "MOB-MINSDK", f"Outdated minimum SDK (minSdkVersion {min_sdk})", "CWE-1104 / MASVS-CODE-3",
            [evidence(path, lines, _xml_line(text, sdk_line, "minSdkVersion"))],
            f"The app installs on Android API {min_sdk}, which no longer receives security patches and lacks "
            "platform protections (e.g. TLS 1.2 by default, scoped storage, stricter IPC defaults).",
            "Raise minSdkVersion to at least 23 (preferably a currently supported API level).",
            asset=pkg, severity="Low"))

    for component in components:
        explicit = component["exported"] == "true"
        implied = (component["exported"] is None and component["intent_filter"] and component["type"] != "provider") or \
                  (component["exported"] is None and component["type"] == "provider" and target is not None and target < 17)
        component["export_reason"] = "explicit" if explicit else "intent-filter" if implied else None
        component["protected"] = bool(component["permission"] or app_permission or
                                      (component["type"] == "provider" and
                                       component["read_permission"] and component["write_permission"]))
        summary["components"].append(component)
        if component["enabled"] == "false" or not (explicit or implied) or component["protected"]:
            continue
        if component["launcher"]:
            continue  # the launcher entry point is exported by design
        name = component["name"] or "<unnamed>"
        at = _xml_line(text, component["line"], "exported") if explicit else component["intent_filter_line"]
        if component["type"] == "provider":
            local_findings.append(make_finding(
                "MOB-EXPORTED-PROVIDER", f"Exported content provider without permission: {name}",
                "CWE-926 / MASVS-PLATFORM-1", [ev(at)],
                f"Any app on the device can query/insert/update/delete through content://{component['authorities']} "
                "without holding a permission, exposing the provider's data store.",
                "Set android:exported=\"false\", or protect it with a signature-level android:permission "
                "(or readPermission + writePermission) and validate URIs/selection arguments.",
                asset=pkg, cvss=V_PROVIDER))
        else:
            local_findings.append(make_finding(
                "MOB-EXPORTED-COMPONENT", f"Exported {component['type']} without permission: {name}",
                "CWE-926 / MASVS-PLATFORM-1", [ev(at)],
                f"Any installed app can start {name} " + ("(explicit export)" if explicit else
                "(implicitly exported through an intent-filter)") + " and reach its functionality directly, "
                "bypassing in-app navigation or checks.",
                "Set android:exported=\"false\" unless external callers are required; otherwise require a "
                "signature-level permission and validate every intent extra.",
                asset=pkg, cvss=V_COMPONENT if explicit else None, severity="Medium", max_severity="Medium",
                confidence="Firm" if explicit else "Review Candidate"))
    findings.extend(local_findings)
    return summary


def _masked_source(text: str) -> tuple[str, list[tuple[int, int, str]]]:
    """Blank comments and literals while retaining positions; return real string spans."""
    out = list(text)
    literals: list[tuple[int, int, str]] = []
    i = 0
    while i < len(text):
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            for j in range(i, end):
                out[j] = " "
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = len(text) if end < 0 else end + 2
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
        elif text[i] in "\"'":
            quote = text[i]
            triple = quote == '"' and text.startswith('"""', i)
            width = 3 if triple else 1
            end = i + width
            while end < len(text):
                if text[end] == "\\" and not triple:
                    end += 2
                elif text.startswith(quote * width, end):
                    end += width
                    break
                elif text[end] == "\n" and not triple:
                    break
                else:
                    end += 1
            end = min(end, len(text))
            if quote == '"':
                literals.append((i, end, text[i + width:end - width]))
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
        else:
            i += 1
    return "".join(out), literals


def _call_args(masked: str, start: int) -> int:
    """Return the index just past the matching ')' of a call opened at ``start``."""
    depth, i = 1, start
    while i < len(masked) and depth:
        if masked[i] == "(":
            depth += 1
        elif masked[i] == ")":
            depth -= 1
        i += 1
    return i


def _code_review(path: str, text: str, findings: list[dict], component: dict | None) -> dict:
    masked, literals = _masked_source(text)
    lines = text.splitlines()
    stats = {"debug_logs": []}

    def line_at(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    def ev(pos: int, secret: bool = False, marker: str | None = None):
        n = line_at(pos)
        if secret and n <= len(lines):
            snippet = re.sub(r'"(?:\\.|[^"\\])*"', '"[REDACTED]"', lines[n - 1].strip())
            return evidence(path, lines, n, snippet=snippet)
        return evidence(path, lines, n, marker=marker)

    def add(rule, title, cwe, spans, impact, fix, **kw):
        findings.append(make_finding(rule, title, cwe, spans, impact, fix, asset=path, **kw))

    def literal_in(a: int, b: int) -> list[str]:
        return [v for s, _, v in literals if a <= s < b]

    # --- logging -------------------------------------------------------------
    for match in re.finditer(r"\bLog\s*\.\s*([ewidv]|wtf)\s*\(", masked):
        end = _call_args(masked, match.end())
        call = text[match.start():end]
        dynamic = "+" in masked[match.end():end] or "String.format" in call
        if dynamic and SENSITIVE_WORD.search(call) and USER_INPUT.search(call) or \
                dynamic and re.search(r"(?i)credit\s*card|passw|\bpin\b|token|secret", call):
            add("MOB-LOG-SENSITIVE", "Sensitive data written to application log (logcat)", "CWE-532 / MASVS-STORAGE-2",
                [ev(match.start())],
                "The log statement concatenates user-supplied sensitive data (e.g. card number or password) into "
                "logcat, where it is readable via adb, bug reports, crash collectors and — on older Android — "
                "by other apps holding READ_LOGS.",
                "Remove the sensitive value from the message (log a redacted/hashed reference instead) and strip "
                "Log.* calls from release builds with R8/ProGuard -assumenosideeffects.", cvss=V_LOG)
        elif match.group(1) in ("d", "v"):
            stats["debug_logs"].append(match.start())

    # --- SQL injection -------------------------------------------------------
    for match in SQL_SINK.finditer(masked):
        end = _call_args(masked, match.end())
        first = masked[match.end():end]
        depth, cut = 0, len(first)
        for i, ch in enumerate(first):
            depth += ch == "("
            depth -= ch == ")"
            if ch == "," and depth == 0:
                cut = i
                break
        arg_masked = first[:cut]
        arg_text = text[match.end():match.end() + cut]
        if "+" not in arg_masked or not re.search(r"[A-Za-z_]\w*\s*(?:\.|\(|\+|$)", arg_masked.replace("+", " ")):
            continue
        tainted = USER_INPUT.search(arg_text)
        via = "a content provider URI" if re.search(r"uri\.|getLastPathSegment|getPathSegments", arg_text) else "user input"
        add("MOB-SQLI", f"SQL injection: {match.group(1)} built by string concatenation" + (f" from {via}" if tainted else ""),
            "CWE-89 / MASVS-CODE-4", [ev(match.start())],
            f"The SQL statement passed to {match.group(1)}() concatenates {via if tainted else 'a variable'}; "
            "quotes in the input change the query (e.g. ' OR '1'='1 returns every row, including stored "
            "credentials and card numbers).",
            "Use parameterised queries: rawQuery(\"... WHERE user = ?\", new String[]{input}) / "
            "SQLiteStatement.bindString, or ContentValues with insert()/query() selectionArgs.",
            cvss=V_SQLI if tainted else None, severity="Medium", max_severity="Medium",
            confidence="Firm" if tainted else "Review Candidate")

    # --- plaintext credential storage -----------------------------------------
    for match in re.finditer(r"\.put(?:String|Int|Long)\s*\(", masked):
        end = _call_args(masked, match.end())
        call = text[match.start():end]
        if "SharedPreferences" not in text and "edit()" not in text:
            continue
        if re.search(r"(?i)\"(?:pass\w*|pwd|pin|token|secret|credential\w*)\"", call) or CRED_VAR.search(masked[match.end():end]):
            if "EncryptedSharedPreferences" in text:
                continue
            add("MOB-PREFS-PLAINTEXT", "Credentials stored in plaintext SharedPreferences", "CWE-312 / MASVS-STORAGE-1",
                [ev(match.start())],
                "The value is written unencrypted to shared_prefs/*.xml in the app sandbox; it is recoverable via "
                "adb backup (allowBackup), run-as (debuggable), root or device forensics.",
                "Do not persist passwords; store a server-issued token in EncryptedSharedPreferences backed by "
                "the Android Keystore.", cvss=V_LOCAL_DATA)
            break  # one finding per file is enough evidence
    sql_cred = re.search(r"(?i)CREATE\s+TABLE[^;\"]*\b(pass\w*|pwd|pin|credit_?card)\b", text)
    if sql_cred and "SQLCipher" not in text and "net.zetetic" not in text:
        add("MOB-SQLITE-PLAINTEXT", "Credentials stored in plaintext SQLite database", "CWE-312 / MASVS-STORAGE-1",
            [ev(sql_cred.start())],
            "The schema stores credential/card columns in an unencrypted SQLite file under databases/, "
            "recoverable through backup, run-as or root access.",
            "Avoid storing secrets locally; if unavoidable, encrypt with SQLCipher using a Keystore-protected key.",
            cvss=V_LOCAL_DATA)
    for match in re.finditer(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b", masked):
        add("MOB-WORLD-MODE", "World-accessible file mode (MODE_WORLD_*)", "CWE-732 / MASVS-STORAGE-1",
            [ev(match.start())], "Every app on the device can read or overwrite the file.",
            "Use MODE_PRIVATE and share data through a permission-protected FileProvider.", cvss=V_WORLD)
    writes_creds = re.search(r"\.write\s*\([^;]*(?:pwd|passw|pin)\w*", masked, re.I)
    temp = re.search(r"File\s*\.\s*createTempFile\s*\(", masked)
    if temp and writes_creds:
        world = re.search(r"setReadable\s*\(\s*true\s*,\s*false\s*\)|setReadable\s*\(\s*true\s*\)", masked)
        add("MOB-FILE-PLAINTEXT", "Credentials written to plaintext temporary file", "CWE-312 / CWE-377 / MASVS-STORAGE-1",
            [ev(temp.start()), ev(writes_creds.start())] + ([ev(world.start())] if world else []),
            "username:password is written unencrypted to a temp file in the app data directory and is not "
            "deleted; it persists across sessions and is recoverable via backup or root.",
            "Never write credentials to files; if temporary data is needed, keep it in memory or encrypt it "
            "(Jetpack Security EncryptedFile) and delete it immediately.", cvss=V_LOCAL_DATA)
    external = re.search(r"getExternalStorage(?:Public)?Directory\s*\(|getExternalFilesDir\s*\(", masked)
    if external and (writes_creds or SENSITIVE_WORD.search(text[external.start():external.start() + 600])):
        add("MOB-EXTERNAL-STORAGE", "Sensitive data written to external storage", "CWE-922 / MASVS-STORAGE-1",
            [ev(external.start())] + ([ev(writes_creds.start())] if writes_creds else []),
            "Files on shared external storage are readable by any app holding READ_EXTERNAL_STORAGE (and by "
            "anyone with USB access); the hidden-file name gives no protection.",
            "Store sensitive data only in internal storage (Context.getFilesDir) and encrypt it.", cvss=V_EXTERNAL)

    # --- WebView ---------------------------------------------------------------
    js = re.search(r"\bsetJavaScriptEnabled\s*\(\s*true\s*\)", masked)
    load = None
    for m in re.finditer(r"\bloadUrl\s*\(", masked):
        end = _call_args(masked, m.end())
        if USER_INPUT.search(text[m.end():end]) or re.search(r"\b\w*(?:url|uri)\w*\b", masked[m.end():end], re.I):
            load = m
            break
    bridge = re.search(r"\baddJavascriptInterface\s*\(", masked)
    file_access = re.search(r"setAllow(?:File|UniversalAccessFromFile|FileAccessFromFile)\w*\s*\(\s*true\s*\)", masked)
    if js and load:
        add("MOB-WEBVIEW-UNTRUSTED", "WebView loads user-controlled URL with JavaScript enabled", "CWE-749 / CWE-79 / MASVS-PLATFORM-2",
            [ev(js.start()), ev(load.start())] + ([ev(file_access.start())] if file_access else []),
            "Arbitrary URLs (including javascript: and file:// schemes) are loaded with JavaScript on, allowing "
            "script execution in the WebView and — when file access is allowed — reading local app files.",
            "Validate the URL against an allow-list of https origins, block javascript:/file: schemes, and keep "
            "setJavaScriptEnabled(false) and setAllowFileAccess(false) unless strictly required.",
            cvss=V_WEBVIEW, confidence="Firm" if USER_INPUT.search(text[load.end():_call_args(masked, load.end())]) else "Review Candidate")
    elif js:
        add("MOB-WEBVIEW-JS", "WebView JavaScript enabled", "CWE-749 / MASVS-PLATFORM-2", [ev(js.start())],
            "JavaScript increases the WebView attack surface if any untrusted content is loaded.",
            "Disable JavaScript unless required and restrict loaded content to trusted https origins.",
            severity="Low", confidence="Review Candidate")
    if bridge:
        add("MOB-WEBVIEW-BRIDGE", "WebView JavaScript bridge (addJavascriptInterface)", "CWE-749 / MASVS-PLATFORM-2",
            [ev(bridge.start())],
            "Pages loaded in the WebView can call the exposed Java methods; with untrusted content this becomes "
            "a native-code entry point.",
            "Expose bridges only to pages from a fixed trusted origin and annotate only required methods with "
            "@JavascriptInterface.", severity="Medium", max_severity="Medium", confidence="Review Candidate")
    if file_access and not (js and load):
        add("MOB-WEBVIEW-FILE", "WebView file access enabled", "CWE-200 / MASVS-PLATFORM-2", [ev(file_access.start())],
            "file:// URLs loaded in the WebView may read local app files.",
            "Call setAllowFileAccess(false) and setAllowFileAccessFromFileURLs(false).",
            severity="Low", confidence="Review Candidate")

    # --- hardcoded secrets -------------------------------------------------------
    secret_spans = []
    for match in re.finditer(r'\b(?:equals|equalsIgnoreCase|contentEquals)\s*\(\s*"', text):
        if masked[match.start():match.start() + 6].strip() == "":
            continue
        literal = next((v for a, _, v in literals if match.start() < a < match.start() + 40), "")
        if len(literal) >= 6 and re.search(r"(?i)key|secret|pass|token|cred|admin|pin", literal):
            secret_spans.append(("compare", match.start()))
    for match in _ASSIGNMENT.finditer(masked):
        value = next((v for a, _, v in literals if a >= match.end() and text[match.end():a].strip(" \t") == ""), None)
        if value and len(value) >= 6 and _SECRET_NAME.search(match.group(1)) and not value.startswith("@") \
                and not re.fullmatch(r"[A-Z_]+|\w+\.\w+", value):
            secret_spans.append(("assign", match.start()))
    for a, _, value in literals:
        if _CREDENTIAL.search(value) or SECRET_LITERAL.search(value):
            secret_spans.append(("literal", a))
    if secret_spans:
        kinds = {k for k, _ in secret_spans}
        compare_only = kinds == {"compare"}
        add("MOB-HARDCODED-SECRET",
            "Hardcoded secret used for client-side authorization" if compare_only else "Hardcoded credentials / API keys in app code",
            "CWE-798 / MASVS-STORAGE-1", [ev(pos, secret=True) for _, pos in secret_spans[:3]],
            ("The access check compares input against a constant compiled into the APK; decompiling the app "
             "(jadx) reveals it, so the check provides no protection." if compare_only else
             "Credentials/API keys embedded in the APK are recoverable by anyone who decompiles it and must be "
             "considered compromised.") + " Values are redacted in this report.",
            "Remove the secret from the client, rotate it, and move the check or the API call behind an "
            "authenticated server endpoint (per-user tokens, never shared static keys).", cvss=V_SECRET)

    # --- weak crypto --------------------------------------------------------------
    for match in _CRYPTO_CALL.finditer(masked):
        value = next((v for a, _, v in literals if a >= match.end() and text[match.end():a].strip(" \t") == ""), None)
        if not value:
            continue
        algorithm = value.upper()
        if match.group(1) == "MessageDigest":
            if algorithm in {"MD5", "SHA-1", "SHA1", "MD4", "MD2"}:
                add("MOB-WEAK-HASH", f"Weak hash algorithm ({value})", "CWE-328 / MASVS-CRYPTO-1", [ev(match.start())],
                    f"{value} is collision-prone and too fast for password storage.",
                    "Use SHA-256+ for integrity and PBKDF2/scrypt/Argon2 for passwords.",
                    severity="Low", confidence="Review Candidate")
            continue
        base = algorithm.split("/", 1)[0]
        if base in {"DES", "DESEDE", "RC4", "RC2", "ARCFOUR", "BLOWFISH"} or "/ECB/" in algorithm or algorithm == "AES":
            reason = "ECB mode (AES defaults to AES/ECB/PKCS5Padding)" if algorithm == "AES" or "/ECB/" in algorithm else f"broken cipher {base}"
            add("MOB-WEAK-CIPHER", f"Weak encryption: {value} - {reason}", "CWE-327 / MASVS-CRYPTO-1", [ev(match.start())],
                "The chosen cipher/mode leaks plaintext patterns or is breakable, so protected data cannot be "
                "considered confidential.",
                "Use AES/GCM/NoPadding with a random 12-byte IV and a key held in the Android Keystore.",
                cvss=vector(av="L", pr="L", c="H"))

    # --- TLS validation ------------------------------------------------------------
    for pattern, label in TRUST_ALL:
        m = pattern.search(text)
        if m and masked[m.start():m.start() + 4].strip():
            add("MOB-TLS-BYPASS", f"TLS validation disabled: {label}", "CWE-295 / MASVS-NETWORK-1", [ev(m.start())],
                "An on-path attacker can present any certificate and read/modify the app's HTTPS traffic.",
                "Remove the custom TrustManager/HostnameVerifier/onReceivedSslError override and rely on the "
                "platform defaults (optionally add certificate pinning via network_security_config).", cvss=V_TLS)

    # --- cleartext endpoints ----------------------------------------------------------
    for a, _, value in literals:
        if value.startswith("http://") and not BENIGN_HTTP.match(value):
            n = line_at(a)
            if HTTP_SINK.search(lines[n - 1] if n <= len(lines) else ""):
                add("MOB-HTTP-URL", f"Cleartext HTTP endpoint: {value[:80]}", "CWE-319 / MASVS-NETWORK-1", [ev(a)],
                    "Requests to this endpoint travel unencrypted and can be intercepted or modified.",
                    "Use https:// and disallow cleartext in network_security_config.",
                    severity="Low", confidence="Review Candidate")

    # --- trusting intent extras in exported components -----------------------------------
    if component and component.get("export_reason"):
        m = re.search(r"get(?:Boolean|String|Int)Extra\s*\(", masked)
        if m and re.search(r"\bif\s*\(\s*!?\s*\w+\s*\)", masked[m.end():m.end() + 400]):
            add("MOB-INTENT-AUTHZ", f"Authorization decision taken from an Intent extra in exported {component['type']}",
                "CWE-639 / CWE-926 / MASVS-PLATFORM-1", [ev(m.start())],
                "The exported component decides whether to reveal protected content from an extra that any "
                "calling app controls (am start ... --ez <key> false).",
                "Do not trust caller-supplied extras for authorization; verify the user (PIN/session) inside the "
                "component and set android:exported=\"false\".",
                severity="Medium", max_severity="Medium", confidence="Review Candidate")
    return stats


# ------------------------------------------------------------------ compiled APK (Dalvik listing)
_DEX_SENSITIVE = re.compile(r"(?i)credit\s*card|\bcard\b|passw|\bpin\b|token|secret|\bssn\b|cvv|api.?key|otp")
_DEX_INPUT = re.compile(r"->(?:getText|get\w*Extra|getData|getQueryParameter|getLastPathSegment|getPathSegments|readLine)\(")
_DEX_CRED_KEY = re.compile(r'(?i)^(?:pass\w*|pwd|pin|token|secret|credential\w*|api_?key|session\w*)$')
_UI_TEXT = re.compile(r"(?i)\b(?:granted|denied|error|please|success|invalid|enter|welcome|saved|failed)\b|[!:.]\s*$|\s{1}\S+\s+\S+\s+\S+")


def _dex_methods(text: str):
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith(".method "):
            start = i
        elif line.startswith(".end method") and start is not None:
            yield lines[start][8:], start, i
            start = None


def _dex_review(path: str, text: str, findings: list[dict], component: dict | None, fname: str) -> dict:
    """Deterministic rules over a per-class Dalvik listing produced by apk_static."""
    lines = text.splitlines()
    stats = {"debug_logs": []}

    def ev(i: int, secret: bool = False):
        if secret:
            snippet = re.sub(r'"(?:\\.|[^"\\])*"', '"[REDACTED]"', lines[i].strip())
            return evidence(path, lines, i + 1, snippet=snippet)
        return evidence(path, lines, i + 1)

    def add(rule, title, cwe, spans, impact, fix, **kw):
        findings.append(make_finding(rule, title, cwe, spans, impact, fix, asset=path, **kw))

    impl = set(re.findall(r"^\.implements (\S+)", text, re.M))
    seen: set[str] = set()
    secret_spans: list[int] = []
    web = {"js": None, "load": None, "tainted": False, "bridge": None, "file": None}
    for header, a, b in _dex_methods(text):
        body = lines[a + 1:b]
        joined = "\n".join(body)
        idx = lambda pattern: next((a + 1 + k for k, l in enumerate(body) if re.search(pattern, l)), None)  # noqa: E731
        strings = [(a + 1 + k, m.group(1)) for k, l in enumerate(body)
                   for m in [re.search(r'const-string v\d+, "((?:\\.|[^"\\])*)"', l)] if m]
        has_input = bool(_DEX_INPUT.search(joined))
        concat = "Ljava/lang/StringBuilder;->append" in joined or "Ljava/lang/String;->concat" in joined

        # logging
        for k, l in enumerate(body):
            m = re.search(r"Landroid/util/Log;->([ewidv]|wtf)\(", l)
            if not m:
                continue
            if concat and (any(_DEX_SENSITIVE.search(s) for _, s in strings) and has_input):
                if "MOB-LOG-SENSITIVE" not in seen:
                    seen.add("MOB-LOG-SENSITIVE")
                    add("MOB-LOG-SENSITIVE", "Sensitive data written to application log (logcat)", "CWE-532 / MASVS-STORAGE-2",
                        [ev(a + 1 + k)],
                        f"{header.split('(')[0]}() concatenates user input labelled as sensitive (e.g. card number / "
                        "password) into a Log call; logcat is readable via adb, bug reports and crash collectors.",
                        "Remove the sensitive value from the message and strip Log.* calls from release builds with "
                        "R8 -assumenosideeffects.", cvss=V_LOG)
            elif m.group(1) in ("d", "v"):
                stats["debug_logs"].append(a + 1 + k)

        # SQL injection
        sink = None
        for k, l in enumerate(body):
            if re.search(r"Landroid/database/sqlite/SQLiteDatabase;->(rawQuery|execSQL)\(", l):
                prev = [p for p in body[max(0, k - 4):k] if not p.strip().startswith(".line")]
                if any("StringBuilder;->toString" in p or "String;->concat" in p or "String;->format" in p for p in prev):
                    sink = a + 1 + k
                    break
        if sink is not None and "MOB-SQLI" not in seen:
            seen.add("MOB-SQLI")
            add("MOB-SQLI", "SQL injection: query built by string concatenation" + (" from user input" if has_input else ""),
                "CWE-89 / MASVS-CODE-4", [ev(sink)],
                f"{header.split('(')[0]}() assembles SQL with StringBuilder and passes it to "
                f"{re.search(r'->(\w+)', lines[sink]).group(1)}(); quotes in the input change the query "
                "(e.g. ' OR '1'='1 returns every row).",
                "Use parameterised queries (rawQuery(\"... WHERE user = ?\", args) / SQLiteStatement.bind*).",
                cvss=V_SQLI if has_input else None, severity="Medium", max_severity="Medium",
                confidence="Firm" if has_input else "Review Candidate")

        # plaintext SharedPreferences
        for k, l in enumerate(body):
            if "SharedPreferences$Editor;->putString" in l and "MOB-PREFS-PLAINTEXT" not in seen:
                key = next((s for n, s in reversed(strings) if n < a + 1 + k), "")
                if _DEX_CRED_KEY.match(key) and "EncryptedSharedPreferences" not in text:
                    seen.add("MOB-PREFS-PLAINTEXT")
                    add("MOB-PREFS-PLAINTEXT", "Credentials stored in plaintext SharedPreferences", "CWE-312 / MASVS-STORAGE-1",
                        [ev(a + 1 + k)],
                        f"The value stored under key \"{key}\" is written unencrypted to shared_prefs/*.xml; it is "
                        "recoverable via adb backup (allowBackup), run-as (debuggable), root or forensics.",
                        "Do not persist passwords; keep a server-issued token in EncryptedSharedPreferences "
                        "(Android Keystore).", cvss=V_LOCAL_DATA)

        # SQLite plaintext credentials
        for n, s in strings:
            if re.search(r"(?i)CREATE\s+TABLE[^;]*\b(pass\w*|pwd|pin|credit_?card)\b", s) and "MOB-SQLITE-PLAINTEXT" not in seen:
                seen.add("MOB-SQLITE-PLAINTEXT")
                add("MOB-SQLITE-PLAINTEXT", "Credentials stored in plaintext SQLite database", "CWE-312 / MASVS-STORAGE-1",
                    [ev(n)], "The schema stores credential/card columns in an unencrypted SQLite file under databases/.",
                    "Avoid storing secrets locally; if unavoidable use SQLCipher with a Keystore-protected key.",
                    cvss=V_LOCAL_DATA)

        # world-readable modes
        for k, l in enumerate(body):
            m = re.search(r"\{([^}]*)\}, \S+->(getSharedPreferences|openFileOutput|openOrCreateDatabase|getDir)\(", l)
            if m:
                regs = [r.strip() for r in m.group(1).split(",")]
                mode = next((int(r.split("=")[1]) for r in regs[2:3] if "=" in r), None)
                if mode in (1, 2, 3) and "MOB-WORLD-MODE" not in seen:
                    seen.add("MOB-WORLD-MODE")
                    add("MOB-WORLD-MODE", f"World-accessible file mode in {m.group(2)}()", "CWE-732 / MASVS-STORAGE-1",
                        [ev(a + 1 + k)], "MODE_WORLD_READABLE/WRITEABLE lets every app on the device read or overwrite the file.",
                        "Use MODE_PRIVATE and share data through a permission-protected FileProvider.", cvss=V_WORLD)

        # temp files / external storage
        temp = idx(r"Ljava/io/File;->createTempFile\(")
        writes = idx(r"Ljava/io/(?:FileWriter|FileOutputStream|BufferedWriter|OutputStreamWriter);->(?:write|<init>)\(")
        ext = idx(r"->getExternalStorage(?:Public)?Directory\(|->getExternalFilesDir\(")
        cred_ctx = any(re.search(r"(?i)pass|pwd|pin|:", s) for _, s in strings) or has_input
        if temp is not None and writes is not None and cred_ctx and "MOB-FILE-PLAINTEXT" not in seen:
            seen.add("MOB-FILE-PLAINTEXT")
            add("MOB-FILE-PLAINTEXT", "Credentials written to plaintext temporary file", "CWE-312 / CWE-377 / MASVS-STORAGE-1",
                [ev(temp), ev(writes)], "User-entered data is written unencrypted to a temp file that persists in the app directory.",
                "Never write credentials to files; keep them in memory or use Jetpack Security EncryptedFile.",
                cvss=V_LOCAL_DATA, confidence="Firm" if has_input else "Review Candidate")
        if ext is not None and writes is not None and cred_ctx and "MOB-EXTERNAL-STORAGE" not in seen:
            seen.add("MOB-EXTERNAL-STORAGE")
            add("MOB-EXTERNAL-STORAGE", "Sensitive data written to external storage", "CWE-922 / MASVS-STORAGE-1",
                [ev(ext), ev(writes)],
                "Files on shared external storage are readable by any app holding READ_EXTERNAL_STORAGE and over USB.",
                "Store sensitive data only in internal storage (Context.getFilesDir) and encrypt it.", cvss=V_EXTERNAL)

        # weak crypto
        for k, l in enumerate(body):
            m = re.search(r"Ljavax/crypto/Cipher;->getInstance\(|Ljava/security/MessageDigest;->getInstance\(", l)
            if not m:
                continue
            raw_alg = next((s for n, s in reversed(strings) if n < a + 1 + k), "")
            alg = raw_alg.upper()
            if "MessageDigest" in l and alg in {"MD5", "SHA-1", "SHA1", "MD4", "MD2"} and "MOB-WEAK-HASH" not in seen:
                seen.add("MOB-WEAK-HASH")
                add("MOB-WEAK-HASH", f"Weak hash algorithm ({alg})", "CWE-328 / MASVS-CRYPTO-1", [ev(a + 1 + k)],
                    f"{alg} is collision-prone and too fast for password storage.",
                    "Use SHA-256+ for integrity and PBKDF2/scrypt/Argon2 for passwords.",
                    severity="Low", confidence="Review Candidate")
            elif "Cipher" in l and alg and "MOB-WEAK-CIPHER" not in seen:
                base = alg.split("/", 1)[0]
                if base in {"DES", "DESEDE", "RC4", "RC2", "ARCFOUR", "BLOWFISH"} or "/ECB/" in alg or alg == "AES":
                    seen.add("MOB-WEAK-CIPHER")
                    reason = "ECB mode (AES defaults to AES/ECB/PKCS5Padding)" if alg == "AES" or "/ECB/" in alg else f"broken cipher {base}"
                    add("MOB-WEAK-CIPHER", f"Weak encryption: {raw_alg} - {reason}", "CWE-327 / MASVS-CRYPTO-1", [ev(a + 1 + k)],
                        "The chosen cipher/mode leaks plaintext patterns or is breakable.",
                        "Use AES/GCM/NoPadding with a random 12-byte IV and a key held in the Android Keystore.",
                        cvss=vector(av="L", pr="L", c="H"))

        # WebView (decided per class after all methods are seen)
        for k, l in enumerate(body):
            n = a + 1 + k
            if "setJavaScriptEnabled(Z)" in l and "=1" in l and web["js"] is None:
                web["js"] = n
            if "Landroid/webkit/WebView;->loadUrl(" in l and web["load"] is None:
                web["load"] = n
                web["tainted"] = has_input
            if "->addJavascriptInterface(" in l and web["bridge"] is None:
                web["bridge"] = n
            if re.search(r"setAllow(?:File|UniversalAccessFromFile|FileAccessFromFile)\w*\(Z\)", l) and "=1" in l and web["file"] is None:
                web["file"] = n

        # TLS validation
        name = header.split("(")[0]
        code_lines = [l.strip() for l in body if not l.strip().startswith(".line")]
        if name == "checkServerTrusted" and "Ljavax/net/ssl/X509TrustManager;" in impl and code_lines == ["return-void"]:
            add("MOB-TLS-BYPASS", "TLS validation disabled: TrustManager accepts every certificate", "CWE-295 / MASVS-NETWORK-1",
                [evidence(path, lines, a + 1)], "checkServerTrusted() is empty, so any certificate is accepted (MITM).",
                "Remove the custom TrustManager and rely on platform validation (optionally pin via network_security_config).",
                cvss=V_TLS)
        if name == "verify" and "Ljavax/net/ssl/HostnameVerifier;" in impl and len(code_lines) <= 2 and \
                any(re.match(r"const/4 v\d+, 1$", c) for c in code_lines):
            add("MOB-TLS-BYPASS", "TLS validation disabled: HostnameVerifier always returns true", "CWE-295 / MASVS-NETWORK-1",
                [evidence(path, lines, a + 1)], "Any hostname is accepted for any certificate (MITM).",
                "Remove the custom HostnameVerifier.", cvss=V_TLS)
        if name == "onReceivedSslError" and "Landroid/webkit/SslErrorHandler;->proceed" in joined:
            add("MOB-TLS-BYPASS", "TLS validation disabled: WebView ignores TLS errors", "CWE-295 / MASVS-NETWORK-1",
                [ev(idx(r"SslErrorHandler;->proceed"))], "The WebView continues on certificate errors (MITM).",
                "Call handler.cancel() and fix the server certificate instead.", cvss=V_TLS)

        # hardcoded secrets: literal compared with user input, or credential-shaped literals
        for k, l in enumerate(body):
            if re.search(r"Ljava/lang/String;->(?:equals|equalsIgnoreCase|contentEquals)\(", l) and has_input:
                lit = next(((n, s) for n, s in reversed(strings) if n < a + 1 + k), None)
                if lit and len(lit[1]) >= 6 and not _UI_TEXT.search(lit[1]):
                    secret_spans.append(lit[0])
        for n, s in strings:
            if _CREDENTIAL.search(s) or SECRET_LITERAL.search(s):
                secret_spans.append(n)

        # cleartext endpoints
        for n, s in strings:
            if s.startswith("http://") and not BENIGN_HTTP.match(s) and "MOB-HTTP-URL" not in seen:
                seen.add("MOB-HTTP-URL")
                add("MOB-HTTP-URL", f"Cleartext HTTP endpoint: {s[:80]}", "CWE-319 / MASVS-NETWORK-1", [ev(n)],
                    "Requests to this endpoint travel unencrypted and can be intercepted or modified.",
                    "Use https:// and disallow cleartext in network_security_config.",
                    severity="Low", confidence="Review Candidate")

    js, load, bridge, file_acc = web["js"], web["load"], web["bridge"], web["file"]
    if js is not None and load is not None and web["tainted"]:
        add("MOB-WEBVIEW-UNTRUSTED", "WebView loads user-controlled URL with JavaScript enabled",
            "CWE-749 / CWE-79 / MASVS-PLATFORM-2", [ev(js), ev(load)] + ([ev(file_acc)] if file_acc else []),
            "A URL taken from user input/intent is loaded with JavaScript on (javascript:/file:// schemes included), "
            "allowing script execution inside the WebView.",
            "Allow-list https origins, block javascript:/file: schemes, keep JavaScript and file access off.",
            cvss=V_WEBVIEW)
    elif js is not None:
        add("MOB-WEBVIEW-JS", "WebView JavaScript enabled", "CWE-749 / MASVS-PLATFORM-2", [ev(js)],
            "JavaScript increases the WebView attack surface if any untrusted content is loaded.",
            "Disable JavaScript unless required and restrict content to trusted https origins.",
            severity="Low", confidence="Review Candidate")
    if bridge is not None:
        add("MOB-WEBVIEW-BRIDGE", "WebView JavaScript bridge (addJavascriptInterface)", "CWE-749 / MASVS-PLATFORM-2",
            [ev(bridge)], "Pages in the WebView can call the exposed Java methods.",
            "Expose bridges only to a fixed trusted origin and annotate only required methods.",
            severity="Medium", max_severity="Medium", confidence="Review Candidate")
    if file_acc is not None and not (js is not None and load is not None and web["tainted"]):
        add("MOB-WEBVIEW-FILE", "WebView file access enabled", "CWE-200 / MASVS-PLATFORM-2", [ev(file_acc)],
            "file:// URLs loaded in the WebView may read local app files.",
            "Call setAllowFileAccess(false) and setAllowFileAccessFromFileURLs(false).",
            severity="Low", confidence="Review Candidate")

    # static final String constants that look like credentials
    for k, l in enumerate(lines):
        m = re.match(r'\.field static \S+->(\w+):Ljava/lang/String; = "(.*)"$', l)
        if m and len(m.group(2)) >= 6 and (_SECRET_NAME.search(m.group(1)) or _CREDENTIAL.search(m.group(2))):
            secret_spans.append(k)
    if secret_spans:
        add("MOB-HARDCODED-SECRET", "Hardcoded secret compiled into the APK", "CWE-798 / MASVS-STORAGE-1",
            [ev(n, secret=True) for n in sorted(set(secret_spans))[:3]],
            "A secret/credential is embedded in the DEX string table; anyone can extract it with standard tooling "
            "(jadx, strings), so any check or API key based on it provides no protection. Values are redacted.",
            "Remove the secret from the client, rotate it, and move the check/API call behind an authenticated "
            "server endpoint.", cvss=V_SECRET)

    if component and component.get("export_reason"):
        ex = next((k for k, l in enumerate(lines) if re.search(r"Landroid/content/Intent;->get(?:Boolean|String|Int)Extra\(", l)), None)
        if ex is not None:
            add("MOB-INTENT-AUTHZ", f"Exported {component['type']} reads caller-controlled Intent extras",
                "CWE-639 / CWE-926 / MASVS-PLATFORM-1", [ev(ex)],
                "Any app can start this exported component and choose the extra values it acts on.",
                "Validate the caller / user inside the component and set android:exported=\"false\".",
                severity="Medium", max_severity="Medium", confidence="Review Candidate")
    return stats


def analyze_mobile(files: dict[str, str], filename: str = "artifact") -> dict:
    """Review supplied source text without filesystem, network, or application execution."""
    findings: list[dict] = []
    warnings: list[str] = []
    facts: dict = {"filename": filename, "file_count": len(files), "manifest": None,
                   "code_files": [], "skipped_library_files": 0, "skipped_generated_files": 0,
                   "native_libraries": []}
    manifests = [(p, t) for p, t in sorted(files.items()) if p.replace("\\", "/").rsplit("/", 1)[-1].lower() == "androidmanifest.xml"]
    for path, text in manifests:
        scratch: list[dict] = []
        summary = _manifest(path, text, scratch, warnings)
        if summary is None:
            continue
        if facts["manifest"] is None:
            summary["file"] = path
            facts["manifest"] = summary
        else:
            warnings.append(f"{path}: additional manifest reviewed; summary reflects first valid manifest")
        findings.extend(scratch)
    components = {}
    if facts["manifest"]:
        for c in facts["manifest"]["components"]:
            if c.get("name"):
                components[c["name"].rsplit(".", 1)[-1]] = c
    debug_logs = []
    for path, text in sorted(files.items()):
        normalized = path.replace("\\", "/")
        if normalized.lower().endswith(".smali") and normalized.startswith("dex/"):
            facts["code_files"].append(path)
            for lib in re.findall(r'const-string v\d+, "([\w-]+)"\n\s+invoke-static \{[^}]*\}, Ljava/lang/System;->loadLibrary', text):
                facts["native_libraries"].append(f"lib{lib}.so")
            stem = normalized.rsplit("/", 1)[-1][:-6]
            stats = _dex_review(path, text, findings, components.get(stem), filename)
            debug_logs.extend((path, text, None, n) for n in stats["debug_logs"])
            continue
        if not normalized.lower().endswith((".java", ".kt")):
            continue
        if LIBRARY_PATH.search(normalized):
            facts["skipped_library_files"] += 1
            continue
        if GENERATED_FILE.search(normalized):
            facts["skipped_generated_files"] += 1
            continue
        if re.search(r"(?i)(?:^|/)(?:test|tests|androidtest)/", normalized) or re.search(r"(?i)(?:Test|Tests)\.(?:java|kt)$", normalized):
            continue
        facts["code_files"].append(path)
        for quoted, ident in re.findall(r'System\s*\.\s*loadLibrary\s*\(\s*(?:"([\w-]+)"|([A-Za-z_]\w*))', text):
            if ident:
                const = re.search(r"\b" + re.escape(ident) + r'\s*=\s*"([\w-]+)"', text)
                quoted = const.group(1) if const else ident
            facts["native_libraries"].append(f"lib{quoted}.so")
        stem = normalized.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        stats = _code_review(path, text, findings, components.get(stem))
        debug_logs.extend((path, text, pos, None) for pos in stats["debug_logs"])
    if debug_logs:
        spans = []
        for path, text, pos, line_index in debug_logs[:3]:
            n = line_index + 1 if line_index is not None else text.count("\n", 0, pos) + 1
            spans.append(evidence(path, text.splitlines(), n))
        findings.append(make_finding(
            "MOB-LOG-DEBUG", f"Debug logging left in release code ({len(debug_logs)} Log.d/Log.v calls)",
            "CWE-532 / MASVS-STORAGE-2", spans,
            "Debug log statements ship in the build and can disclose internal state (exception messages, "
            "paths) through logcat.",
            "Strip Log.d/Log.v in release builds (R8 -assumenosideeffects or Timber with a release tree).",
            severity="Low", confidence="Review Candidate", asset=filename))
    if facts["native_libraries"]:
        warnings.append("Native libraries referenced (" + ", ".join(sorted(set(facts["native_libraries"]))) +
                        "): native code is not reviewed by this passive source analysis")
    if facts["skipped_library_files"]:
        warnings.append(f"Skipped {facts['skipped_library_files']} third-party/framework source files "
                        "(android.support, androidx, com.google, ...)")
    if facts["manifest"] is None:
        warnings.append("No valid AndroidManifest.xml supplied; manifest analysis unavailable")
    if len(facts["code_files"]) > 300:
        facts["code_files"] = facts["code_files"][:300] + [f"... {len(facts['code_files']) - 300} more"]
    return {"facts": facts, "findings": sort_findings(findings), "warnings": warnings}


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert AndroidManifest.xml or jadx Java file to line-cited context.")
    ap.add_argument("source_file", help="Path to AndroidManifest.xml or .java file")
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--end", type=int, default=250)
    ap.add_argument("--out", help="Output text file path")
    args = ap.parse_args()

    ctx = format_mobile_context(Path(args.source_file), start_line=args.start, end_line=args.end)
    if args.out:
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(ctx, encoding="utf-8")
        print(f"OK wrote {op}")
    else:
        print(ctx)
    return 0


if __name__ == "__main__":
    sys.exit(main())
