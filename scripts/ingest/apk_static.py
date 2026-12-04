#!/usr/bin/env python3
"""Passive, dependency-free APK reader.

Turns an APK (bytes) into a set of *text* files the mobile engine can review
with exact line citations — without executing, installing or decompiling with
external tools:

* ``AndroidManifest.xml``  - binary AXML decoded back to XML (one element per line)
* ``dex/<class path>.smali`` - per-class Dalvik listing of the instructions that
  matter for review (const-string, literals, invokes, field access, returns),
  annotated with ``.line`` numbers recovered from DEX debug info.

Third-party/framework classes (androidx, android.support, kotlin, okhttp ...)
are skipped so the listing reflects the application under test.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
from xml.sax.saxutils import quoteattr

MAX_APK_BYTES = 40 * 1024 * 1024
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_LISTING_CHARS = 1_800_000

LIBRARY_CLASS = re.compile(
    r"^L(?:android/|androidx/|com/google/|kotlin/|kotlinx/|okhttp3/|okio/|retrofit2/|com/squareup/|"
    r"org/apache/|io/reactivex/|com/facebook/|org/jetbrains/|org/intellij/|com/fasterxml/|dagger/|"
    r"butterknife/|com/bumptech/|javax/|java/|org/json/|org/xmlpull/|com/airbnb/|io/flutter/|"
    r"com/crashlytics/|timber/|_COROUTINE/)")
GENERATED_CLASS = re.compile(r"/(?:R|R\$\w+|BuildConfig|Manifest|Manifest\$\w+)$")

# --------------------------------------------------------------------------- AXML
_ANDROID_NS = "http://schemas.android.com/apk/res/android"
_ATTR_BY_ID = {
    0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x0101000F: "debuggable", 0x01010010: "exported",
    0x01010018: "authorities", 0x0101001B: "grantUriPermissions", 0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion", 0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon", 0x01010009: "enabled",
    0x0101000D: "protectionLevel", 0x01010024: "host", 0x01010027: "scheme", 0x0101002A: "path",
    0x0101002B: "pathPrefix", 0x0101002C: "pathPattern", 0x01010028: "mimeType", 0x01010025: "port",
}


def _string_pool(buf: bytes, off: int) -> list[str]:
    _t, hsize, _size, count, _styles, flags, strings_start, _ = struct.unpack_from("<HHIIIIII", buf, off)
    utf8 = bool(flags & 0x100)
    base = off + strings_start
    out = []
    for i in range(count):
        p = base + struct.unpack_from("<I", buf, off + hsize + i * 4)[0]
        try:
            if utf8:
                n = buf[p]
                p += 2 if n & 0x80 else 1
                n = buf[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | buf[p + 1]
                    p += 2
                else:
                    p += 1
                out.append(buf[p:p + n].decode("utf-8", errors="replace"))
            else:
                n = struct.unpack_from("<H", buf, p)[0]
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                    p += 2
                out.append(buf[p:p + n * 2].decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _typed(dtype: int, data: int, strings: list[str]) -> str:
    if dtype == 0x03:
        return strings[data] if data < len(strings) else ""
    if dtype == 0x12:
        return "true" if data else "false"
    if dtype == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", data))[0])
    if dtype == 0x11:
        return f"0x{data:08x}"
    if dtype == 0x01:
        return f"@0x{data:08x}"
    if dtype == 0x02:
        return f"?0x{data:08x}"
    if dtype == 0x04:
        return repr(struct.unpack("<f", struct.pack("<I", data))[0])
    return f"0x{data:x}"


def decode_axml(buf: bytes) -> str:
    """Decode a compiled (binary) Android XML document into readable XML text."""
    if len(buf) < 8 or struct.unpack_from("<H", buf, 0)[0] != 0x0003:
        raise ValueError("Not a binary Android XML document")
    strings: list[str] = []
    res_ids: list[int] = []
    ns_prefix: dict[str, str] = {}
    pending_ns: list[tuple[str, str]] = []
    lines: list[str] = []
    depth = 0
    pos = struct.unpack_from("<H", buf, 2)[0]
    while pos + 8 <= len(buf):
        ctype, hsize, csize = struct.unpack_from("<HHI", buf, pos)
        if csize < 8 or pos + csize > len(buf):
            break
        if ctype == 0x0001:
            strings = _string_pool(buf, pos)
        elif ctype == 0x0180:
            res_ids = list(struct.unpack_from(f"<{(csize - hsize) // 4}I", buf, pos + hsize))
        elif ctype == 0x0100:
            prefix, uri = struct.unpack_from("<II", buf, pos + 16)
            p = strings[prefix] if prefix < len(strings) else "ns"
            u = strings[uri] if uri < len(strings) else ""
            ns_prefix[u] = p
            pending_ns.append((p, u))
        elif ctype == 0x0102:
            ns, name, a_start, a_size, a_count = struct.unpack_from("<IIHHH", buf, pos + 16)
            tag = strings[name] if name < len(strings) else "?"
            parts = [f"xmlns:{p}={quoteattr(u)}" for p, u in pending_ns]
            pending_ns.clear()
            a_base = pos + 16 + a_start
            for i in range(a_count):
                a_ns, a_name, a_raw, _sz, _r, dtype, data = struct.unpack_from("<IIIHBBI", buf, a_base + i * a_size)
                key = strings[a_name] if a_name < len(strings) else ""
                if (not key or not re.fullmatch(r"[\w.:-]+", key)) and a_name < len(res_ids):
                    key = _ATTR_BY_ID.get(res_ids[a_name], f"attr_{res_ids[a_name]:08x}")
                uri = strings[a_ns] if a_ns != 0xFFFFFFFF and a_ns < len(strings) else ""
                if uri:
                    key = f"{ns_prefix.get(uri, 'android')}:{key}"
                value = strings[a_raw] if a_raw != 0xFFFFFFFF and a_raw < len(strings) else _typed(dtype, data, strings)
                parts.append(f"{key}={quoteattr(value)}")
            lines.append("    " * depth + f"<{tag}" + ("" if not parts else " " + " ".join(parts)) + ">")
            depth += 1
        elif ctype == 0x0103:
            _ns, name = struct.unpack_from("<II", buf, pos + 16)
            depth = max(0, depth - 1)
            tag = strings[name] if name < len(strings) else "?"
            if lines and lines[-1].lstrip().startswith(f"<{tag}") and lines[-1].endswith(">") and not lines[-1].endswith("/>"):
                lines[-1] = lines[-1][:-1] + " />"
            else:
                lines.append("    " * depth + f"</{tag}>")
        pos += csize
    return '<?xml version="1.0" encoding="utf-8"?>\n' + "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- DEX
def _uleb(buf: bytes, p: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = buf[p]
        p += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, p
        shift += 7


def _sleb(buf: bytes, p: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = buf[p]
        p += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            if b & 0x40:
                result -= 1 << shift
            return result, p


# instruction length (16-bit code units) per opcode
_LEN = [1] * 256
for _op, _n in {0x02: 2, 0x03: 3, 0x05: 2, 0x06: 3, 0x08: 2, 0x09: 3, 0x13: 2, 0x14: 3, 0x15: 2, 0x16: 2,
                0x17: 3, 0x18: 5, 0x19: 2, 0x1A: 2, 0x1B: 3, 0x1C: 2, 0x1F: 2, 0x20: 2, 0x22: 2, 0x23: 2,
                0x24: 3, 0x25: 3, 0x26: 3, 0x29: 2, 0x2A: 3, 0x2B: 3, 0x2C: 3, 0xFA: 4, 0xFB: 4, 0xFC: 3,
                0xFD: 3, 0xFE: 2, 0xFF: 2}.items():
    _LEN[_op] = _n
for _r, _n in ((range(0x2D, 0x3E), 2), (range(0x44, 0x6E), 2), (range(0x6E, 0x73), 3), (range(0x74, 0x79), 3),
               (range(0x90, 0xB0), 2), (range(0xD0, 0xE3), 2)):
    for _op in _r:
        _LEN[_op] = _n
_INVOKE = {0x6E: "invoke-virtual", 0x6F: "invoke-super", 0x70: "invoke-direct", 0x71: "invoke-static",
           0x72: "invoke-interface", 0x74: "invoke-virtual/range", 0x75: "invoke-super/range",
           0x76: "invoke-direct/range", 0x77: "invoke-static/range", 0x78: "invoke-interface/range"}
_RETURN = {0x0E: "return-void", 0x0F: "return", 0x10: "return-wide", 0x11: "return-object"}


class Dex:
    def __init__(self, buf: bytes):
        if buf[:4] != b"dex\n":
            raise ValueError("Not a DEX file")
        self.buf = buf
        h = struct.unpack_from("<16I", buf, 0x38)
        (self.n_str, o_str, self.n_type, o_type, self.n_proto, o_proto, self.n_field, o_field,
         self.n_meth, o_meth, self.n_class, o_class) = h[:12]
        self.str_off = struct.unpack_from(f"<{self.n_str}I", buf, o_str) if self.n_str else ()
        self.types = struct.unpack_from(f"<{self.n_type}I", buf, o_type) if self.n_type else ()
        self.o_proto, self.o_field, self.o_meth, self.o_class = o_proto, o_field, o_meth, o_class
        self._s: dict[int, str] = {}

    def string(self, i: int) -> str:
        if i in self._s:
            return self._s[i]
        if i >= self.n_str:
            return "?"
        _, p = _uleb(self.buf, self.str_off[i])
        end = self.buf.index(b"\x00", p)
        raw = self.buf[p:end]
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            s = raw.decode("utf-8", errors="replace")
        self._s[i] = s
        return s

    def type(self, i: int) -> str:
        return self.string(self.types[i]) if i < self.n_type else "?"

    def proto(self, i: int) -> str:
        _shorty, ret, params = struct.unpack_from("<III", self.buf, self.o_proto + i * 12)
        args = ""
        if params:
            n = struct.unpack_from("<I", self.buf, params)[0]
            args = "".join(self.type(t) for t in struct.unpack_from(f"<{n}H", self.buf, params + 4))
        return f"({args}){self.type(ret)}"

    def method(self, i: int) -> tuple[str, str, str]:
        cls, proto, name = struct.unpack_from("<HHI", self.buf, self.o_meth + i * 8)
        return self.type(cls), self.string(name), self.proto(proto)

    def field(self, i: int) -> str:
        cls, typ, name = struct.unpack_from("<HHI", self.buf, self.o_field + i * 8)
        return f"{self.type(cls)}->{self.string(name)}:{self.type(typ)}"

    # ---- debug info: code address -> source line
    def _lines(self, off: int) -> dict[int, int]:
        out: dict[int, int] = {}
        if not off:
            return out
        b = self.buf
        try:
            line, p = _uleb(b, off)
            nparams, p = _uleb(b, p)
            for _ in range(nparams):
                _, p = _uleb(b, p)
            addr = 0
            while True:
                op = b[p]
                p += 1
                if op == 0x00:
                    break
                if op == 0x01:
                    d, p = _uleb(b, p)
                    addr += d
                elif op == 0x02:
                    d, p = _sleb(b, p)
                    line += d
                elif op == 0x03:
                    _, p = _uleb(b, p)
                    _, p = _uleb(b, p)
                    _, p = _uleb(b, p)
                elif op == 0x04:
                    for _ in range(4):
                        _, p = _uleb(b, p)
                elif op in (0x05, 0x06, 0x09):
                    _, p = _uleb(b, p)
                elif op in (0x07, 0x08):
                    pass
                else:
                    adj = op - 0x0A
                    line += -4 + adj % 15
                    addr += adj // 15
                    out.setdefault(addr, line)
        except (IndexError, struct.error):
            pass
        return out

    def _code(self, off: int) -> list[str]:
        b = self.buf
        regs, _ins, _outs, _tries, dbg, n = struct.unpack_from("<HHHHII", b, off)
        base = off + 16
        lines = self._lines(dbg)
        out: list[str] = []
        consts: dict[int, int] = {}
        pc = 0
        last_line = None
        units = n
        while pc < units:
            u0 = struct.unpack_from("<H", b, base + pc * 2)[0]
            op = u0 & 0xFF
            if op == 0x00 and u0 >> 8:  # payload pseudo-instructions
                ident = u0
                if ident == 0x0100:
                    size = struct.unpack_from("<H", b, base + pc * 2 + 2)[0]
                    pc += size * 2 + 4
                elif ident == 0x0200:
                    size = struct.unpack_from("<H", b, base + pc * 2 + 2)[0]
                    pc += size * 4 + 2
                elif ident == 0x0300:
                    width, size = struct.unpack_from("<HI", b, base + pc * 2 + 2)
                    pc += (size * width + 1) // 2 + 4
                else:
                    pc += 1
                continue
            src = lines.get(pc)
            if src is not None and src != last_line:
                out.append(f"    .line {src}")
                last_line = src
            a = (u0 >> 8) & 0xFF
            text = None
            if op in (0x1A, 0x1B):
                idx = struct.unpack_from("<H" if op == 0x1A else "<I", b, base + pc * 2 + 2)[0]
                s = self.string(idx).replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace('"', '\\"')
                text = f'const-string v{a}, "{s[:300]}"'
                consts.pop(a, None)
            elif op == 0x12:
                reg, lit = a & 0x0F, (u0 >> 12) - (16 if u0 >> 15 else 0)
                consts[reg] = lit
                text = f"const/4 v{reg}, {lit}"
            elif op == 0x13:
                lit = struct.unpack_from("<h", b, base + pc * 2 + 2)[0]
                consts[a] = lit
                text = f"const/16 v{a}, {lit}"
            elif op in _INVOKE:
                midx = struct.unpack_from("<H", b, base + pc * 2 + 2)[0]
                cls, name, proto = self.method(midx)
                if op < 0x74:
                    u2 = struct.unpack_from("<H", b, base + pc * 2 + 4)[0]
                    count = u0 >> 12
                    regs_list = [u2 & 0xF, (u2 >> 4) & 0xF, (u2 >> 8) & 0xF, (u2 >> 12) & 0xF, (u0 >> 8) & 0xF][:count]
                else:
                    first = struct.unpack_from("<H", b, base + pc * 2 + 4)[0]
                    regs_list = list(range(first, first + a))
                args = ", ".join(f"v{r}" + (f"={consts[r]}" if r in consts else "") for r in regs_list)
                text = f"{_INVOKE[op]} {{{args}}}, {cls}->{name}{proto}"
            elif 0x52 <= op <= 0x6D:
                fidx = struct.unpack_from("<H", b, base + pc * 2 + 2)[0]
                kind = ["iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short",
                        "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short",
                        "sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short",
                        "sput", "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short"][op - 0x52]
                text = f"{kind} {self.field(fidx)}"
            elif op == 0x22:
                tidx = struct.unpack_from("<H", b, base + pc * 2 + 2)[0]
                text = f"new-instance v{a}, {self.type(tidx)}"
            elif op in _RETURN:
                text = _RETURN[op] + ("" if op == 0x0E else f" v{a}")
            elif op in (0x14, 0x15, 0x0A, 0x0B, 0x0C, 0x0D, 0x07, 0x08, 0x01, 0x02) or 0x60 <= op <= 0x66:
                consts.pop(a, None)
            elif 0x52 <= op <= 0x58 or op in (0x1F, 0x20, 0x21, 0x23):
                consts.pop(a & 0x0F if op < 0x59 or op in (0x20, 0x21, 0x23) else a, None)
            if op == 0x22 or 0x52 <= op <= 0x66:
                if op == 0x22 or op >= 0x60:
                    consts.pop(a, None)
                else:
                    consts.pop(a & 0x0F, None)
            if text:
                out.append("    " + text)
            pc += _LEN[op]
        return out

    def classes(self):
        """Yield (descriptor, listing lines) for every class defined in the DEX."""
        b = self.buf
        for i in range(self.n_class):
            (cidx, access, sup, ifaces, src, _ann, data_off, static_off) = struct.unpack_from(
                "<8I", b, self.o_class + i * 32)
            desc = self.type(cidx)
            head = [f".class {desc}"]
            if sup != 0xFFFFFFFF:
                head.append(f".super {self.type(sup)}")
            if ifaces:
                n = struct.unpack_from("<I", b, ifaces)[0]
                for t in struct.unpack_from(f"<{n}H", b, ifaces + 4):
                    head.append(f".implements {self.type(t)}")
            if src != 0xFFFFFFFF:
                head.append(f'.source "{self.string(src)}"')
            yield desc, head, data_off, static_off

    def class_body(self, data_off: int, static_off: int) -> list[str]:
        b = self.buf
        out: list[str] = []
        if not data_off:
            return out
        n_sf, p = _uleb(b, data_off)
        n_if, p = _uleb(b, p)
        n_dm, p = _uleb(b, p)
        n_vm, p = _uleb(b, p)
        static_fields = []
        fidx = 0
        for k in range(n_sf + n_if):
            if k == n_sf:
                fidx = 0
            d, p = _uleb(b, p)
            fidx += d
            _acc, p = _uleb(b, p)
            if k < n_sf:
                static_fields.append(fidx)
        values = self._static_values(static_off)
        for k, f in enumerate(static_fields):
            line = f".field static {self.field(f)}"
            if k < len(values) and values[k] is not None:
                v = str(values[k]).replace('"', '\\"')[:300]
                line += f' = "{v}"' if isinstance(values[k], str) else f" = {v}"
            out.append(line)
        for count in (n_dm, n_vm):
            midx = 0
            for _ in range(count):
                d, p = _uleb(b, p)
                midx += d
                _acc, p = _uleb(b, p)
                code, p = _uleb(b, p)
                cls, name, proto = self.method(midx)
                out.append(f".method {name}{proto}")
                if code:
                    try:
                        out.extend(self._code(code))
                    except (IndexError, struct.error):
                        out.append("    # code could not be decoded")
                out.append(".end method")
        return out

    def _static_values(self, off: int) -> list:
        if not off:
            return []
        b = self.buf
        vals: list = []
        try:
            size, p = _uleb(b, off)
            for _ in range(size):
                v, p = self._value(p)
                vals.append(v)
        except (IndexError, struct.error):
            pass
        return vals

    def _value(self, p: int):
        b = self.buf
        head = b[p]
        p += 1
        vtype, arg = head & 0x1F, head >> 5
        if vtype in (0x1E,):
            return None, p
        if vtype == 0x1F:
            return bool(arg), p
        if vtype == 0x1C:
            n, p = _uleb(b, p)
            for _ in range(n):
                _, p = self._value(p)
            return None, p
        if vtype == 0x1D:
            _, p = _uleb(b, p)
            n, p = _uleb(b, p)
            for _ in range(n):
                _, p = _uleb(b, p)
                _, p = self._value(p)
            return None, p
        raw = int.from_bytes(b[p:p + arg + 1], "little")
        p += arg + 1
        if vtype == 0x17:
            return self.string(raw), p
        if vtype in (0x00, 0x02, 0x04, 0x06):
            bits = (arg + 1) * 8
            return (raw - (1 << bits) if raw >> (bits - 1) else raw), p
        if vtype == 0x03:
            return raw, p
        return None, p


def class_path(desc: str) -> str:
    return "dex/" + desc[1:-1].replace("$", "$") + ".smali"


def apk_to_files(data: bytes, filename: str = "app.apk") -> tuple[dict[str, str], dict]:
    """Return ({virtual path: text}, facts) for an APK without executing anything."""
    if len(data) > MAX_APK_BYTES:
        raise ValueError(f"APK exceeds {MAX_APK_BYTES // (1024 * 1024)} MiB limit")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Not a valid APK (ZIP) archive") from exc
    names = {i.filename: i for i in zf.infolist()}
    if "AndroidManifest.xml" not in names:
        raise ValueError("APK has no AndroidManifest.xml")
    files: dict[str, str] = {}
    facts: dict = {"apk": filename, "dex_files": [], "classes_total": 0, "classes_reviewed": 0,
                   "classes_skipped_library": 0, "native_libraries": sorted(
                       {n.rsplit("/", 1)[-1] for n in names if n.startswith("lib/") and n.endswith(".so")}),
                   "signed": any(n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")) for n in names)}
    manifest = zf.read(names["AndroidManifest.xml"])
    files["AndroidManifest.xml"] = decode_axml(manifest) if manifest[:2] == b"\x03\x00" else manifest.decode("utf-8", "replace")
    total_chars = 0
    for name in sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n)):
        info = names[name]
        if info.file_size > MAX_DEX_BYTES:
            raise ValueError(f"{name} exceeds the DEX size limit")
        dex = Dex(zf.read(info))
        facts["dex_files"].append(name)
        for desc, head, data_off, static_off in dex.classes():
            facts["classes_total"] += 1
            if LIBRARY_CLASS.match(desc) or GENERATED_CLASS.search(desc[:-1]):
                facts["classes_skipped_library"] += 1
                continue
            body = dex.class_body(data_off, static_off)
            text = "\n".join(head + body) + "\n"
            total_chars += len(text)
            if total_chars > MAX_LISTING_CHARS:
                facts["truncated"] = True
                break
            files[class_path(desc)] = text
            facts["classes_reviewed"] += 1
    return files, facts


if __name__ == "__main__":
    import sys
    fs, fx = apk_to_files(open(sys.argv[1], "rb").read(), sys.argv[1])
    print(fx)
    for k in list(fs)[: int(sys.argv[2]) if len(sys.argv) > 2 else 3]:
        print("=====", k)
        print(fs[k][:3000])
