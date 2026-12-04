#!/usr/bin/env python3
"""Rebuild the two demo APKs from demo-pack/apk-src with the local Android SDK + JDK.

    python demo-pack/build_demo_apks.py

Needs: JDK (javac, keytool) and Android SDK build-tools + one platform (android.jar).
The APKs are already committed in demo-pack/apks/, so this is only needed after editing sources.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "apk-src"
OUT = HERE / "apks"
APPS = {
    "shoplite": ("ShopLite-insecure.apk", 21, 28),
    "notessecure": ("NotesSecure-hardened.apk", 26, 34),
}


def find_sdk() -> Path:
    for cand in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                 str(Path.home() / "AppData/Local/Android/Sdk"), str(Path.home() / "Android/Sdk")):
        if cand and (Path(cand) / "build-tools").is_dir():
            return Path(cand)
    sys.exit("Android SDK not found (set ANDROID_HOME)")


def latest(path: Path) -> Path:
    return sorted((p for p in path.iterdir() if p.is_dir()), key=lambda p: [int(x) if x.isdigit() else 0 for x in p.name.replace("-", ".").split(".")])[-1]


def jdk_tool(name: str) -> str:
    exe = name + (".exe" if os.name == "nt" else "")
    for base in (os.environ.get("JAVA_HOME"), r"C:\Program Files\Java\jdk-21", r"C:\Program Files\Android\Android Studio\jbr"):
        if base and (Path(base) / "bin" / exe).exists():
            return str(Path(base) / "bin" / exe)
    found = shutil.which(name)
    if not found:
        sys.exit(f"{name} not found (install a JDK or set JAVA_HOME)")
    return found


def run(cmd: list[str]) -> None:
    print("  $", " ".join(Path(c).name if i == 0 else c for i, c in enumerate(cmd))[:160])
    subprocess.run(cmd, check=True, shell=False)


def main() -> int:
    sdk = find_sdk()
    bt = latest(sdk / "build-tools")
    android_jar = latest(sdk / "platforms") / "android.jar"
    ext = ".bat" if os.name == "nt" else ""
    aapt2, d8 = str(bt / ("aapt2" + (".exe" if os.name == "nt" else ""))), str(bt / ("d8" + ext))
    zipalign, apksigner = str(bt / ("zipalign" + (".exe" if os.name == "nt" else ""))), str(bt / ("apksigner" + ext))
    javac, keytool = jdk_tool("javac"), jdk_tool("keytool")
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-apk-") as tmp:
        tmp = Path(tmp)
        keystore = tmp / "demo.keystore"
        run([keytool, "-genkeypair", "-keystore", str(keystore), "-storepass", "demo-pass", "-keypass", "demo-pass",
             "-alias", "demo", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
             "-dname", "CN=AegisVAPT Demo Fixture, O=DEPI Training"])
        for app, (apk_name, min_sdk, target_sdk) in APPS.items():
            print(f"[{app}] -> {apk_name}")
            work = tmp / app
            classes, dex = work / "classes", work / "dex"
            classes.mkdir(parents=True)
            dex.mkdir()
            sources = [str(p) for p in (SRC / app / "src").rglob("*.java")]
            run([javac, "-nowarn", "-source", "11", "-target", "11", "-classpath", str(android_jar), "-d", str(classes), *sources])
            run([d8, "--release", "--min-api", str(min_sdk), "--lib", str(android_jar), "--output", str(dex),
                 *[str(p) for p in classes.rglob("*.class")]])
            base = work / "base.apk"
            run([aapt2, "link", "-o", str(base), "-I", str(android_jar), "--manifest", str(SRC / app / "AndroidManifest.xml"),
                 "--min-sdk-version", str(min_sdk), "--target-sdk-version", str(target_sdk),
                 "--version-code", "1", "--debug-mode" if app == "shoplite" else "--no-auto-version"])
            with zipfile.ZipFile(base, "a", zipfile.ZIP_DEFLATED) as z:
                z.write(dex / "classes.dex", "classes.dex")
            aligned = work / "aligned.apk"
            run([zipalign, "-f", "-p", "4", str(base), str(aligned)])
            final = OUT / apk_name
            run([apksigner, "sign", "--ks", str(keystore), "--ks-pass", "pass:demo-pass", "--ks-key-alias", "demo",
                 "--out", str(final), str(aligned)])
            idsig = final.with_suffix(final.suffix + ".idsig")
            if idsig.exists():
                idsig.unlink()
            print(f"  OK {final.relative_to(HERE.parent)} ({final.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
