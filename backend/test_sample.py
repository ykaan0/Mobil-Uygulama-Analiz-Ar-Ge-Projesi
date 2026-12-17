"""
Hızlı Test Betiği (1. Ekip — Kişi B)

2. Ekip örnek APK'yı hazırlamadan önce bile kendi kodunun çalıştığını test etmek için:
    python backend/test_sample.py

Bu betik geçici klasörde bilerek güvenlik açıkları eklenmiş örnek bir .apk dosyası oluşturur,
unpacker + manifest_analyzer + cli modüllerini çalıştırıp sonucu ekranda gösterir.
"""

from __future__ import annotations

import sys
import tempfile
import zipfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.cli import main as cli_main

SAMPLE_VULNERABLE_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.inonu.cyber.demoapp"
    android:versionCode="1"
    android:versionName="1.0-v1-acikli">

    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30" />

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE" />

    <application
        android:label="Inonu Demo App"
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <activity
            android:name=".AdminSecretActivity"
            android:exported="true" />

        <provider
            android:name=".UserDataProvider"
            android:authorities="com.inonu.cyber.demoapp.provider"
            android:exported="true" />
    </application>
</manifest>
"""


def run_demo_test() -> int:
    with tempfile.TemporaryDirectory(prefix="mobsec_test_") as tmp_dir:
        sample_apk = Path(tmp_dir) / "ornek_v1_acikli.apk"
        sample_json = Path(tmp_dir) / "ornek_rapor.json"

        with zipfile.ZipFile(sample_apk, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", SAMPLE_VULNERABLE_MANIFEST.encode("utf-8"))
            zf.writestr(
                "assets/config.json",
                '{"api_url": "http://test.inonu.edu.tr", "debug": true}',
            )

        print(f"Örnek test APK oluşturuldu: {sample_apk}")
        return cli_main([str(sample_apk), "--output", str(sample_json), "--no-external-tools"])


if __name__ == "__main__":
    raise SystemExit(run_demo_test())
