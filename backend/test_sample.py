"""
Kapsamlı Doğrulama ve Örnek Test Betiği (1. Ekip)

Çalıştırmak için:
    python backend/test_sample.py

Doğrulanan bileşenler:
1. scanner.py:
   - load_rules (klasör ve *.yaml glob, eksik alan / hatalı regex toleransı)
   - calculate_entropy (yüksek entropili gizli anahtar yakalama + yanlış alarm filtresi)
   - calculate_deduction (tavanlı azalan kesinti formülü)
   - run_scan (manifest/resources/code target ayrımı, max 5 kanıt, A-F notu, JSON şeması)
   - compare_scans (sahte v1 ve v2 extracted_data ile giderilen / devam eden / yeni bulgular)
2. manifest_analyzer.py & axml_decoder.py:
   - Gerçek ikili AXML çözümü + UTF-8 BOM + TYPE_NULL kontrolü
   - Sabit bileşen ID'leri (MAN-EXP-ACTIVITY-..., MAN-EXP-PROVIDER-...)
   - Doğru XML kanıt etiketleri (<receiver>, <provider>) ve varsayılan exported nedenleri
   - ContentProvider readPermission/writePermission, dataExtractionRules, networkSecurityConfig
3. unpacker.py & cli.py:
   - com.campuspay.demo sentetik APK + assets/config.json taraması + Zip bomb koruması
   - İsteğe bağlı Androguard erişim kontrolü
"""

from __future__ import annotations

import logging
import math
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.axml_decoder import ANDROID_NS, decode_manifest_bytes
from backend.cli import main as cli_main
from backend.manifest_analyzer import analyze_manifest_bytes
from backend.scanner import (
    calculate_deduction,
    calculate_entropy,
    compare_scans,
    load_rules,
    run_scan,
    score_to_grade,
)
from backend.unpacker import UnpackError, unpack_package

SAMPLE_V1_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.campuspay.demo"
    android:versionCode="1"
    android:versionName="1.0-v1-acikli">

    <uses-sdk android:minSdkVersion="16" android:targetSdkVersion="30" />

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE" />

    <application
        android:label="CampusPay Demo"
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

        <receiver android:name=".BootReceiver">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
            </intent-filter>
        </receiver>

        <provider
            android:name=".LegacyProvider"
            android:authorities="com.campuspay.demo.legacy" />

        <provider
            android:name=".ProtectedProvider"
            android:authorities="com.campuspay.demo.protected"
            android:exported="true"
            android:readPermission="com.campuspay.demo.READ"
            android:writePermission="com.campuspay.demo.WRITE" />
    </application>
</manifest>
"""

SAMPLE_RULES_YAML = """rules:
  - id: "SEC-001"
    name: "Unutulmuş Google API Anahtarı"
    pattern: "AIza[0-9A-Za-z\\\\-_]{35}"
    target: "code"
    category: "Gizli Bilgi"
    severity: "YÜKSEK"
    score_penalty: 15
    owasp: "MASVS-STORAGE-2"
    cwe: "CWE-798"
    description: "Uygulama kodunda açık halde Google API anahtarı unutulmuş."
    remediation: "Anahtarı uygulama kodundan çıkarıp güvenli bir sunucuda saklayın."

  - id: "NET-001"
    name: "Güvensiz HTTP Bağlantısı"
    pattern: "http://[a-zA-Z0-9._-]+(?:/[^\\s\\\"']*)?"
    target: "resources"
    category: "Ağ Güvenliği"
    severity: "ORTA"
    score_penalty: 10
    owasp: "MASVS-NETWORK-1"
    cwe: "CWE-319"
    description: "Kaynak dosyasında şifresiz HTTP adresi bulundu."
    remediation: "Tüm endpoint adreslerinde HTTPS kullanın."

  - id: "MAN-RULE-001"
    name: "Manifest İçinde Debuggable Bayrağı"
    pattern: "android:debuggable=\\"true\\""
    target: "manifest"
    category: "Yapılandırma"
    severity: "KRİTİK"
    score_penalty: 20
    owasp: "MASVS-RESILIENCE-2"
    cwe: "CWE-489"
    description: "Manifest dosyasında debuggable açık."
    remediation: "debuggable değerini false yapın."

  - id: "BAD-REGEX"
    name: "Bozuk Regex Testi"
    pattern: "[hatalı(regex"
    severity: "YÜKSEK"

  - id: "MISSING-FIELDS"
    name: "Eksik Alan Testi"
"""


def _build_binary_axml_sample() -> bytes:
    """com.campuspay.demo için gerçek ikili AXML (Binary XML) baytları oluşturur."""
    strings = [
        ANDROID_NS,
        "manifest",
        "package",
        "com.campuspay.demo",
        "uses-permission",
        "name",
        "android.permission.READ_SMS",
        "application",
        "debuggable",
        "dataExtractionRules",
        "allowBackup",
        "emptyNullAttr",
    ]
    str_data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(str_data))
        b = s.encode("utf-8")
        str_data.append(len(s))
        str_data.append(len(b))
        str_data.extend(b)
        str_data.append(0)
    while len(str_data) % 4 != 0:
        str_data.append(0)

    strings_start = 28 + len(strings) * 4
    sp_size = strings_start + len(str_data)
    sp_chunk = struct.pack(
        "<HHIIIIII",
        0x0001,
        28,
        sp_size,
        len(strings),
        0,
        0x00000100,
        strings_start,
        0,
    )
    for off in offsets:
        sp_chunk += struct.pack("<I", off)
    sp_chunk += bytes(str_data)

    def start_elem(ns_idx: int, name_idx: int, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
        body = struct.pack("<iiHHHHHH", ns_idx, name_idx, 20, 20, len(attrs), 0, 0, 0)
        for a_ns, a_name, a_raw, dtype, adata in attrs:
            body += struct.pack("<iiiHBBI", a_ns, a_name, a_raw, 8, 0, dtype, adata)
        return struct.pack("<HHIIi", 0x0102, 16, 16 + len(body), 1, -1) + body

    def end_elem(ns_idx: int, name_idx: int) -> bytes:
        return struct.pack("<HHIIiii", 0x0103, 16, 24, 1, -1, ns_idx, name_idx)

    chunks = (
        sp_chunk
        + start_elem(-1, 1, [(-1, 2, 3, 0x03, 3)])
        + start_elem(-1, 4, [(0, 5, 6, 0x03, 6)])
        + end_elem(-1, 4)
        + start_elem(
            -1,
            7,
            [
                (0, 8, -1, 0x12, 1),   # android:debuggable="true"
                (0, 10, -1, 0x12, 1),  # android:allowBackup="true"
                (0, 9, -1, 0x01, 0x7F100001),  # android:dataExtractionRules="@0x7f100001"
                (-1, 11, -1, 0x00, 0),  # TYPE_NULL -> "" dönmeli ("0" değil)
            ],
        )
        + end_elem(-1, 7)
        + end_elem(-1, 1)
    )
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks


def test_scanner_v1_v2_and_helpers() -> None:
    """scanner.py için YAML yükleme, entropi, tavanlı kesinti, run_scan ve compare_scans testi."""
    # 1) calculate_deduction doğrulaması
    assert calculate_deduction(15, 0) == 0
    assert calculate_deduction(15, 1) == 15
    assert calculate_deduction(15, 2) == 16
    assert calculate_deduction(15, 20) == math.ceil(15 * 1.5) == 23
    assert calculate_deduction(10, 50) == 15

    # 2) calculate_entropy doğrulaması
    assert calculate_entropy("") == 0.0
    assert calculate_entropy("aaaaaaaaaaaa") == 0.0
    high_ent_token = "xK9$mP2#qR7@vW4!zN8&bC5*tY1^hJ3"
    assert calculate_entropy(high_ent_token) > 4.5

    # 3) load_rules doğrulaması (klasör + glob + hatalı kural atlama)
    with tempfile.TemporaryDirectory(prefix="mobsec_rules_") as rdir:
        rules_dir = Path(rdir)
        (rules_dir / "security.yaml").write_text(SAMPLE_RULES_YAML, encoding="utf-8")

        loaded_dir = load_rules(rules_dir)
        loaded_glob = load_rules(str(rules_dir / "*.yaml"))
        assert len(loaded_dir) == 3, f"Beklenen 3 geçerli kural, gelen: {len(loaded_dir)}"
        assert [r["id"] for r in loaded_dir] == [r["id"] for r in loaded_glob]

        # 4) Sahte v1 ve v2 extracted_data üzerinde run_scan + compare_scans
        v1_data = {
            "manifest": SAMPLE_V1_MANIFEST,
            "resources": [
                '{"api_url": "http://api.campuspay.demo/v1/pay", "backup": "http://old.campuspay.demo/a", '
                '"e3": "http://a.campuspay.demo/3", "e4": "http://b.campuspay.demo/4", '
                '"e5": "http://c.campuspay.demo/5", "e6": "http://d.campuspay.demo/6"}'
            ],
            "code": [
                'const API_KEY = "AIzaSyD9x8K2mN7pQ4rS8tU1vW2xY3zA4bC5dE6";',
                f'const INTERNAL_TOKEN = "{high_ent_token}";',
                "Lcom/campuspay/demo/PaymentServiceActivityController;",  # yanlış alarm olmamalı
                "https://api.campuspay.demo/v2/secure/endpoint/checkout",  # yanlış alarm olmamalı
            ],
        }
        v2_data = {
            "manifest": '<manifest package="com.campuspay.demo"><application android:debuggable="false" /></manifest>',
            "resources": ['{"api_url": "https://api.campuspay.demo/v2/pay"}'],
            "code": ["Lcom/campuspay/demo/SecurePaymentClient;"],
        }

        v1_scan = run_scan(v1_data, loaded_dir)
        v2_scan = run_scan(v2_data, loaded_dir)

        v1_ids = {f["id"] for f in v1_scan["findings"]}
        assert {"SEC-001", "NET-001", "MAN-RULE-001", "ENT-001"}.issubset(v1_ids), v1_ids
        assert v1_scan["grade"] == score_to_grade(v1_scan["score"])

        # En fazla 5 kanıt kuralı kontrolü
        net_finding = next(f for f in v1_scan["findings"] if f["id"] == "NET-001")
        assert net_finding["count"] == 6
        assert len(net_finding["evidences"]) == 5
        assert all(len(ev) <= 140 for ev in net_finding["evidences"])
        assert net_finding["deducted_points"] == calculate_deduction(10, 6) == 15

        assert v2_scan["score"] == 100 and v2_scan["grade"] == "A", v2_scan

        diff = compare_scans(v1_scan, v2_scan)
        assert diff["v1_score"] == v1_scan["score"]
        assert diff["v2_score"] == 100
        assert diff["score_diff"] == 100 - v1_scan["score"]
        assert len(diff["fixed_findings"]) == len(v1_scan["findings"])
        assert len(diff["persisting_findings"]) == 0
        assert len(diff["new_findings"]) == 0

    print("[OK] scanner.py testleri (YAML, entropi, tavanlı kesinti, run_scan, compare_scans) geçti.")


def test_axml_and_manifest_improvements() -> None:
    """İkili AXML, UTF-8 BOM, TYPE_NULL, sabit bileşen ID'si ve yanlış alarm filtrelerini doğrular."""
    # UTF-8 BOM testi
    bom_xml = b"\xef\xbb\xbf" + SAMPLE_V1_MANIFEST.encode("utf-8")
    res = analyze_manifest_bytes(bom_xml)
    ids = {f["id"] for f in res["findings"]}

    assert "MAN-EXP-ACTIVITY-AdminSecretActivity" in ids, ids
    assert "MAN-EXP-RECEIVER-BootReceiver" in ids, ids
    assert "MAN-EXP-PROVIDER-LegacyProvider" in ids, ids
    assert "MAN-EXP-PROVIDER-ProtectedProvider" not in ids, "readPermission+writePermission korunmalıydı!"

    # Gerçek XML etiketi ve implicit exported kanıtı kontrolü
    recv = next(f for f in res["findings"] if f["id"] == "MAN-EXP-RECEIVER-BootReceiver")
    assert recv["evidences"][0].startswith("<receiver "), recv["evidences"]
    assert "intent-filter" in recv["evidences"][0]

    prov = next(f for f in res["findings"] if f["id"] == "MAN-EXP-PROVIDER-LegacyProvider")
    assert prov["evidences"][0].startswith("<provider "), prov["evidences"]
    assert "minSdk=16<=16" in prov["evidences"][0]

    # İkili AXML + TYPE_NULL + dataExtractionRules yanlış alarm azaltma testi
    axml_bytes = _build_binary_axml_sample()
    axml_root = decode_manifest_bytes(axml_bytes)
    app_el = axml_root.find("application")
    assert app_el is not None and app_el.get("emptyNullAttr") == ""

    axml_report = analyze_manifest_bytes(axml_bytes)
    assert axml_report["app_info"]["package_name"] == "com.campuspay.demo"
    man002 = next(f for f in axml_report["findings"] if f["id"] == "MAN-002")
    assert man002["severity"] == "DÜŞÜK" and man002["score_penalty"] == 4

    print("[OK] axml_decoder.py ve manifest_analyzer.py testleri geçti.")


def test_zip_bomb_and_cli_integration() -> int:
    """Zip bomb koruması + com.campuspay.demo APK + assets/config.json tam CLI taraması."""
    with tempfile.TemporaryDirectory(prefix="mobsec_test_") as tmp_dir:
        tmp = Path(tmp_dir)
        sample_apk = tmp / "campuspay_v1_acikli.apk"
        sample_rules = tmp / "rules"
        sample_rules.mkdir()
        (sample_rules / "default.yaml").write_text(SAMPLE_RULES_YAML, encoding="utf-8")
        sample_json = tmp / "campuspay_rapor.json"

        with zipfile.ZipFile(sample_apk, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", SAMPLE_V1_MANIFEST.encode("utf-8"))
            zf.writestr(
                "assets/config.json",
                '{"api_url": "http://test.campuspay.demo/api", "debug": true}',
            )
            # İkili res/layout XML dosyası taranabilir listeye GİRMEMELİ
            zf.writestr("res/layout/activity_main.xml", b"\x03\x00\x08\x00binary_res_xml")

        # 1) Zip bomb koruması doğrulaması (düşük dosya sayısı sınırıyla)
        try:
            unpack_package(sample_apk, use_external_tools=False, max_files=1)
            raise AssertionError("Zip bomb dosya limiti tetiklenmeliydi!")
        except UnpackError:
            pass

        # 2) İkili res/*.xml dosyalarının scannable_files dışında kaldığını doğrula
        unpacked = unpack_package(sample_apk, use_external_tools=False)
        try:
            assert not any("activity_main.xml" in str(p) for p in unpacked.scannable_files)
            assert any("config.json" in str(p) for p in unpacked.scannable_files)
        finally:
            unpacked.cleanup()

        # 3) Opsiyonel Androguard kurulum durumu bilgilendirmesi
        try:
            import androguard  # type: ignore  # noqa: F401
            print("[OK] Androguard kütüphanesi kurulu.")
        except ImportError:
            print("[BİLGİ] Androguard henüz kurulu değil (kurulum: pip install -r backend/requirements.txt).")

        print(f"[OK] Örnek test APK oluşturuldu: {sample_apk}")
        return cli_main(
            [
                str(sample_apk),
                "--rules",
                str(sample_rules),
                "--output",
                str(sample_json),
                "--no-external-tools",
            ]
        )


def run_all_tests() -> int:
    logging.basicConfig(level=logging.WARNING, format="[%(levelname)s] %(message)s")
    test_scanner_v1_v2_and_helpers()
    test_axml_and_manifest_improvements()
    return test_zip_bomb_and_cli_integration()


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
