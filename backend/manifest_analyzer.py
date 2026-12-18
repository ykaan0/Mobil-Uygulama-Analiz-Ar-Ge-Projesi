"""
AndroidManifest.xml İzin Kontrolü ve Riskli Ayar Analiz Modülü (1. Ekip — Kişi B)

Görevleri:
1. Çözümlenmiş veya ham (AXML / AAB Protobuf / düz XML) AndroidManifest.xml dosyasını okur.
2. Uygulama kimlik bilgilerini (paket adı, sürüm, SDK seviyeleri) çıkarır.
3. İstenen tüm Android izinlerini listeler, yüksek riskli / gereksiz olabilecek izinleri belirler.
4. Riskli geliştirici ayarlarını (debuggable, allowBackup, usesCleartextTraffic, testOnly,
   eski SDK hedefleri ve korumasız exported bileşenler) tespit eder.
5. scanner.py ile tam uyumlu standart JSON şeması (score, grade, cwe, count, evidences,
   deducted_points) ve tavanlı azalan puan kesintisi uygular.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from .axml_decoder import ANDROID_NS, decode_manifest_bytes
except ImportError:
    from axml_decoder import ANDROID_NS, decode_manifest_bytes

try:
    from .scanner import calculate_deduction, score_to_grade
except ImportError:
    from scanner import calculate_deduction, score_to_grade

# Tekrarlı gruplarda tavanlı kesinti uygulanacak kategoriler
CAPPED_CATEGORIES = {"İzin Kontrolü", "Bileşen Güvenliği"}

# Riskli / hassas Android izinleri kataloğu
# Format: permission_name -> (id, başlık, seviye, puan_cezası, owasp, cwe, açıklama, çözüm)
DANGEROUS_PERMISSIONS: Dict[str, Tuple[str, str, str, int, str, str, str, str]] = {
    "android.permission.READ_SMS": (
        "PERM-001",
        "SMS Okuma İzni (READ_SMS)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "CWE-250",
        "Uygulama cihazdaki tüm SMS mesajlarını (banka doğrulama kodları dahil) okuyabilir.",
        "Uygulamanın temel işlevi mesajlaşma değilse bu izni kaldırın; OTP doğrulaması için SMS Retriever API kullanın.",
    ),
    "android.permission.RECEIVE_SMS": (
        "PERM-002",
        "Gelen SMS Dinleme İzni (RECEIVE_SMS)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "CWE-250",
        "Uygulama gelen SMS mesajlarını gerçek zamanlı olarak yakalayabilir.",
        "Gerekli değilse izni manifest dosyasından kaldırın.",
    ),
    "android.permission.SEND_SMS": (
        "PERM-003",
        "SMS Gönderme İzni (SEND_SMS)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "CWE-250",
        "Uygulama kullanıcının bilgisi olmadan ücretli veya istenmeyen SMS gönderebilir.",
        "Uygulama içinden doğrudan SMS göndermek yerine sistemin SMS uygulamasını Intent ile açın.",
    ),
    "android.permission.READ_CONTACTS": (
        "PERM-004",
        "Rehber Okuma İzni (READ_CONTACTS)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "CWE-359",
        "Uygulama kullanıcının telefon rehberindeki kişi bilgilerine erişebilir.",
        "Yalnızca tek bir kişi seçimi gerekiyorsa tüm rehber izni yerine sistem kişi seçicisini (Intent) kullanın.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "PERM-005",
        "Hassas Konum İzni (ACCESS_FINE_LOCATION)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "CWE-359",
        "Uygulama GPS üzerinden kullanıcının tam konumunu takip edebilir.",
        "Tam konum şart değilse daha düşük hassasiyetli ACCESS_COARSE_LOCATION iznini tercih edin.",
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "PERM-006",
        "Arka Planda Konum İzni (ACCESS_BACKGROUND_LOCATION)",
        "YÜKSEK",
        10,
        "MASVS-PRIVACY-1",
        "CWE-359",
        "Uygulama kapalıyken veya arka plandayken dahi kullanıcının konumunu izleyebilir.",
        "Arka planda sürekli konum takibi zorunlu değilse bu izni kesinlikle kaldırın.",
    ),
    "android.permission.RECORD_AUDIO": (
        "PERM-007",
        "Mikrofon Kayıt İzni (RECORD_AUDIO)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "CWE-359",
        "Uygulama cihazın mikrofonunu kullanarak ses kaydı alabilir.",
        "Sesli özellik kullanılmıyorsa izni kaldırın; kullanılıyorsa yalnızca ihtiyaç anında çalışma zamanında isteyin.",
    ),
    "android.permission.CAMERA": (
        "PERM-008",
        "Kamera Erişim İzni (CAMERA)",
        "ORTA",
        5,
        "MASVS-PRIVACY-1",
        "CWE-250",
        "Uygulama cihazın kamerasına doğrudan erişim talep ediyor.",
        "Sadece fotoğraf çekimi gerekiyorsa CAMERA izni yerine sistem kamera uygulamasını Intent ile çağırın.",
    ),
    "android.permission.READ_CALL_LOG": (
        "PERM-009",
        "Arama Geçmişi Okuma İzni (READ_CALL_LOG)",
        "YÜKSEK",
        10,
        "MASVS-PRIVACY-1",
        "CWE-359",
        "Uygulama kullanıcının tüm gelen ve giden arama kayıtlarını okuyabilir.",
        "Telefon/arama uygulaması geliştirmiyorsanız bu izni kaldırın.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "PERM-010",
        "Telefon Durumu ve Kimlik İzni (READ_PHONE_STATE)",
        "ORTA",
        5,
        "MASVS-PRIVACY-1",
        "CWE-359",
        "Uygulama cihaz kimlik bilgilerine (IMEI/IMSI vb.) ve çağrı durumuna erişebilir.",
        "Cihaz takibi için kalıcı donanım kimliği yerine sıfırlanabilir uygulama içi kimlik (UUID) kullanın.",
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "PERM-011",
        "Harici Depolama Yazma İzni (WRITE_EXTERNAL_STORAGE)",
        "ORTA",
        6,
        "MASVS-STORAGE-1",
        "CWE-922",
        "Uygulama diğer uygulamaların da okuyabileceği paylaşımlı depolama alanına dosya yazabilir.",
        "Hassas verileri yalnızca uygulamanın kendi özel dahili depolama alanında (Internal Storage) veya Scoped Storage ile saklayın.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "PERM-012",
        "Diğer Uygulamaların Üzerinde Gösterme İzni (SYSTEM_ALERT_WINDOW)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "CWE-1021",
        "Bu izin diğer uygulamaların üzerine sahte ekran çizme (Tapjacking/Overlay) riski taşır.",
        "Kesinlikle gerekli değilse manifest dosyasından kaldırın.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "PERM-013",
        "Uygulama Kurma İzni (REQUEST_INSTALL_PACKAGES)",
        "YÜKSEK",
        12,
        "MASVS-PLATFORM-1",
        "CWE-250",
        "Uygulama cihaz dışından yeni APK paketleri yüklenmesini tetikleyebilir.",
        "Uygulama mağazası veya kurumsal dağıtım aracı değilse bu izni kaldırın.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "PERM-014",
        "Tüm Yüklü Uygulamaları Listeleme İzni (QUERY_ALL_PACKAGES)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "CWE-200",
        "Uygulama cihazda yüklü tüm diğer uygulamaların listesini görebilir.",
        "Tüm paketleri sorgulamak yerine manifest içinde yalnızca etkileşim kurulan uygulamaları <queries> etiketiyle belirtin.",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "PERM-015",
        "Tüm Dosyalara Tam Erişim İzni (MANAGE_EXTERNAL_STORAGE)",
        "YÜKSEK",
        10,
        "MASVS-STORAGE-1",
        "CWE-732",
        "Uygulama cihazdaki neredeyse tüm dosya ve klasörlere tam erişim istiyor.",
        "Dosya yöneticisi veya yedekleme uygulaması değilse Storage Access Framework (SAF) kullanın.",
    ),
}


def analyze_manifest(manifest_path: str | Path) -> Dict[str, Any]:
    """Dosya yolundan AndroidManifest.xml okuyup tam güvenlik analizi yapar."""
    path = Path(manifest_path)
    if not path.exists():
        raise FileNotFoundError(f"Manifest dosyası bulunamadı: {path}")
    return analyze_manifest_bytes(path.read_bytes())


def analyze_manifest_bytes(manifest_bytes: bytes) -> Dict[str, Any]:
    """Ham veya düz metin AndroidManifest.xml baytlarını analiz edip sözlük döndürür."""
    root = decode_manifest_bytes(manifest_bytes)
    return analyze_manifest_tree(root)


def analyze_manifest_tree(root: ET.Element) -> Dict[str, Any]:
    """ElementTree kök düğümü üzerinden izinleri, ayarları ve bileşenleri analiz eder."""
    app_info = _extract_app_info(root)
    permissions = _extract_permissions(root)
    findings: List[Dict[str, Any]] = []

    # 1) İzin analizi
    dangerous_found: List[str] = []
    for perm in permissions:
        if perm in DANGEROUS_PERMISSIONS:
            dangerous_found.append(perm)
            rule_id, name, severity, penalty, owasp, cwe, desc, rem = DANGEROUS_PERMISSIONS[perm]
            findings.append(
                _make_finding(
                    rule_id=rule_id,
                    name=name,
                    category="İzin Kontrolü",
                    severity=severity,
                    score_penalty=penalty,
                    owasp=owasp,
                    cwe=cwe,
                    description=desc,
                    remediation=rem,
                    evidence=f'<uses-permission android:name="{perm}" />',
                )
            )

    # 2) Riskli geliştirici ayarları (<application> ve <uses-sdk>)
    _check_application_settings(root, app_info, findings)
    _check_sdk_settings(app_info, findings)

    # 3) Dışa açık (exported) bileşen kontrolü
    components_summary = _check_exported_components(root, app_info, findings)

    # 4) scanner.py ile uyumlu tavanlı/tekilleştirilmiş kesinti hesaplama
    total_penalty = _apply_capped_deductions(findings)
    score = max(0, 100 - total_penalty)
    grade = score_to_grade(score)

    severity_counts = {"KRİTİK": 0, "YÜKSEK": 0, "ORTA": 0, "DÜŞÜK": 0}
    for item in findings:
        sev = item["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "app_info": app_info,
        "score": score,
        "grade": grade,
        "security_score": score,  # Geriye dönük geçici uyumluluk alanı
        "total_penalty": total_penalty,
        "severity_summary": severity_counts,
        "permissions": {
            "total_count": len(permissions),
            "dangerous_count": len(dangerous_found),
            "all": permissions,
            "dangerous": dangerous_found,
        },
        "components": components_summary,
        "findings": findings,
    }


def _apply_capped_deductions(findings: List[Dict[str, Any]]) -> int:
    """
    Çok sayıda izin veya dışa açık bileşenin skoru hemen sıfırlamasını önlemek için
    tekrarlanabilir kategorilerde (İzin Kontrolü, Bileşen Güvenliği) scanner.calculate_deduction()
    tavanlı azalan kesinti mantığını uygular.
    """
    by_category: Dict[str, List[Dict[str, Any]]] = {}
    for item in findings:
        cat = item["category"]
        if cat in CAPPED_CATEGORIES:
            by_category.setdefault(cat, []).append(item)
        else:
            item["deducted_points"] = calculate_deduction(item["score_penalty"], item.get("count", 1))

    for cat, items in by_category.items():
        # En yüksek puanlı bulgu tam temel cezayı alır; ek bulgular tavanı geçmeyecek şekilde +1 ekler
        ranked = sorted(items, key=lambda x: x["score_penalty"], reverse=True)
        max_base = ranked[0]["score_penalty"]
        group_budget = calculate_deduction(max_base, len(ranked))

        first_deduct = min(ranked[0]["score_penalty"], group_budget)
        ranked[0]["deducted_points"] = first_deduct
        remaining = group_budget - first_deduct

        for item in ranked[1:]:
            if remaining > 0 and item["score_penalty"] > 0:
                item["deducted_points"] = 1
                remaining -= 1
            else:
                item["deducted_points"] = 0

    return sum(item["deducted_points"] for item in findings)


def _attr(elem: ET.Element, name: str, default: Optional[str] = None) -> Optional[str]:
    """Hem android: önekli hem öneksiz öznitelikleri güvenli şekilde okur."""
    val = elem.get(f"{{{ANDROID_NS}}}{name}")
    if val is not None:
        return val
    return elem.get(name, default)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_child(parent: ET.Element, tag_name: str) -> Optional[ET.Element]:
    for child in parent:
        if _strip_ns(child.tag) == tag_name:
            return child
    return None


def _extract_app_info(root: ET.Element) -> Dict[str, Any]:
    """Paket adı, sürüm bilgisi ve SDK seviyelerini çıkarır."""
    uses_sdk = _find_child(root, "uses-sdk")
    min_sdk_raw = _attr(uses_sdk, "minSdkVersion") if uses_sdk is not None else None
    target_sdk_raw = _attr(uses_sdk, "targetSdkVersion") if uses_sdk is not None else None

    return {
        "package_name": root.get("package") or _attr(root, "package") or "Bilinmiyor",
        "version_name": _attr(root, "versionName") or "Bilinmiyor",
        "version_code": _attr(root, "versionCode") or "Bilinmiyor",
        "min_sdk": _to_int(min_sdk_raw),
        "target_sdk": _to_int(target_sdk_raw),
    }


def _extract_permissions(root: ET.Element) -> List[str]:
    """Tüm <uses-permission> ve <uses-permission-sdk-23> izinlerini tekilleştirerek toplar."""
    perms: List[str] = []
    seen = set()
    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag in {"uses-permission", "uses-permission-sdk-23"}:
            perm_name = _attr(elem, "name")
            if perm_name and perm_name not in seen:
                seen.add(perm_name)
                perms.append(perm_name)
    return perms


def _check_application_settings(
    root: ET.Element, app_info: Dict[str, Any], findings: List[Dict[str, Any]]
) -> None:
    """<application> etiketindeki riskli geliştirici ayarlarını denetler."""
    app_elem = _find_child(root, "application")
    if app_elem is None:
        return

    # 1) android:debuggable="true"
    debuggable = (_attr(app_elem, "debuggable") or "false").lower()
    if debuggable == "true":
        findings.append(
            _make_finding(
                rule_id="MAN-001",
                name="Hata Ayıklama Modu Açık (android:debuggable=true)",
                category="Riskli Geliştirici Ayarı",
                severity="KRİTİK",
                score_penalty=20,
                owasp="MASVS-RESILIENCE-2",
                cwe="CWE-489",
                description=(
                    "Uygulama debuggable=true ayarıyla derlenmiş. Saldırganlar cihaza bağlanıp "
                    "uygulamanın belleğini okuyabilir, kod akışını değiştirebilir ve gizli verilere erişebilir."
                ),
                remediation=(
                    "Yayın (release) sürümünde AndroidManifest.xml dosyasından android:debuggable=\"true\" "
                    "ifadesini kaldırın veya build.gradle içinde debuggable false yapın."
                ),
                evidence='<application android:debuggable="true">',
            )
        )

    # 2) android:allowBackup="true" (android:dataExtractionRules kontrolü ile yanlış alarm azaltma)
    allow_backup_raw = _attr(app_elem, "allowBackup")
    data_extraction_rules = _attr(app_elem, "dataExtractionRules")
    if allow_backup_raw is None or allow_backup_raw.lower() == "true":
        if data_extraction_rules:
            # Modern Android 12+ uygulamalarında dataExtractionRules tanımlıysa yanlış alarmı azalt
            if allow_backup_raw is not None and allow_backup_raw.lower() == "true":
                findings.append(
                    _make_finding(
                        rule_id="MAN-002",
                        name="Yedekleme Açık (dataExtractionRules Tanımlı — Doğrulama Gerekli)",
                        category="Riskli Geliştirici Ayarı",
                        severity="DÜŞÜK",
                        score_penalty=4,
                        owasp="MASVS-STORAGE-2",
                        cwe="CWE-530",
                        description=(
                            f"android:allowBackup=\"true\" ayarlı ancak android:dataExtractionRules=\"{data_extraction_rules}\" "
                            "tanımlanmış. Android 12+ cihazlarda veri aktarımı bu kurallarla sınırlandırılır; "
                            "ancak Android 11 ve altı cihazlarda hassas veriler ADB ile yedeklenebilir."
                        ),
                        remediation=(
                            "Hassas dosyaların dataExtractionRules XML içinde hariç tutulduğunu doğrulayın "
                            "ve eski Android sürümleri için android:allowBackup=\"false\" veya fullBackupContent tanımlayın."
                        ),
                        evidence=(
                            f'<application android:allowBackup="true" '
                            f'android:dataExtractionRules="{data_extraction_rules}">'
                        ),
                    )
                )
        else:
            implicit_note = (
                " (açıkça false yapılmadığı için Android varsayılan olarak true kabul eder)"
                if allow_backup_raw is None
                else ""
            )
            findings.append(
                _make_finding(
                    rule_id="MAN-002",
                    name="Yedekleme Özelliği Açık (android:allowBackup=true)",
                    category="Riskli Geliştirici Ayarı",
                    severity="ORTA",
                    score_penalty=10,
                    owasp="MASVS-STORAGE-2",
                    cwe="CWE-530",
                    description=(
                        f"Uygulama verilerinin ADB yedeklemesi ile dışarı aktarılmasına izin veriliyor{implicit_note}. "
                        "Cihaza fiziksel erişimi olan bir kişi uygulamanın özel veritabanı ve oturum dosyalarını kopyalayabilir."
                    ),
                    remediation=(
                        "AndroidManifest.xml içindeki <application> etiketine android:allowBackup=\"false\" ekleyin "
                        "veya Android 12+ için güvenli android:dataExtractionRules tanımlayın."
                    ),
                    evidence=(
                        '<application android:allowBackup="true">'
                        if allow_backup_raw is not None
                        else "<application> (android:allowBackup belirtilmemiş)"
                    ),
                )
            )

    # 3) android:usesCleartextTraffic="true" (android:networkSecurityConfig kontrolü ile)
    cleartext = (_attr(app_elem, "usesCleartextTraffic") or "").lower()
    net_sec_config = _attr(app_elem, "networkSecurityConfig")
    if cleartext == "true":
        if net_sec_config:
            findings.append(
                _make_finding(
                    rule_id="MAN-003",
                    name="Şifresiz Ağ Trafiği Bayrağı Açık (networkSecurityConfig Tanımlı)",
                    category="Riskli Geliştirici Ayarı",
                    severity="ORTA",
                    score_penalty=10,
                    owasp="MASVS-NETWORK-1",
                    cwe="CWE-319",
                    description=(
                        f"android:usesCleartextTraffic=\"true\" ayarlı ancak android:networkSecurityConfig=\"{net_sec_config}\" "
                        "de tanımlanmış. Android 7.0+ (API 24+) cihazlarda networkSecurityConfig önceliklidir; "
                        "ancak yapılandırma içinde belirli alan adlarına şifresiz HTTP izni verilmiş olabilir veya "
                        "eski cihazlarda şifresiz trafik tamamen açık kalabilir."
                    ),
                    remediation=(
                        "networkSecurityConfig XML dosyasında cleartextTrafficPermitted=\"false\" olduğunu doğrulayın "
                        "ve manifestteki android:usesCleartextTraffic=\"true\" ayarını false yapın."
                    ),
                    evidence=(
                        f'<application android:usesCleartextTraffic="true" '
                        f'android:networkSecurityConfig="{net_sec_config}">'
                    ),
                )
            )
        else:
            findings.append(
                _make_finding(
                    rule_id="MAN-003",
                    name="Şifresiz Ağ Trafiğine İzin Veriliyor (usesCleartextTraffic=true)",
                    category="Riskli Geliştirici Ayarı",
                    severity="YÜKSEK",
                    score_penalty=15,
                    owasp="MASVS-NETWORK-1",
                    cwe="CWE-319",
                    description=(
                        "Uygulama HTTP gibi şifresiz ağ bağlantılarına izin veriyor. Aynı Wi-Fi ağındaki "
                        "bir saldırgan kullanıcı şifrelerini ve verilerini araya girerek (MITM) okuyabilir."
                    ),
                    remediation=(
                        "android:usesCleartextTraffic=\"false\" yapın, networkSecurityConfig ile TLS zorunlu kılın "
                        "ve tüm sunucu iletişimlerinde yalnızca HTTPS kullanın."
                    ),
                    evidence='<application android:usesCleartextTraffic="true">',
                )
            )
    elif cleartext == "" and net_sec_config is None:
        target_sdk = app_info.get("target_sdk")
        if target_sdk is not None and target_sdk < 28:
            findings.append(
                _make_finding(
                    rule_id="MAN-003B",
                    name="Eski Target SDK Nedeniyle Şifresiz Trafik Varsayılan Açık",
                    category="Riskli Geliştirici Ayarı",
                    severity="ORTA",
                    score_penalty=10,
                    owasp="MASVS-NETWORK-1",
                    cwe="CWE-319",
                    description=(
                        f"targetSdkVersion={target_sdk} (API 28'in altında) ve networkSecurityConfig tanımlı değil. "
                        "Bu durumda Android şifresiz HTTP trafiğine varsayılan olarak izin verir."
                    ),
                    remediation=(
                        "targetSdkVersion değerini güncel sürümlere yükseltin ve android:usesCleartextTraffic=\"false\" ekleyin."
                    ),
                    evidence=f"targetSdkVersion={target_sdk}, networkSecurityConfig=None",
                )
            )

    # 4) android:testOnly="true"
    test_only = (_attr(app_elem, "testOnly") or "false").lower()
    if test_only == "true":
        findings.append(
            _make_finding(
                rule_id="MAN-004",
                name="Test Modu Etkin (android:testOnly=true)",
                category="Riskli Geliştirici Ayarı",
                severity="DÜŞÜK",
                score_penalty=5,
                owasp="MASVS-CODE-2",
                cwe="CWE-489",
                description=(
                    "Uygulama yalnızca test amaçlı işaretlenmiş. Bu ayar üretim (yayın) paketlerinde bulunmamalıdır."
                ),
                remediation="Yayın paketi oluştururken android:testOnly=\"true\" ayarını kaldırın.",
                evidence='<application android:testOnly="true">',
            )
        )


def _check_sdk_settings(app_info: Dict[str, Any], findings: List[Dict[str, Any]]) -> None:
    """Eski ve güvenlik koruması zayıf SDK sürümlerini denetler."""
    min_sdk = app_info.get("min_sdk")
    target_sdk = app_info.get("target_sdk")

    if min_sdk is not None and min_sdk < 23:
        findings.append(
            _make_finding(
                rule_id="MAN-005",
                name=f"Çok Eski Minimum Android Sürümü (minSdkVersion={min_sdk})",
                category="SDK ve Platform Güvenliği",
                severity="ORTA",
                score_penalty=8,
                owasp="MASVS-PLATFORM-1",
                cwe="CWE-1104",
                description=(
                    f"Uygulama Android API {min_sdk} gibi güvenlik güncellemeleri sona ermiş eski sürümleri destekliyor. "
                    "API 23 öncesi cihazlarda çalışma zamanı izin kontrolü (runtime permissions) bulunmaz."
                ),
                remediation="Uygulamanın minSdkVersion değerini en az 23 (önerilen: 26+) seviyesine yükseltin.",
                evidence=f"minSdkVersion={min_sdk}",
            )
        )

    # Güncel Google Play gereksinimi: API 35+ (Android 15/16)
    if target_sdk is not None and target_sdk < 35:
        findings.append(
            _make_finding(
                rule_id="MAN-006",
                name=f"Güncel Olmayan Hedef Android Sürümü (targetSdkVersion={target_sdk})",
                category="SDK ve Platform Güvenliği",
                severity="DÜŞÜK",
                score_penalty=5,
                owasp="MASVS-PLATFORM-1",
                cwe="CWE-1104",
                description=(
                    f"targetSdkVersion={target_sdk} güncel Android ve Google Play güvenlik kısıtlamalarını "
                    "(zorunlu android:exported bildirimi, daha güvenli Intent/arka plan servis kuralları vb.) tam karşılamıyor."
                ),
                remediation=(
                    "targetSdkVersion değerini güncel Android ve Google Play gereksinimlerine uygun "
                    "sürüme (API 35+) yükseltin."
                ),
                evidence=f"targetSdkVersion={target_sdk}",
            )
        )


def _check_exported_components(
    root: ET.Element, app_info: Dict[str, Any], findings: List[Dict[str, Any]]
) -> Dict[str, List[str]]:
    """
    Dışa açık (exported) ve izinle korunmayan Activity, Service, Receiver ve Provider
    bileşenlerini sabit ID'lerle tespit eder.
    """
    app_elem = _find_child(root, "application")
    summary: Dict[str, List[str]] = {
        "exported_activities": [],
        "exported_services": [],
        "exported_receivers": [],
        "exported_providers": [],
    }
    if app_elem is None:
        return summary

    min_sdk = app_info.get("min_sdk")
    component_map = {
        "activity": ("exported_activities", "Activity", "ORTA", 8),
        "activity-alias": ("exported_activities", "Activity", "ORTA", 8),
        "service": ("exported_services", "Service", "YÜKSEK", 10),
        "receiver": ("exported_receivers", "BroadcastReceiver", "ORTA", 8),
        "provider": ("exported_providers", "ContentProvider", "YÜKSEK", 12),
    }

    for child in app_elem:
        tag = _strip_ns(child.tag)
        if tag not in component_map:
            continue

        key, label, severity, penalty = component_map[tag]
        comp_name = _attr(child, "name") or "(isimsiz bileşen)"
        exported_attr = _attr(child, "exported")
        permission_attr = _attr(child, "permission")
        read_perm_attr = _attr(child, "readPermission") if tag == "provider" else None
        write_perm_attr = _attr(child, "writePermission") if tag == "provider" else None
        has_intent_filter = any(_strip_ns(c.tag) == "intent-filter" for c in child)
        is_launcher = _is_main_launcher(child)

        # Dışa açıklık durumunu ve nedenini belirle
        export_reason = ""
        if exported_attr is not None:
            is_exported = exported_attr.lower() == "true"
            export_reason = "explicit"
        elif has_intent_filter:
            is_exported = True
            export_reason = "implicit_intent_filter"
        elif tag == "provider" and min_sdk is not None and min_sdk <= 16:
            # Android API <= 16'da android:exported belirtilmeyen ContentProvider varsayılan açıktır
            is_exported = True
            export_reason = "implicit_provider_legacy_sdk"
        else:
            is_exported = False

        if not is_exported:
            continue

        summary[key].append(comp_name)
        if is_launcher:
            continue

        # İzin koruması değerlendirmesi (provider için readPermission & writePermission dahil)
        if tag == "provider":
            fully_protected = bool(permission_attr) or (bool(read_perm_attr) and bool(write_perm_attr))
            partially_protected = (not fully_protected) and (bool(read_perm_attr) or bool(write_perm_attr))
        else:
            fully_protected = bool(permission_attr)
            partially_protected = False

        if fully_protected:
            continue

        # v1-v2 diff uyumlu sabit bileşen ID'si (örn. MAN-EXP-ACTIVITY-AdminSecretActivity)
        rule_id = _build_stable_component_id(tag, comp_name)

        # Gerçek XML etiket adı ve exported nedenine göre doğru kanıt metni
        if export_reason == "explicit":
            evidence = f'<{tag} android:name="{comp_name}" android:exported="true" />'
        elif export_reason == "implicit_intent_filter":
            evidence = (
                f'<{tag} android:name="{comp_name}"> '
                "(android:exported belirtilmemiş, intent-filter nedeniyle varsayılan açık)"
            )
        else:
            evidence = (
                f'<{tag} android:name="{comp_name}"> '
                f"(minSdk={min_sdk}<=16 ve android:exported belirtilmemiş, varsayılan açık)"
            )

        if partially_protected:
            missing_side = "android:writePermission" if read_perm_attr else "android:readPermission"
            desc = (
                f"'{comp_name}' adlı {label} bileşeni dış uygulamalara açık ancak yalnızca kısmi izin "
                f"korumasına sahip ({missing_side} tanımlanmamış). Diğer uygulamalar korumasız yönden "
                "veri okuyabilir veya değiştirebilir."
            )
            eff_severity = "ORTA"
            eff_penalty = max(6, penalty - 4)
        else:
            desc = (
                f"'{comp_name}' adlı {label} bileşeni dış uygulamalara açık "
                "ancak herhangi bir izin koruması (android:permission"
                + (" / readPermission / writePermission" if tag == "provider" else "")
                + ") tanımlanmamış. Diğer zararlı uygulamalar bu bileşeni doğrudan tetikleyebilir "
                "veya verilerine erişebilir."
            )
            eff_severity = severity
            eff_penalty = penalty

        findings.append(
            _make_finding(
                rule_id=rule_id,
                name=f"Korumasız Dışa Açık {label} ({comp_name.split('.')[-1]})",
                category="Bileşen Güvenliği",
                severity=eff_severity,
                score_penalty=eff_penalty,
                owasp="MASVS-PLATFORM-1",
                cwe="CWE-926",
                description=desc,
                remediation=(
                    "Bileşenin başka uygulamalar tarafından çağrılması gerekmiyorsa android:exported=\"false\" yapın; "
                    "gerekiyorsa özel bir android:permission"
                    + (" (veya hem readPermission hem writePermission)" if tag == "provider" else "")
                    + " ile koruyun."
                ),
                evidence=evidence,
            )
        )

    return summary


def _build_stable_component_id(xml_tag: str, comp_name: str) -> str:
    """
    Bileşen sırasına bağlı olmayan sabit ID üretir.
    Örn: ('activity', '.AdminSecretActivity') -> 'MAN-EXP-ACTIVITY-AdminSecretActivity'
    """
    tag_part = xml_tag.upper().replace("-", "_")
    cleaned = comp_name.lstrip(".")
    safe_name = re.sub(r"[^A-Za-z0-9_]+", "_", cleaned).strip("_") or "UNNAMED"
    return f"MAN-EXP-{tag_part}-{safe_name}"


def _is_main_launcher(elem: ET.Element) -> bool:
    """Bir Activity'nin uygulamanın ana giriş (MAIN + LAUNCHER) ekranı olup olmadığını kontrol eder."""
    for child in elem:
        if _strip_ns(child.tag) != "intent-filter":
            continue
        has_main = False
        has_launcher = False
        for sub in child:
            sub_tag = _strip_ns(sub.tag)
            sub_name = _attr(sub, "name") or ""
            if sub_tag == "action" and sub_name == "android.intent.action.MAIN":
                has_main = True
            if sub_tag == "category" and sub_name == "android.intent.category.LAUNCHER":
                has_launcher = True
        if has_main and has_launcher:
            return True
    return False


def _make_finding(
    rule_id: str,
    name: str,
    category: str,
    severity: str,
    score_penalty: int,
    owasp: str,
    cwe: str,
    description: str,
    remediation: str,
    evidence: str,
) -> Dict[str, Any]:
    """scanner.py, 2. Ekip ve 3. Ekip ile tam uyumlu standart bulgu sözlüğü oluşturur."""
    return {
        "id": rule_id,
        "name": name,
        "category": category,
        "severity": severity,
        "score_penalty": score_penalty,
        "deducted_points": score_penalty,
        "owasp": owasp,
        "cwe": cwe,
        "count": 1,
        "evidences": [evidence],
        "evidence": evidence,  # Geriye dönük uyumluluk
        "description": description,
        "remediation": remediation,
    }


def _to_int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value, 0)
    except (ValueError, TypeError):
        return None
