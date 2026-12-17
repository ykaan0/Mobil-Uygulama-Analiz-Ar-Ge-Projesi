"""
AndroidManifest.xml İzin Kontrolü ve Riskli Ayar Analiz Modülü (1. Ekip — Kişi B)

Görevleri:
1. Çözümlenmiş veya ham (AXML / AAB Protobuf / düz XML) AndroidManifest.xml dosyasını okur.
2. Uygulama kimlik bilgilerini (paket adı, sürüm, SDK seviyeleri) çıkarır.
3. İstenen tüm Android izinlerini listeler, yüksek riskli / gereksiz olabilecek izinleri belirler.
4. Riskli geliştirici ayarlarını (debuggable, allowBackup, usesCleartextTraffic, testOnly,
   korumasız exported bileşenler ve eski SDK hedefleri) tespit eder.
5. 2. Ekip ve 3. Ekip'in beklediği standart JSON formatında (OWASP kodu, Türkçe açıklama,
   çözüm önerisi, risk seviyesi ve puan cezası ile) rapor üretir.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .axml_decoder import ANDROID_NS, decode_manifest_bytes

# Riskli / hassas Android izinleri kataloğu
# Format: permission_name -> (id, başlık, seviye, puan_cezası, owasp, açıklama, çözüm)
DANGEROUS_PERMISSIONS: Dict[str, Tuple[str, str, str, int, str, str, str]] = {
    "android.permission.READ_SMS": (
        "PERM-001",
        "SMS Okuma İzni (READ_SMS)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "Uygulama cihazdaki tüm SMS mesajlarını (banka doğrulama kodları dahil) okuyabilir.",
        "Uygulamanın temel işlevi mesajlaşma değilse bu izni kaldırın; OTP doğrulaması için SMS Retriever API kullanın.",
    ),
    "android.permission.RECEIVE_SMS": (
        "PERM-002",
        "Gelen SMS Dinleme İzni (RECEIVE_SMS)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "Uygulama gelen SMS mesajlarını gerçek zamanlı olarak yakalayabilir.",
        "Gerekli değilse izni manifest dosyasından kaldırın.",
    ),
    "android.permission.SEND_SMS": (
        "PERM-003",
        "SMS Gönderme İzni (SEND_SMS)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "Uygulama kullanıcının bilgisi olmadan ücretli veya istenmeyen SMS gönderebilir.",
        "Uygulama içinden doğrudan SMS göndermek yerine sistemin SMS uygulamasını Intent ile açın.",
    ),
    "android.permission.READ_CONTACTS": (
        "PERM-004",
        "Rehber Okuma İzni (READ_CONTACTS)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "Uygulama kullanıcının telefon rehberindeki kişi bilgilerine erişebilir.",
        "Yalnızca tek bir kişi seçimi gerekiyorsa tüm rehber izni yerine sistem kişi seçicisini (Intent) kullanın.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "PERM-005",
        "Hassas Konum İzni (ACCESS_FINE_LOCATION)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "Uygulama GPS üzerinden kullanıcının tam konumunu takip edebilir.",
        "Tam konum şart değilse daha düşük hassasiyetli ACCESS_COARSE_LOCATION iznini tercih edin.",
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "PERM-006",
        "Arka Planda Konum İzni (ACCESS_BACKGROUND_LOCATION)",
        "YÜKSEK",
        10,
        "MASVS-PRIVACY-1",
        "Uygulama kapalıyken veya arka plandayken dahi kullanıcının konumunu izleyebilir.",
        "Arka planda sürekli konum takibi zorunlu değilse bu izni kesinlikle kaldırın.",
    ),
    "android.permission.RECORD_AUDIO": (
        "PERM-007",
        "Mikrofon Kayıt İzni (RECORD_AUDIO)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "Uygulama cihazın mikrofonunu kullanarak ses kaydı alabilir.",
        "Sesli özellik kullanılmıyorsa izni kaldırın; kullanılıyorsa yalnızca ihtiyaç anında çalışma zamanında isteyin.",
    ),
    "android.permission.CAMERA": (
        "PERM-008",
        "Kamera Erişim İzni (CAMERA)",
        "ORTA",
        5,
        "MASVS-PRIVACY-1",
        "Uygulama cihazın kamerasına doğrudan erişim talep ediyor.",
        "Sadece fotoğraf çekimi gerekiyorsa CAMERA izni yerine sistem kamera uygulamasını Intent ile çağırın.",
    ),
    "android.permission.READ_CALL_LOG": (
        "PERM-009",
        "Arama Geçmişi Okuma İzni (READ_CALL_LOG)",
        "YÜKSEK",
        10,
        "MASVS-PRIVACY-1",
        "Uygulama kullanıcının tüm gelen ve giden arama kayıtlarını okuyabilir.",
        "Telefon/arama uygulaması geliştirmiyorsanız bu izni kaldırın.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "PERM-010",
        "Telefon Durumu ve Kimlik İzni (READ_PHONE_STATE)",
        "ORTA",
        5,
        "MASVS-PRIVACY-1",
        "Uygulama cihaz kimlik bilgilerine (IMEI/IMSI vb.) ve çağrı durumuna erişebilir.",
        "Cihaz takibi için kalıcı donanım kimliği yerine sıfırlanabilir uygulama içi kimlik (UUID) kullanın.",
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "PERM-011",
        "Harici Depolama Yazma İzni (WRITE_EXTERNAL_STORAGE)",
        "ORTA",
        6,
        "MASVS-STORAGE-1",
        "Uygulama diğer uygulamaların da okuyabileceği paylaşımlı depolama alanına dosya yazabilir.",
        "Hassas verileri yalnızca uygulamanın kendi özel dahili depolama alanında (Internal Storage) veya Scoped Storage ile saklayın.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "PERM-012",
        "Diğer Uygulamaların Üzerinde Gösterme İzni (SYSTEM_ALERT_WINDOW)",
        "YÜKSEK",
        10,
        "MASVS-PLATFORM-1",
        "Bu izin diğer uygulamaların üzerine sahte ekran çizme (Tapjacking/Overlay) riski taşır.",
        "Kesinlikle gerekli değilse manifest dosyasından kaldırın.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "PERM-013",
        "Uygulama Kurma İzni (REQUEST_INSTALL_PACKAGES)",
        "YÜKSEK",
        12,
        "MASVS-PLATFORM-1",
        "Uygulama cihaz dışından yeni APK paketleri yüklenmesini tetikleyebilir.",
        "Uygulama mağazası veya kurumsal dağıtım aracı değilse bu izni kaldırın.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "PERM-014",
        "Tüm Yüklü Uygulamaları Listeleme İzni (QUERY_ALL_PACKAGES)",
        "ORTA",
        6,
        "MASVS-PRIVACY-1",
        "Uygulama cihazda yüklü tüm diğer uygulamaların listesini görebilir.",
        "Tüm paketleri sorgulamak yerine manifest içinde yalnızca etkileşim kurulan uygulamaları <queries> etiketiyle belirtin.",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "PERM-015",
        "Tüm Dosyalara Tam Erişim İzni (MANAGE_EXTERNAL_STORAGE)",
        "YÜKSEK",
        10,
        "MASVS-STORAGE-1",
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
            rule_id, name, severity, penalty, owasp, desc, rem = DANGEROUS_PERMISSIONS[perm]
            findings.append(
                _make_finding(
                    rule_id=rule_id,
                    name=name,
                    category="İzin Kontrolü",
                    severity=severity,
                    score_penalty=penalty,
                    owasp=owasp,
                    description=desc,
                    remediation=rem,
                    evidence=f'<uses-permission android:name="{perm}" />',
                )
            )

    # 2) Riskli geliştirici ayarları (<application> ve <uses-sdk>)
    _check_application_settings(root, app_info, findings)
    _check_sdk_settings(app_info, findings)

    # 3) Dışa açık (exported) bileşen kontrolü
    components_summary = _check_exported_components(root, findings)

    # 4) Güvenlik puanı hesaplama (100 üzerinden, en az 0)
    total_penalty = sum(item["score_penalty"] for item in findings)
    security_score = max(0, 100 - total_penalty)

    severity_counts = {"KRİTİK": 0, "YÜKSEK": 0, "ORTA": 0, "DÜŞÜK": 0}
    for item in findings:
        sev = item["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "app_info": app_info,
        "security_score": security_score,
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

    # 2) android:allowBackup="true" (veya hiç belirtilmemişse Android'de varsayılan olarak true'dur)
    allow_backup_raw = _attr(app_elem, "allowBackup")
    if allow_backup_raw is None or allow_backup_raw.lower() == "true":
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
                description=(
                    f"Uygulama verilerinin ADB yedeklemesi ile dışarı aktarılmasına izin veriliyor{implicit_note}. "
                    "Cihaza fiziksel erişimi olan bir kişi uygulamanın özel veritabanı ve oturum dosyalarını kopyalayabilir."
                ),
                remediation=(
                    "AndroidManifest.xml içindeki <application> etiketine android:allowBackup=\"false\" ekleyin "
                    "veya Android 12+ için güvenli dataExtractionRules tanımlayın."
                ),
                evidence=(
                    '<application android:allowBackup="true">'
                    if allow_backup_raw is not None
                    else "<application> (android:allowBackup belirtilmemiş)"
                ),
            )
        )

    # 3) android:usesCleartextTraffic="true"
    cleartext = (_attr(app_elem, "usesCleartextTraffic") or "").lower()
    net_sec_config = _attr(app_elem, "networkSecurityConfig")
    if cleartext == "true":
        findings.append(
            _make_finding(
                rule_id="MAN-003",
                name="Şifresiz Ağ Trafiğine İzin Veriliyor (usesCleartextTraffic=true)",
                category="Riskli Geliştirici Ayarı",
                severity="YÜKSEK",
                score_penalty=15,
                owasp="MASVS-NETWORK-1",
                description=(
                    "Uygulama HTTP gibi şifresiz ağ bağlantılarına izin veriyor. Aynı Wi-Fi ağındaki "
                    "bir saldırgan kullanıcı şifrelerini ve verilerini araya girerek (MITM) okuyabilir."
                ),
                remediation=(
                    "android:usesCleartextTraffic=\"false\" yapın ve tüm sunucu iletişimlerinde yalnızca HTTPS (TLS) kullanın."
                ),
                evidence='<application android:usesCleartextTraffic="true">',
            )
        )
    elif cleartext == "" and net_sec_config is None:
        # Android 8.1 (API 27) ve altı hedefleyen uygulamalarda cleartext varsayılan olarak açıktır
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
                description=(
                    f"Uygulama Android API {min_sdk} gibi güvenlik güncellemeleri sona ermiş eski sürümleri destekliyor. "
                    "API 23 öncesi cihazlarda çalışma zamanı izin kontrolü (runtime permissions) bulunmaz."
                ),
                remediation="Uygulamanın minSdkVersion değerini en az 23 (önerilen: 26+) seviyesine yükseltin.",
                evidence=f"minSdkVersion={min_sdk}",
            )
        )

    if target_sdk is not None and target_sdk < 31:
        findings.append(
            _make_finding(
                rule_id="MAN-006",
                name=f"Güncel Olmayan Hedef Android Sürümü (targetSdkVersion={target_sdk})",
                category="SDK ve Platform Güvenliği",
                severity="DÜŞÜK",
                score_penalty=5,
                owasp="MASVS-PLATFORM-1",
                description=(
                    f"targetSdkVersion={target_sdk} güncel Android güvenlik kısıtlamalarından "
                    "(zorunlu android:exported bildirimi, gelişmiş izin korumaları vb.) yararlanamıyor."
                ),
                remediation="targetSdkVersion değerini güncel Android sürümüne (API 33+) yükseltin.",
                evidence=f"targetSdkVersion={target_sdk}",
            )
        )


def _check_exported_components(
    root: ET.Element, findings: List[Dict[str, Any]]
) -> Dict[str, List[str]]:
    """
    Dışa açık (exported=true) ve izinle korunmayan Activity, Service, Receiver ve Provider
    bileşenlerini tespit eder. Ana başlatıcı (MAIN/LAUNCHER) ekranı hariç tutar.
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

    component_map = {
        "activity": ("exported_activities", "Activity", "ORTA", 8),
        "activity-alias": ("exported_activities", "Activity", "ORTA", 8),
        "service": ("exported_services", "Service", "YÜKSEK", 10),
        "receiver": ("exported_receivers", "BroadcastReceiver", "ORTA", 8),
        "provider": ("exported_providers", "ContentProvider", "YÜKSEK", 12),
    }

    unprotected_components: List[Tuple[str, str, str, int]] = []

    for child in app_elem:
        tag = _strip_ns(child.tag)
        if tag not in component_map:
            continue

        key, label, severity, penalty = component_map[tag]
        comp_name = _attr(child, "name") or "(isimsiz bileşen)"
        exported_attr = _attr(child, "exported")
        permission_attr = _attr(child, "permission")
        has_intent_filter = any(_strip_ns(c.tag) == "intent-filter" for c in child)
        is_launcher = _is_main_launcher(child)

        # Açıkça exported="true" ise veya intent-filter olup exported belirtilmemişse dışa açıktır
        is_exported = (
            exported_attr.lower() == "true"
            if exported_attr is not None
            else has_intent_filter
        )

        if is_exported:
            summary[key].append(comp_name)
            # Ana başlatıcı ekran (LAUNCHER) mecburen exported olur; izinle korunuyorsa risk azalır
            if not is_launcher and not permission_attr:
                unprotected_components.append((label, comp_name, severity, penalty))

    for idx, (label, comp_name, severity, penalty) in enumerate(unprotected_components, start=1):
        findings.append(
            _make_finding(
                rule_id=f"MAN-EXP-{idx:02d}",
                name=f"Korumasız Dışa Açık {label} ({comp_name.split('.')[-1]})",
                category="Bileşen Güvenliği",
                severity=severity,
                score_penalty=penalty,
                owasp="MASVS-PLATFORM-1",
                description=(
                    f"'{comp_name}' adlı {label} bileşeni dış uygulamalara açık (exported=true) "
                    "ancak herhangi bir android:permission koruması tanımlanmamış. Diğer zararlı uygulamalar "
                    "bu bileşeni doğrudan tetikleyebilir veya verilerine erişebilir."
                ),
                remediation=(
                    "Bileşenin başka uygulamalar tarafından çağrılması gerekmiyorsa android:exported=\"false\" yapın; "
                    "gerekiyorsa özel bir android:permission (signature seviyesi) ile koruyun."
                ),
                evidence=f'<{label.lower()} android:name="{comp_name}" android:exported="true" />',
            )
        )

    return summary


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
    description: str,
    remediation: str,
    evidence: str,
) -> Dict[str, Any]:
    """2. Ekip ve 3. Ekip ile tam uyumlu standart bulgu sözlüğü oluşturur."""
    return {
        "id": rule_id,
        "name": name,
        "category": category,
        "severity": severity,
        "score_penalty": score_penalty,
        "owasp": owasp,
        "description": description,
        "remediation": remediation,
        "evidence": evidence,
    }


def _to_int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value, 0)
    except (ValueError, TypeError):
        return None
