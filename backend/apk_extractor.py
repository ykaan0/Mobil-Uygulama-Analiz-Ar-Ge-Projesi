"""APK Metadata, İzin ve 3 Katmanlı Veri Çıkarım Modülü (1. Ekip — Kişi A).

Bu modül Androguard kütüphanesini kullanarak yüklenen .apk dosyasından:
1. Uygulama kimlik kartını (paket adı, uygulama adı, sürüm, hedef SDK) ve izin listesini,
2. B Kişisinin `run_scan()` motorunun tarayacağı 3 katmanlı veriyi çıkarır:
   - `manifest` (str): Okunabilir XML metnine dönüştürülmüş AndroidManifest.xml
   - `resources` (list[str]): resources.arsc ve strings.xml kaynak metin sabitleri
   - `code` (list[str]): .dex dosyalarındaki metin sabitleri (strings) ve
     çağrılan Android/Java sınıf/metot imzaları
"""

from __future__ import annotations

import logging
import zipfile
from pathlib import Path
from typing import Any

from lxml import etree

# Androguard 4.x ve 3.x sürümleriyle uyumlu içe aktarım
try:
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    try:
        from androguard.util import set_log

        set_log("ERROR")
    except Exception:
        pass
except ImportError:
    try:
        from androguard.core.bytecodes.apk import APK  # type: ignore[no-redef]
        from androguard.core.bytecodes.dvm import DalvikVMFormat as DEX  # type: ignore[no-redef]
    except ImportError:
        APK = None  # type: ignore[assignment]
        DEX = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# Kaynak dosyalarından ek olarak okunabilecek düz metin uzantıları (res/raw, assets vb.)
_RESOURCE_TEXT_EXTENSIONS = (".xml", ".json", ".properties", ".txt", ".cfg", ".ini", ".yml", ".yaml")
_MAX_EXTRA_RESOURCE_FILE_BYTES = 2 * 1024 * 1024  # Dosya başına 2 MB
_MAX_TOTAL_EXTRA_RESOURCE_BYTES = 20 * 1024 * 1024  # Tüm ek kaynak dosyaları için toplam 20 MB

_SMALI_PRIMITIVE_TYPES: dict[str, str] = {
    "V": "void",
    "Z": "boolean",
    "B": "byte",
    "S": "short",
    "C": "char",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}


class InvalidAPKError(ValueError):
    """Geçersiz, bozuk veya .apk formatına uymayan dosyalar için fırlatılır."""


def _smali_type_to_java(descriptor: str, short_name: bool = False) -> str:
    """Smali tip tanımını okunabilir Java tip adına dönüştürür.

    Örnek:
        "Landroid/util/Log;" -> "android.util.Log" (short_name=True ise "Log")
        "[Ljava/lang/String;" -> "java.lang.String[]"
        "I" -> "int"
    """
    if not descriptor:
        return ""

    array_dims = 0
    idx = 0
    while idx < len(descriptor) and descriptor[idx] == "[":
        array_dims += 1
        idx += 1

    base = descriptor[idx:]
    if base in _SMALI_PRIMITIVE_TYPES:
        java_type = _SMALI_PRIMITIVE_TYPES[base]
    elif base.startswith("L") and base.endswith(";"):
        java_type = base[1:-1].replace("/", ".")
        if short_name and "." in java_type:
            java_type = java_type.rsplit(".", 1)[-1]
    else:
        java_type = base.replace("/", ".")

    return java_type + ("[]" * array_dims)


def _parse_smali_params(descriptor: str) -> str:
    """Smali metot imzasının parametre kısmını okunabilir Java parametre listesine çevirir.

    Örnek: "(Ljava/lang/String;I)V" -> "String, int"
    """
    if not descriptor or "(" not in descriptor or ")" not in descriptor:
        return ""

    param_str = descriptor[descriptor.find("(") + 1 : descriptor.find(")")]
    params: list[str] = []
    i = 0
    length = len(param_str)

    while i < length:
        start = i
        while i < length and param_str[i] == "[":
            i += 1
        if i >= length:
            break

        ch = param_str[i]
        if ch == "L":
            end = param_str.find(";", i)
            if end == -1:
                break
            token = param_str[start : end + 1]
            i = end + 1
        else:
            token = param_str[start : i + 1]
            i += 1

        params.append(_smali_type_to_java(token, short_name=True))

    return ", ".join(params)


def _validate_apk_archive(apk_path: Path) -> None:
    """Dosyanın geçerli bir APK (AndroidManifest.xml içeren ZIP) olduğunu doğrular."""
    if not apk_path.exists() or not apk_path.is_file():
        raise InvalidAPKError("APK dosyası bulunamadı.")

    if apk_path.stat().st_size == 0:
        raise InvalidAPKError("Yüklenen APK dosyası boş.")

    if not zipfile.is_zipfile(apk_path):
        raise InvalidAPKError("Geçersiz dosya: yüklenen dosya geçerli bir APK/ZIP arşivi değil.")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" not in names:
                raise InvalidAPKError(
                    "Geçersiz APK: arşiv içinde AndroidManifest.xml bulunamadı "
                    "(sıradan bir .zip dosyası yüklenmiş olabilir)."
                )
    except zipfile.BadZipFile as exc:
        raise InvalidAPKError(f"Bozuk APK arşivi: {exc}") from exc


def _safe_apk_call(getter: Any, field_name: str, default: Any = "") -> Any:
    """Tek bir Androguard çağrısını güvenle çalıştırır; hata olursa tüm analizi durdurmaz."""
    try:
        value = getter()
        return default if value is None else value
    except Exception as exc:
        logger.warning("APK metadata alanı okunamadı (%s): %s", field_name, exc)
        return default


def _extract_app_metadata(apk: Any) -> tuple[dict[str, str], list[str]]:
    """APK'nın kimlik kartını (Uygulama Künyesi) ve talep ettiği izinleri çıkarır."""
    def _safe_str(val: Any) -> str:
        return "" if val is None else str(val).strip()

    app_info = {
        "package_name": _safe_str(_safe_apk_call(apk.get_package, "package_name")),
        "app_name": _safe_str(_safe_apk_call(apk.get_app_name, "app_name")),
        "version_name": _safe_str(_safe_apk_call(apk.get_androidversion_name, "version_name")),
        "version_code": _safe_str(_safe_apk_call(apk.get_androidversion_code, "version_code")),
        "target_sdk": _safe_str(_safe_apk_call(apk.get_target_sdk_version, "target_sdk")),
        "min_sdk": _safe_str(_safe_apk_call(apk.get_min_sdk_version, "min_sdk")),
    }

    raw_permissions = _safe_apk_call(apk.get_permissions, "permissions", default=[]) or []
    permissions = sorted({str(p).strip() for p in raw_permissions if p})

    return app_info, permissions


def _extract_manifest_xml(apk: Any) -> str:
    """İkili (AXML) formatındaki AndroidManifest.xml dosyasını okunabilir XML metnine çevirir."""
    try:
        manifest_elem = apk.get_android_manifest_xml()
        if manifest_elem is not None:
            xml_text = etree.tostring(manifest_elem, encoding="unicode", pretty_print=True)
            if xml_text:
                return xml_text
    except Exception as exc:
        logger.warning("get_android_manifest_xml başarısız oldu, AXML yedeği deneniyor: %s", exc)

    try:
        axml = apk.get_android_manifest_axml()
        if axml is not None:
            raw_xml = axml.get_xml()
            if isinstance(raw_xml, bytes):
                return raw_xml.decode("utf-8", errors="replace")
            if isinstance(raw_xml, str):
                return raw_xml
    except Exception as exc:
        logger.warning("AXML manifest dönüşümü başarısız oldu: %s", exc)

    return ""


def _parse_strings_xml_bytes(xml_content: bytes | str) -> list[str]:
    """Androguard'dan dönen strings.xml çıktısını ayrıştırıp `isim=değer` satırları üretir."""
    results: list[str] = []
    if not xml_content:
        return results

    raw_bytes = xml_content.encode("utf-8") if isinstance(xml_content, str) else xml_content
    parser = etree.XMLParser(recover=True, resolve_entities=False)
    try:
        root = etree.fromstring(raw_bytes, parser=parser)
    except Exception:
        return results

    if root is None:
        return results

    for elem in root.iter():
        text = (elem.text or "").strip()
        if not text:
            continue
        name = elem.attrib.get("name", "").strip()
        if name:
            results.append(f"{name}={text}")
        else:
            results.append(text)

    return results


def _extract_resources(apk: Any, apk_path: Path) -> list[str]:
    """resources.arsc, strings.xml ve metin tabanlı kaynak dosyalarındaki sabitleri çıkarır."""
    collected: list[str] = []

    # 1. resources.arsc & strings.xml (Androguard ARSCParser)
    try:
        arsc = apk.get_android_resources()
    except Exception as exc:
        logger.warning("resources.arsc okunamadı: %s", exc)
        arsc = None

    if arsc is not None:
        # Paket bazlı strings.xml çözümlemesi
        try:
            packages = arsc.get_packages_names() or []
        except Exception:
            packages = []

        for pkg in packages:
            try:
                strings_xml = arsc.get_string_resources(pkg)
                collected.extend(_parse_strings_xml_bytes(strings_xml))
            except Exception as exc:
                logger.debug("Paket (%s) için strings.xml çözümlenemedi: %s", pkg, exc)

        # ARSC ana string havuzundaki (stringpool_main) tüm düz metinler
        try:
            string_pool = getattr(arsc, "stringpool_main", None)
            if string_pool is not None and hasattr(string_pool, "get_strings"):
                for item in string_pool.get_strings() or []:
                    if isinstance(item, bytes):
                        item = item.decode("utf-8", errors="ignore")
                    if isinstance(item, str):
                        cleaned = item.strip()
                        if cleaned:
                            collected.append(cleaned)
        except Exception as exc:
            logger.debug("ARSC string havuzu okunamadı: %s", exc)

    # 2. assets/ ve res/raw/ altındaki düz metin dosyaları (örn. google-services.json, config)
    try:
        total_extra_bytes = 0
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size == 0 or info.file_size > _MAX_EXTRA_RESOURCE_FILE_BYTES:
                    continue
                lower_name = info.filename.lower()
                if not (lower_name.startswith("assets/") or lower_name.startswith("res/raw/")):
                    continue
                if not lower_name.endswith(_RESOURCE_TEXT_EXTENSIONS):
                    continue
                if total_extra_bytes + info.file_size > _MAX_TOTAL_EXTRA_RESOURCE_BYTES:
                    logger.warning(
                        "Ek kaynak dosyaları için toplam boyut sınırı (%d MB) aşıldı, kalan dosyalar atlanıyor.",
                        _MAX_TOTAL_EXTRA_RESOURCE_BYTES // (1024 * 1024),
                    )
                    break
                total_extra_bytes += info.file_size
                try:
                    raw = zf.read(info.filename)
                    # İkili (binary) dosyaları atla
                    if b"\x00" in raw[:1024]:
                        continue
                    text = raw.decode("utf-8", errors="ignore")
                    for line in text.splitlines():
                        cleaned = line.strip()
                        if cleaned:
                            collected.append(cleaned)
                except Exception:
                    continue
    except Exception as exc:
        logger.debug("Ek kaynak dosyaları taranırken hata oluştu: %s", exc)

    # Sırayı koruyarak tekrarları temizle
    return list(dict.fromkeys(collected))


def _format_method_entry(smali_class: str, method_name: str, descriptor: str) -> str:
    """Metot referansını hem Java hem Smali kurallarıyla eşleşecek biçimde formatlar.

    Örnek çıktı:
        "android.util.Log.d(String, String) | Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"
    """
    java_class = _smali_type_to_java(smali_class, short_name=False)
    java_params = _parse_smali_params(descriptor)
    return f"{java_class}.{method_name}({java_params}) | {smali_class}->{method_name}{descriptor}"


def _extract_method_signatures_from_dex(dex: Any) -> list[str]:
    """Tek bir DEX dosyasındaki TÜM tanımlı ve çağrılan sınıf/metot imzalarını çıkarır.

    Not: `Log.d()`, `MessageDigest.getInstance()` gibi harici Android/Java SDK çağrıları
    DEX'in `TYPE_METHOD_ID_ITEM` tablosunda tutulur. Bu tabloyu okumak, harici API çağrılarının
    hiçbirinin kaçırılmamasını sağlar.
    """
    signatures: list[str] = []

    # 1. DEX Method ID Tablosu (çağrılan tüm harici + dahili Android/Java metotları)
    extracted_via_method_ids = False
    try:
        map_list = getattr(dex, "map_list", None)
        method_id_section = map_list.get_item_type("TYPE_METHOD_ID_ITEM") if map_list else None
        if method_id_section is not None:
            items = method_id_section.get_obj() if hasattr(method_id_section, "get_obj") else method_id_section
            for item in items or []:
                try:
                    if hasattr(item, "get_class_name") and hasattr(item, "get_name"):
                        cls_name = str(item.get_class_name() or "")
                        m_name = str(item.get_name() or "")
                        desc = str(item.get_descriptor() or "") if hasattr(item, "get_descriptor") else ""
                    elif hasattr(item, "get_triple"):
                        cls_name, m_name, desc = item.get_triple()
                        cls_name, m_name, desc = str(cls_name), str(m_name), str(desc)
                    else:
                        continue

                    if cls_name and m_name:
                        signatures.append(_format_method_entry(cls_name, m_name, desc))
                        extracted_via_method_ids = True
                except Exception:
                    continue
    except Exception as exc:
        logger.debug("TYPE_METHOD_ID_ITEM okunamadı, yedek yöntem kullanılıyor: %s", exc)

    # 2. Yedek / Tamamlayıcı: DEX içinde tanımlı metotlar (dex.get_methods())
    if not extracted_via_method_ids:
        try:
            for method in dex.get_methods() or []:
                cls_name = str(method.get_class_name() or "")
                m_name = str(method.get_name() or "")
                desc = str(method.get_descriptor() or "")
                if cls_name and m_name:
                    signatures.append(_format_method_entry(cls_name, m_name, desc))
        except Exception as exc:
            logger.debug("dex.get_methods() okunamadı: %s", exc)

    # 3. DEX içinde tanımlı sınıf adları
    try:
        for cls in dex.get_classes() or []:
            smali_cls = str(cls.get_name() or "")
            if smali_cls:
                java_cls = _smali_type_to_java(smali_cls, short_name=False)
                signatures.append(f"{java_cls} | {smali_cls}")
    except Exception as exc:
        logger.debug("dex.get_classes() okunamadı: %s", exc)

    return signatures


def _extract_code_layer(apk: Any) -> list[str]:
    """APK içindeki tüm .dex dosyalarından metin sabitlerini ve metot imzalarını çıkarır."""
    code_items: list[str] = []

    if DEX is None:
        return code_items

    try:
        all_dex_buffers = list(apk.get_all_dex() or [])
    except Exception as exc:
        logger.warning("DEX dosyaları alınamadı: %s", exc)
        return code_items

    for index, dex_bytes in enumerate(all_dex_buffers):
        if not dex_bytes:
            continue
        try:
            dex = DEX(dex_bytes)
        except Exception as exc:
            logger.warning("DEX #%d ayrıştırılamadı: %s", index, exc)
            continue

        # A) Metin sabitleri (http://..., şifreler, URL'ler, SQL ifadeleri vb.)
        try:
            for s in dex.get_strings() or []:
                if isinstance(s, bytes):
                    s = s.decode("utf-8", errors="ignore")
                if isinstance(s, str):
                    cleaned = s.strip()
                    if cleaned:
                        code_items.append(cleaned)
        except Exception as exc:
            logger.debug("DEX #%d string havuzu okunamadı: %s", index, exc)

        # B) Çağrılan Android/Java sınıf ve metot imzaları (Log.d, MessageDigest.getInstance vb.)
        code_items.extend(_extract_method_signatures_from_dex(dex))

    # Sırayı koruyarak tekrarları temizle
    return list(dict.fromkeys(code_items))


def extract_apk_data(apk_path: str | Path) -> dict[str, Any]:
    """Bir .apk dosyasından kimlik bilgilerini, izinleri ve 3 katmanlı tarama verisini çıkarır.

    Args:
        apk_path: Sunucuda geçici olarak kaydedilmiş .apk dosyasının yolu.

    Returns:
        {
            "app_info": {
                "package_name": str,
                "app_name": str,
                "version_name": str,
                "version_code": str,
                "target_sdk": str,
                "min_sdk": str,
            },
            "permissions": list[str],
            "manifest": str,
            "resources": list[str],
            "code": list[str],
        }

    Raises:
        RuntimeError: Androguard kurulu değilse.
        InvalidAPKError: Dosya bozuksa veya geçerli bir .apk değilse.
    """
    if APK is None:
        raise RuntimeError(
            "Androguard kütüphanesi kurulu değil. "
            "Lütfen 'pip install -r requirements.txt' komutuyla bağımlılıkları yükleyin."
        )

    path = Path(apk_path)
    _validate_apk_archive(path)

    try:
        apk = APK(str(path))
    except Exception as exc:
        raise InvalidAPKError(f"APK dosyası Androguard ile açılamadı: {exc}") from exc

    # Androguard bazı bozuk dosyalarda nesne oluşturup is_valid_APK() False dönebilir
    if hasattr(apk, "is_valid_APK") and not apk.is_valid_APK():
        raise InvalidAPKError("Geçersiz APK yapısı: AndroidManifest.xml çözümlenemedi.")

    app_info, permissions = _extract_app_metadata(apk)
    manifest_text = _extract_manifest_xml(apk)
    resources_list = _extract_resources(apk, path)
    code_list = _extract_code_layer(apk)

    return {
        "app_info": app_info,
        "permissions": permissions,
        "manifest": manifest_text,
        "resources": resources_list,
        "code": code_list,
    }
