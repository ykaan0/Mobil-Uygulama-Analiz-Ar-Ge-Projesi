"""
AndroidManifest.xml Çözümleyici (Pure Python)

Android uygulama paketlerindeki AndroidManifest.xml dosyası normal metin XML değildir:
- APK dosyalarında: Android Binary XML (AXML) formatındadır.
- AAB dosyalarında: Protocol Buffers (aapt.pb.XmlNode) formatındadır.
- apktool ile açılmışsa veya test dosyasıysa: Düz metin (UTF-8) XML formatındadır.

Bu modül üç formatı da otomatik algılar ve Python'un standart xml.etree.ElementTree
nesnesine dönüştürür. Ekstra C/C++ kütüphanesi gerektirmez.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("android", ANDROID_NS)

# Sık kullanılan Android öznitelik Resource ID'leri (string pool boş olsa bile yakalamak için)
ANDROID_ATTR_RESOURCE_IDS: Dict[int, str] = {
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x01010603: "extractNativeLibs",
}


class ManifestDecodeError(Exception):
    """AndroidManifest.xml dosyası çözümlenemediğinde fırlatılır."""


def decode_manifest_bytes(data: bytes) -> ET.Element:
    """
    Ham AndroidManifest.xml baytlarını otomatik algılayarak ElementTree kök öğesine çevirir.
    """
    if not data:
        raise ManifestDecodeError("AndroidManifest.xml dosyası boş.")

    # Düz XML kontrolünden önce varsa UTF-8 BOM (\xef\xbb\xbf) temizle
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]

    stripped = data.lstrip()

    # 1) Düz metin XML kontrolü (apktool çıktısı veya test dosyası)
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<manifest"):
        try:
            return ET.fromstring(data.decode("utf-8", errors="replace"))
        except ET.ParseError as exc:
            raise ManifestDecodeError(f"Düz XML ayrıştırılamadı: {exc}") from exc

    # 2) APK Binary XML (AXML) kontrolü: İlk 2 bayt 0x0003 (RES_XML_TYPE)
    if len(data) >= 8:
        chunk_type, header_size = struct.unpack_from("<HH", data, 0)
        if chunk_type == 0x0003 and header_size == 0x0008:
            return _parse_axml(data)

    # 3) AAB Protobuf XML (aapt.pb.XmlNode) kontrolü
    try:
        root = _parse_proto_xml(data)
        if root is not None:
            return root
    except Exception as exc:
        raise ManifestDecodeError(
            f"AndroidManifest.xml formatı tanınamadı (AXML veya AAB Protobuf değil): {exc}"
        ) from exc

    raise ManifestDecodeError("AndroidManifest.xml çözümlenemedi: desteklenmeyen dosya formatı.")


def decode_manifest_to_string(data: bytes) -> str:
    """Ham manifest baytlarını okunabilir XML metnine çevirir."""
    root = decode_manifest_bytes(data)
    _indent_xml(root)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")


def _indent_xml(elem: ET.Element, level: int = 0) -> None:
    """Python 3.8+ uyumlu XML girintileme yardımcısı."""
    indent = "\n" + "  " * level
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = indent + "  "
        for child in elem:
            _indent_xml(child, level + 1)
        if not elem[-1].tail or not elem[-1].tail.strip():
            elem[-1].tail = indent
    if level and (not elem.tail or not elem.tail.strip()):
        elem.tail = indent


# ============================================================================
# BÖLÜM 1: APK Binary XML (AXML) Çözümleyici
# ============================================================================

def _parse_axml(data: bytes) -> ET.Element:
    """Android Binary XML (AXML) ikili dosyasını ElementTree ağacına dönüştürür."""
    _, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    end_pos = min(file_size, len(data))
    pos = header_size

    strings: List[str] = []
    resource_ids: List[int] = []
    root: Optional[ET.Element] = None
    stack: List[ET.Element] = []

    while pos + 8 <= end_pos:
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _parse_string_pool(data, pos, chunk_size)

        elif chunk_type == 0x0180:  # RES_XML_RESOURCE_MAP_TYPE
            res_count = (chunk_size - chunk_header_size) // 4
            res_offset = pos + chunk_header_size
            resource_ids = list(struct.unpack_from(f"<{res_count}I", data, res_offset))

        elif chunk_type == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            ext_pos = pos + chunk_header_size
            if ext_pos + 20 <= pos + chunk_size:
                ns_idx, name_idx = struct.unpack_from("<ii", data, ext_pos)
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, ext_pos + 8)

                tag_name = _get_string(strings, name_idx) or "unknown"
                ns_uri = _get_string(strings, ns_idx)
                full_tag = f"{{{ns_uri}}}{tag_name}" if ns_uri else tag_name

                elem = ET.Element(full_tag)

                attrs_base = ext_pos + attr_start
                for i in range(attr_count):
                    a_pos = attrs_base + i * attr_size
                    if a_pos + 20 > pos + chunk_size:
                        break
                    a_ns_idx, a_name_idx, a_raw_idx = struct.unpack_from("<iii", data, a_pos)
                    _, _, data_type, attr_data = struct.unpack_from("<HBBI", data, a_pos + 12)

                    attr_name = _get_string(strings, a_name_idx)
                    if not attr_name and 0 <= a_name_idx < len(resource_ids):
                        attr_name = ANDROID_ATTR_RESOURCE_IDS.get(resource_ids[a_name_idx], "")
                    if not attr_name:
                        continue

                    attr_ns = _get_string(strings, a_ns_idx)
                    if not attr_ns and 0 <= a_name_idx < len(resource_ids):
                        if (resource_ids[a_name_idx] >> 24) == 0x01:
                            attr_ns = ANDROID_NS

                    full_attr = f"{{{attr_ns}}}{attr_name}" if attr_ns else attr_name
                    attr_val = _decode_typed_value(strings, a_raw_idx, data_type, attr_data)
                    elem.set(full_attr, attr_val)

                if stack:
                    stack[-1].append(elem)
                else:
                    root = elem
                stack.append(elem)

        elif chunk_type == 0x0103:  # RES_XML_END_ELEMENT_TYPE
            if stack:
                stack.pop()

        pos += chunk_size

    if root is None:
        raise ManifestDecodeError("AXML dosyasında kök XML öğesi bulunamadı.")
    return root


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> List[str]:
    """AXML String Pool bölümünü okur (UTF-8 ve UTF-16LE destekli)."""
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8
    )
    is_utf8 = bool(flags & 0x00000100)
    offsets_pos = chunk_start + 28
    strings_base = chunk_start + strings_start
    chunk_end = chunk_start + chunk_size

    result: List[str] = []
    for i in range(string_count):
        off_pos = offsets_pos + i * 4
        if off_pos + 4 > chunk_end:
            break
        str_rel_offset = struct.unpack_from("<I", data, off_pos)[0]
        s_pos = strings_base + str_rel_offset
        if s_pos >= chunk_end:
            result.append("")
            continue

        if is_utf8:
            # İlk değer UTF-16 karakter uzunluğu (atla)
            _, s_pos = _read_utf8_len(data, s_pos)
            # İkinci değer UTF-8 bayt uzunluğu
            byte_len, s_pos = _read_utf8_len(data, s_pos)
            raw = data[s_pos : min(s_pos + byte_len, chunk_end)]
            result.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len, s_pos = _read_utf16_len(data, s_pos)
            raw = data[s_pos : min(s_pos + char_len * 2, chunk_end)]
            result.append(raw.decode("utf-16-le", errors="replace"))

    return result


def _read_utf8_len(data: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(data):
        return 0, pos
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= len(data):
            return first & 0x7F, pos
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_utf16_len(data: bytes, pos: int) -> Tuple[int, int]:
    if pos + 2 > len(data):
        return 0, pos
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        if pos + 2 > len(data):
            return first & 0x7FFF, pos
        second = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _get_string(strings: List[str], index: int) -> str:
    if 0 <= index < len(strings):
        return strings[index]
    return ""


def _decode_typed_value(strings: List[str], raw_idx: int, data_type: int, attr_data: int) -> str:
    """Android Res_value tipine göre öznitelik değerini metne çevirir."""
    if data_type == 0x00:  # TYPE_NULL
        return ""
    if data_type == 0x03:  # TYPE_STRING
        return _get_string(strings, attr_data) or _get_string(strings, raw_idx)
    if data_type == 0x12:  # TYPE_INT_BOOLEAN
        return "true" if attr_data != 0 else "false"
    if data_type == 0x10:  # TYPE_INT_DEC
        signed_val = struct.unpack("<i", struct.pack("<I", attr_data))[0]
        return str(signed_val)
    if data_type == 0x11:  # TYPE_INT_HEX
        return f"0x{attr_data:08x}"
    if data_type == 0x01:  # TYPE_REFERENCE
        return f"@0x{attr_data:08x}"
    if data_type == 0x02:  # TYPE_ATTRIBUTE
        return f"?0x{attr_data:08x}"
    if raw_idx >= 0:
        return _get_string(strings, raw_idx)
    return str(attr_data)


# ============================================================================
# BÖLÜM 2: AAB Protobuf XML (aapt.pb.XmlNode) Çözümleyici
# ============================================================================

def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            raise ValueError("Geçersiz protobuf varint.")
    raise ValueError("Beklenmeyen veri sonu (varint).")


def _iter_proto_fields(buf: bytes):
    """Ham protobuf mesajındaki (field_number, wire_type, value) üçlülerini üretir."""
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("Geçersiz protobuf alan numarası: 0")

        if wire_type == 0:  # varint
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 1:  # 64-bit
            if pos + 8 > end:
                raise ValueError("Beklenmeyen veri sonu (64-bit).")
            yield field_num, wire_type, buf[pos : pos + 8]
            pos += 8
        elif wire_type == 2:  # length-delimited
            length, pos = _read_varint(buf, pos)
            if pos + length > end:
                raise ValueError("Beklenmeyen veri sonu (length-delimited).")
            yield field_num, wire_type, buf[pos : pos + length]
            pos += length
        elif wire_type == 5:  # 32-bit
            if pos + 4 > end:
                raise ValueError("Beklenmeyen veri sonu (32-bit).")
            yield field_num, wire_type, buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"Desteklenmeyen protobuf wire type: {wire_type}")


def _parse_proto_xml(data: bytes) -> Optional[ET.Element]:
    """AAB içindeki aapt.pb.XmlNode mesajını ElementTree öğesine dönüştürür."""
    for field_num, wire_type, val in _iter_proto_fields(data):
        if field_num == 1 and wire_type == 2:  # XmlElement
            return _parse_proto_element(val)
    return None


def _parse_proto_element(buf: bytes) -> ET.Element:
    ns_uri = ""
    name = ""
    attrs: List[Tuple[str, str]] = []
    children: List[ET.Element] = []

    for field_num, wire_type, val in _iter_proto_fields(buf):
        if field_num == 2 and wire_type == 2:
            ns_uri = val.decode("utf-8", errors="replace")
        elif field_num == 3 and wire_type == 2:
            name = val.decode("utf-8", errors="replace")
        elif field_num == 4 and wire_type == 2:
            parsed_attr = _parse_proto_attribute(val)
            if parsed_attr:
                attrs.append(parsed_attr)
        elif field_num == 5 and wire_type == 2:
            child = _parse_proto_xml(val)
            if child is not None:
                children.append(child)

    if not name:
        raise ValueError("Protobuf XmlElement içinde etiket adı bulunamadı.")

    full_tag = f"{{{ns_uri}}}{name}" if ns_uri else name
    elem = ET.Element(full_tag)
    for k, v in attrs:
        elem.set(k, v)
    for child in children:
        elem.append(child)
    return elem


def _parse_proto_attribute(buf: bytes) -> Optional[Tuple[str, str]]:
    ns_uri = ""
    name = ""
    value = ""
    res_id = 0
    compiled_value = ""

    for field_num, wire_type, val in _iter_proto_fields(buf):
        if field_num == 1 and wire_type == 2:
            ns_uri = val.decode("utf-8", errors="replace")
        elif field_num == 2 and wire_type == 2:
            name = val.decode("utf-8", errors="replace")
        elif field_num == 3 and wire_type == 2:
            value = val.decode("utf-8", errors="replace")
        elif field_num == 5 and wire_type == 0:
            res_id = int(val)
        elif field_num == 6 and wire_type == 2:
            compiled_value = _parse_proto_compiled_item(val)

    if not name and res_id:
        name = ANDROID_ATTR_RESOURCE_IDS.get(res_id, "")
    if not name:
        return None
    if not ns_uri and res_id and (res_id >> 24) == 0x01:
        ns_uri = ANDROID_NS

    final_val = value if value != "" else compiled_value
    full_attr = f"{{{ns_uri}}}{name}" if ns_uri else name
    return full_attr, final_val


def _parse_proto_compiled_item(buf: bytes) -> str:
    """aapt.pb.Item içindeki derlenmiş primitive/string/reference değerini okur."""
    for field_num, wire_type, val in _iter_proto_fields(buf):
        if field_num == 1 and wire_type == 2:  # Reference
            for rf_num, rf_wire, rf_val in _iter_proto_fields(val):
                if rf_num == 3 and rf_wire == 2:
                    return "@" + rf_val.decode("utf-8", errors="replace")
                if rf_num == 2 and rf_wire == 0:
                    return f"@0x{rf_val:08x}"
        elif field_num == 2 and wire_type == 2:  # String
            for sf_num, sf_wire, sf_val in _iter_proto_fields(val):
                if sf_num == 1 and sf_wire == 2:
                    return sf_val.decode("utf-8", errors="replace")
        elif field_num == 7 and wire_type == 2:  # Primitive
            for pf_num, pf_wire, pf_val in _iter_proto_fields(val):
                if pf_num == 10 and pf_wire == 0:  # int_decimal_value
                    val32 = pf_val & 0xFFFFFFFF
                    if val32 >= 0x80000000:
                        val32 -= 0x100000000
                    return str(val32)
                if pf_num == 11 and pf_wire == 0:  # int_hexadecimal_value
                    return f"0x{pf_val:08x}"
                if pf_num == 12 and pf_wire == 0:  # boolean_value
                    return "true" if pf_val != 0 else "false"
    return ""
