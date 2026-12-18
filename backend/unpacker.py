"""
APK ve AAB Paket Açma Modülü (1. Ekip — Kişi B)

Görevleri:
1. Yüklenen Android uygulama paketlerini (.apk ve .aab) güvenli şekilde açar.
2. Zip Slip (dizin dışına taşma) ve Zip Bomb (aşırı boyut / dosya sayısı) koruması uygular.
3. AndroidManifest.xml dosyasını bulur ve okunabilir XML olarak dışarı çıkarır.
4. Bilgisayarda jadx ve/veya apktool kuruluysa kaynak kod ve kaynak XML'leri (strings.xml vb.)
   çıkarır; kurulu değilse saf Python ile classes*.dex metin sabitlerini çıkarır.
5. Çıkarılan veriyi scanner.py'nin beklediği {"manifest", "resources", "code"} yapısına hazırlar.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

try:
    from .axml_decoder import ManifestDecodeError, decode_manifest_to_string
except ImportError:
    from axml_decoder import ManifestDecodeError, decode_manifest_to_string

# Zip Bomb koruma sınırları
MAX_EXTRACT_FILES = 10_000
MAX_EXTRACT_TOTAL_BYTES = 500 * 1024 * 1024  # 500 MB
_COPY_CHUNK_SIZE = 64 * 1024

# Tek bir metin dosyasını belleğe okurken üst sınır (5 MB)
MAX_SCANNABLE_FILE_BYTES = 5 * 1024 * 1024

# Kural motoru tarafından taranabilecek metin tabanlı dosya uzantıları
SCANNABLE_EXTENSIONS = {
    ".xml",
    ".json",
    ".properties",
    ".txt",
    ".yml",
    ".yaml",
    ".smali",
    ".java",
    ".kt",
    ".js",
    ".html",
    ".cfg",
    ".conf",
    ".ini",
    ".pem",
    ".env",
}

RESOURCE_EXTENSIONS = {".xml", ".json", ".properties", ".yml", ".yaml", ".cfg", ".conf", ".ini", ".env", ".pem", ".html"}
CODE_EXTENSIONS = {".java", ".kt", ".smali", ".js", ".txt"}


class UnpackError(Exception):
    """APK/AAB paketi açılırken oluşan hatalar."""


@dataclass
class UnpackResult:
    """Açılan APK/AAB paketine ait özet bilgiler ve dosya yolları."""

    package_path: Path
    package_type: str  # "apk" veya "aab"
    output_dir: Path
    raw_manifest_path: Optional[Path] = None
    decoded_manifest_path: Optional[Path] = None
    dex_files: List[Path] = field(default_factory=list)
    extracted_strings_files: List[Path] = field(default_factory=list)
    scannable_files: List[Path] = field(default_factory=list)
    decompiler_used: str = "pure-python"
    total_files: int = 0
    is_temp_dir: bool = False
    warnings: List[str] = field(default_factory=list)

    def cleanup(self) -> None:
        """Geçici olarak oluşturulan çıkarma klasörünü siler."""
        if self.is_temp_dir and self.output_dir.exists():
            shutil.rmtree(self.output_dir, ignore_errors=True)

    def to_dict(self) -> dict:
        return {
            "package_path": str(self.package_path),
            "package_type": self.package_type,
            "output_dir": str(self.output_dir),
            "raw_manifest_path": str(self.raw_manifest_path) if self.raw_manifest_path else None,
            "decoded_manifest_path": (
                str(self.decoded_manifest_path) if self.decoded_manifest_path else None
            ),
            "dex_file_count": len(self.dex_files),
            "scannable_file_count": len(self.scannable_files),
            "decompiler_used": self.decompiler_used,
            "total_files": self.total_files,
            "warnings": self.warnings,
        }


def unpack_package(
    package_path: str | Path,
    output_dir: Optional[str | Path] = None,
    use_external_tools: bool = True,
    max_files: int = MAX_EXTRACT_FILES,
    max_total_bytes: int = MAX_EXTRACT_TOTAL_BYTES,
) -> UnpackResult:
    """
    Bir .apk veya .aab dosyasını açar, ayar ve kod dosyalarını dışarı çıkarır.

    Parametreler:
        package_path: İncelenecek .apk veya .aab dosyasının yolu.
        output_dir: Dosyaların çıkarılacağı klasör. None verilirse geçici klasör oluşturulur.
        use_external_tools: True ise sistemde kurulu jadx ve apktool araçlarını otomatik kullanır.
        max_files: Zip bomb koruması için izin verilen en fazla dosya sayısı.
        max_total_bytes: Zip bomb koruması için izin verilen toplam çıkarılan bayt üst sınırı.
    """
    pkg_path = Path(package_path).resolve()
    if not pkg_path.exists() or not pkg_path.is_file():
        raise UnpackError(f"Dosya bulunamadı: {pkg_path}")

    suffix = pkg_path.suffix.lower()
    if suffix not in {".apk", ".aab"}:
        raise UnpackError(
            f"Desteklenmeyen dosya uzantısı '{suffix}'. Yalnızca .apk ve .aab desteklenir."
        )
    package_type = suffix.lstrip(".")

    if not zipfile.is_zipfile(pkg_path):
        raise UnpackError(f"Geçerli bir ZIP/Android paketi değil: {pkg_path.name}")

    is_temp = output_dir is None
    if is_temp:
        out_path = Path(tempfile.mkdtemp(prefix=f"mobsec_{pkg_path.stem}_"))
    else:
        out_path = Path(output_dir).resolve()
        out_path.mkdir(parents=True, exist_ok=True)

    result = UnpackResult(
        package_path=pkg_path,
        package_type=package_type,
        output_dir=out_path,
        is_temp_dir=is_temp,
    )

    try:
        # 1) Paketi güvenli şekilde çıkar (Zip Slip + Zip Bomb korumalı)
        raw_dir = out_path / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        result.total_files = _safe_extract_zip(
            pkg_path,
            raw_dir,
            result.warnings,
            max_files=max_files,
            max_total_bytes=max_total_bytes,
        )

        # 2) AndroidManifest.xml dosyasını bul ve okunabilir XML'e çevir
        raw_manifest = _find_manifest(raw_dir, package_type)
        result.raw_manifest_path = raw_manifest

        if raw_manifest is not None:
            try:
                xml_text = decode_manifest_to_string(raw_manifest.read_bytes())
                decoded_path = out_path / "decoded_AndroidManifest.xml"
                decoded_path.write_text(xml_text, encoding="utf-8")
                result.decoded_manifest_path = decoded_path
            except ManifestDecodeError as exc:
                result.warnings.append(f"AndroidManifest.xml çözümlenemedi: {exc}")
        else:
            result.warnings.append("Paket içinde AndroidManifest.xml bulunamadı.")

        # 3) DEX dosyalarını bul ve içindeki metin sabitlerini çıkar
        result.dex_files = sorted(raw_dir.rglob("*.dex"))
        strings_dir = out_path / "extracted_code_strings"
        if result.dex_files:
            strings_dir.mkdir(parents=True, exist_ok=True)
            for dex_file in result.dex_files:
                strings = extract_dex_strings(dex_file)
                if strings:
                    safe_name = "_".join(dex_file.relative_to(raw_dir).parts) + ".txt"
                    out_txt = strings_dir / safe_name
                    out_txt.write_text("\n".join(strings), encoding="utf-8", errors="replace")
                    result.extracted_strings_files.append(out_txt)

        # 4) İsteğe bağlı: Sistemde jadx ve/veya apktool varsa kaynak kodu ve res XML'lerini çıkar
        if use_external_tools and package_type == "apk":
            decompiler = _try_external_decompile(pkg_path, out_path, result.warnings)
            if decompiler:
                result.decompiler_used = decompiler
                apktool_manifest = out_path / "apktool_out" / "AndroidManifest.xml"
                if result.decoded_manifest_path is None and apktool_manifest.exists():
                    result.decoded_manifest_path = apktool_manifest

        # 5) Tekrarsız ve ikili XML'lerden arındırılmış taranabilir dosya listesini topla
        result.scannable_files = _collect_scannable_files(out_path, result.decoded_manifest_path)
        return result
    except Exception:
        if is_temp:
            result.cleanup()
        raise


def build_extracted_data(unpack_result: UnpackResult) -> Dict[str, object]:
    """
    UnpackResult nesnesini scanner.run_scan() fonksiyonunun beklediği
    {"manifest": str, "resources": list[str], "code": list[str]} yapısına çevirir.
    """
    manifest_text = ""
    if unpack_result.decoded_manifest_path and unpack_result.decoded_manifest_path.exists():
        manifest_text = unpack_result.decoded_manifest_path.read_text(
            encoding="utf-8", errors="replace"
        )

    resources: List[str] = []
    code: List[str] = []
    out_root = unpack_result.output_dir.resolve()
    manifest_resolved = (
        unpack_result.decoded_manifest_path.resolve()
        if unpack_result.decoded_manifest_path
        else None
    )

    for file_path in unpack_result.scannable_files:
        resolved = file_path.resolve()
        if manifest_resolved is not None and resolved == manifest_resolved:
            continue
        try:
            if resolved.stat().st_size > MAX_SCANNABLE_FILE_BYTES:
                continue
            content = resolved.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not content.strip():
            continue

        rel_parts = resolved.relative_to(out_root).parts
        top_dir = rel_parts[0] if rel_parts else ""
        suffix = resolved.suffix.lower()

        if top_dir in {"jadx_out", "extracted_code_strings"} or suffix in {".java", ".kt", ".smali", ".js"}:
            code.append(content)
        elif top_dir == "apktool_out" and len(rel_parts) > 1 and rel_parts[1].startswith("smali"):
            code.append(content)
        elif suffix in RESOURCE_EXTENSIONS or top_dir in {"raw", "apktool_out"}:
            resources.append(content)
        elif suffix in CODE_EXTENSIONS:
            code.append(content)
        else:
            resources.append(content)

    return {
        "manifest": manifest_text,
        "resources": resources,
        "code": code,
    }


def _safe_extract_zip(
    zip_path: Path,
    target_dir: Path,
    warnings: List[str],
    max_files: int = MAX_EXTRACT_FILES,
    max_total_bytes: int = MAX_EXTRACT_TOTAL_BYTES,
) -> int:
    """ZIP içeriğini Zip Slip ve Zip Bomb saldırılarına karşı doğrulayarak çıkarır."""
    extracted_count = 0
    total_written_bytes = 0
    target_resolved = target_dir.resolve()

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()

        # Ön kontrol: beyan edilen dosya sayısı ve toplam boyut (Zip Bomb erken tespiti)
        file_members = [m for m in members if not m.is_dir()]
        if len(file_members) > max_files:
            raise UnpackError(
                f"Zip bomb koruması: Paket {len(file_members)} dosya içeriyor "
                f"(izin verilen üst sınır: {max_files})."
            )

        declared_total = sum(max(0, m.file_size) for m in file_members)
        if declared_total > max_total_bytes:
            raise UnpackError(
                f"Zip bomb koruması: Paketin açılmış boyutu ({declared_total // (1024 * 1024)} MB) "
                f"izin verilen üst sınırı ({max_total_bytes // (1024 * 1024)} MB) aşıyor."
            )

        for member in file_members:
            # Zararlı "../" yol kontrolü (Zip Slip koruması)
            dest_path = (target_resolved / member.filename).resolve()
            try:
                dest_path.relative_to(target_resolved)
            except ValueError:
                warnings.append(f"Güvenlik uyarısı: Şüpheli dosya yolu atlandı ({member.filename})")
                continue

            if extracted_count >= max_files:
                raise UnpackError(
                    f"Zip bomb koruması: Çıkarılan dosya sayısı üst sınırı ({max_files}) aşıldı."
                )

            dest_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, open(dest_path, "wb") as dst:
                while True:
                    chunk = src.read(_COPY_CHUNK_SIZE)
                    if not chunk:
                        break
                    total_written_bytes += len(chunk)
                    if total_written_bytes > max_total_bytes:
                        raise UnpackError(
                            "Zip bomb koruması: Çıkarılan gerçek veri boyutu üst sınırı "
                            f"({max_total_bytes // (1024 * 1024)} MB) aşıldı."
                        )
                    dst.write(chunk)
            extracted_count += 1

    return extracted_count


def _find_manifest(raw_dir: Path, package_type: str) -> Optional[Path]:
    """APK ve AAB yapısına göre AndroidManifest.xml dosyasını bulur."""
    candidates = (
        [raw_dir / "base" / "manifest" / "AndroidManifest.xml", raw_dir / "AndroidManifest.xml"]
        if package_type == "aab"
        else [raw_dir / "AndroidManifest.xml", raw_dir / "base" / "manifest" / "AndroidManifest.xml"]
    )
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return candidate

    for found in raw_dir.rglob("AndroidManifest.xml"):
        return found
    return None


def _try_external_decompile(
    apk_path: Path, out_dir: Path, warnings: List[str]
) -> Optional[str]:
    """
    Sistemde jadx ve/veya apktool kuruluysa çalıştırır.
    jadx başarılı olsa bile kaynak XML (strings.xml vb.) çıkarımı için apktool da çalıştırılır.
    """
    used_tools: List[str] = []

    jadx_bin = shutil.which("jadx")
    if jadx_bin:
        jadx_out = out_dir / "jadx_out"
        try:
            proc = subprocess.run(
                [jadx_bin, "-d", str(jadx_out), "--no-res", str(apk_path)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if proc.returncode == 0 or any(jadx_out.rglob("*.java")):
                used_tools.append("jadx")
            else:
                warnings.append("jadx çalıştırıldı ancak kaynak sınıflar çıkarılamadı (saf Python çıktısı hazır).")
        except (OSError, subprocess.TimeoutExpired) as exc:
            warnings.append(f"jadx çalıştırılamadı: {exc}")

    apktool_bin = shutil.which("apktool")
    if apktool_bin:
        apktool_out = out_dir / "apktool_out"
        # jadx zaten Java kodunu çıkardıysa apktool'u yalnızca kaynak XML'ler için (--no-src) çalıştır
        apktool_cmd = [apktool_bin, "d", "-f"]
        if "jadx" in used_tools:
            apktool_cmd.append("-s")
        apktool_cmd.extend(["-o", str(apktool_out), str(apk_path)])

        try:
            proc = subprocess.run(
                apktool_cmd,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if proc.returncode == 0:
                used_tools.append("apktool")
            else:
                warnings.append("apktool hata verdi (diğer çıktılar kullanılıyor).")
        except (OSError, subprocess.TimeoutExpired) as exc:
            warnings.append(f"apktool çalıştırılamadı: {exc}")

    return "+".join(used_tools) if used_tools else None


def extract_dex_strings(dex_path: Path, min_length: int = 4) -> List[str]:
    """
    Android DEX (Dalvik Executable) dosyasının resmi String IDs tablosundan
    tüm metin sabitlerini (URL, API anahtarı, şifre, sınıf adı vb.) çıkarır.
    """
    data = dex_path.read_bytes()
    if len(data) < 112 or not data.startswith(b"dex\n"):
        return _fallback_ascii_strings(data, min_length=min_length)

    string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
    if string_ids_off + string_ids_size * 4 > len(data):
        return _fallback_ascii_strings(data, min_length=min_length)

    strings: List[str] = []
    data_len = len(data)
    for i in range(string_ids_size):
        str_data_off = struct.unpack_from("<I", data, string_ids_off + i * 4)[0]
        if str_data_off >= data_len:
            continue

        # ULEB128 utf16_size değerini atla
        pos = str_data_off
        while pos < data_len and (data[pos] & 0x80):
            pos += 1
        pos += 1

        if pos >= data_len:
            continue

        null_pos = data.find(b"\x00", pos)
        if null_pos == -1:
            continue

        raw_bytes = data[pos:null_pos]
        if len(raw_bytes) < min_length:
            continue

        text = raw_bytes.decode("utf-8", errors="ignore").strip()
        if len(text) >= min_length:
            strings.append(text)

    return strings


def _fallback_ascii_strings(data: bytes, min_length: int = 6) -> List[str]:
    """Geçerli DEX başlığı yoksa yazdırılabilir ASCII dizilerini çıkarır."""
    results: List[str] = []
    current = bytearray()
    for b in data:
        if 32 <= b <= 126:
            current.append(b)
        else:
            if len(current) >= min_length:
                results.append(current.decode("ascii", errors="ignore"))
            current.clear()
    if len(current) >= min_length:
        results.append(current.decode("ascii", errors="ignore"))
    return results


def _is_binary_xml(path: Path) -> bool:
    """Bir .xml dosyasının ikili (AXML veya Protobuf) formatta olup olmadığını kontrol eder."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError:
        return True
    if not head:
        return True
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    stripped = head.lstrip()
    # Düz metin XML mutlaka '<' ile başlar
    return not stripped.startswith(b"<")


def _collect_scannable_files(
    out_dir: Path, decoded_manifest_path: Optional[Path] = None
) -> List[Path]:
    """
    Tarama motorunun okuyabileceği metin/kod/ayar dosyalarını tekrarsız şekilde toplar:
    - raw/res/**/*.xml gibi ikili XML dosyalarını hariç tutar.
    - jadx_out varsa kod için jadx_out'u tercih eder, extracted_code_strings / smali tekrarını önler.
    - apktool_out varsa kaynaklar için apktool_out'u tercih eder, raw/assets dışındaki tekrarları önler.
    """
    out_resolved = out_dir.resolve()
    files: List[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        rp = p.resolve()
        if rp not in seen and rp.is_file():
            seen.add(rp)
            files.append(rp)

    # 1) Çözümlenmiş AndroidManifest.xml
    if decoded_manifest_path and decoded_manifest_path.exists():
        _add(decoded_manifest_path)

    jadx_dir = out_resolved / "jadx_out"
    apktool_dir = out_resolved / "apktool_out"
    strings_dir = out_resolved / "extracted_code_strings"
    raw_dir = out_resolved / "raw"

    # 2) Kod katmanı: jadx > apktool smali > extracted_code_strings (tekrarlı taramayı önle)
    has_jadx_code = False
    if jadx_dir.exists():
        for p in sorted(jadx_dir.rglob("*")):
            if p.is_file() and p.suffix.lower() in {".java", ".kt", ".js"}:
                _add(p)
                has_jadx_code = True

    has_apktool_smali = False
    if not has_jadx_code and apktool_dir.exists():
        for p in sorted(apktool_dir.rglob("*.smali")):
            if p.is_file():
                _add(p)
                has_apktool_smali = True

    if not has_jadx_code and not has_apktool_smali and strings_dir.exists():
        for p in sorted(strings_dir.rglob("*.txt")):
            if p.is_file():
                _add(p)

    # 3) Kaynak (resources) katmanı: apktool_out/res (çözümlenmiş XML) + assets/raw metin dosyaları
    has_apktool_res = False
    apktool_res_dir = apktool_dir / "res"
    if apktool_res_dir.exists():
        for p in sorted(apktool_res_dir.rglob("*")):
            if p.is_file() and p.suffix.lower() in SCANNABLE_EXTENSIONS:
                if p.suffix.lower() == ".xml" and _is_binary_xml(p):
                    continue
                _add(p)
                has_apktool_res = True

    # raw/ içinden yalnızca okunabilir (ikili olmayan) dosyaları al;
    # raw/res/**/*.xml ve ham AndroidManifest.xml kesinlikle hariç tutulur.
    if raw_dir.exists():
        for p in sorted(raw_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(raw_dir)
            rel_parts = rel.parts
            suffix = p.suffix.lower()
            if suffix not in SCANNABLE_EXTENSIONS:
                continue

            # Ham manifest ve ikili res/ klasörünü atla
            if p.name == "AndroidManifest.xml":
                continue
            if "res" in rel_parts and (suffix == ".xml" or has_apktool_res):
                continue
            if suffix == ".xml" and _is_binary_xml(p):
                continue

            _add(p)

    return files
