"""
APK ve AAB Paket Açma Modülü (1. Ekip — Kişi B)

Görevleri:
1. Yüklenen Android uygulama paketlerini (.apk ve .aab) güvenli şekilde açar.
2. Zip Slip (dizin dışına taşma) güvenlik açığına karşı kontrol yapar.
3. AndroidManifest.xml dosyasını bulur ve okunabilir XML olarak dışarı çıkarır.
4. Bilgisayarda apktool veya jadx kuruluysa bunlarla kaynak/smali kodlarını çıkarır;
   kurulu değilse saf Python ile classes*.dex dosyalarındaki tüm metin sabitlerini
   (API anahtarları, şifreler, URL'ler vb.) çıkararak Kişi A'nın tarama motoruna hazırlar.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from .axml_decoder import ManifestDecodeError, decode_manifest_to_string

# Kişi A'nın kural motoru tarafından taranabilecek metin tabanlı dosya uzantıları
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
) -> UnpackResult:
    """
    Bir .apk veya .aab dosyasını açar, ayar ve kod dosyalarını dışarı çıkarır.

    Parametreler:
        package_path: İncelenecek .apk veya .aab dosyasının yolu.
        output_dir: Dosyaların çıkarılacağı klasör. None verilirse geçici klasör oluşturulur.
        use_external_tools: True ise sistemde kurulu apktool/jadx varsa otomatik kullanır.

    Dönüş:
        UnpackResult nesnesi (Kişi A'nın tarama motoru `result.scannable_files` listesini doğrudan tarayabilir).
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

    # 1) Paketi güvenli şekilde çıkar (Zip Slip korumalı)
    raw_dir = out_path / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    result.total_files = _safe_extract_zip(pkg_path, raw_dir, result.warnings)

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

    # 3) DEX dosyalarını bul ve içindeki tüm metin/kod sabitlerini çıkar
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

    # 4) İsteğe bağlı: Sistemde jadx veya apktool varsa kaynak kodu da çıkar (APK için)
    if use_external_tools and package_type == "apk":
        decompiler = _try_external_decompile(pkg_path, out_path, result.warnings)
        if decompiler:
            result.decompiler_used = decompiler
            # apktool okunabilir manifest çıkardıysa ve henüz çözülemediyse onu kullan
            apktool_manifest = out_path / "apktool_out" / "AndroidManifest.xml"
            if result.decoded_manifest_path is None and apktool_manifest.exists():
                result.decoded_manifest_path = apktool_manifest

    # 5) Kişi A'nın tarayıcısı için taranabilir tüm metin/kod dosyalarını listele
    result.scannable_files = _collect_scannable_files(out_path)
    return result


def _safe_extract_zip(zip_path: Path, target_dir: Path, warnings: List[str]) -> int:
    """ZIP içeriğini Zip Slip saldırısına karşı doğrulayarak çıkarır."""
    extracted_count = 0
    target_resolved = target_dir.resolve()

    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue

            # Zararlı "../" yol kontrolü (Zip Slip koruması)
            dest_path = (target_resolved / member.filename).resolve()
            try:
                dest_path.relative_to(target_resolved)
            except ValueError:
                warnings.append(f"Güvenlik uyarısı: Şüpheli dosya yolu atlandı ({member.filename})")
                continue

            dest_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, open(dest_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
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

    # Son çare olarak alt klasörlerde ara
    for found in raw_dir.rglob("AndroidManifest.xml"):
        return found
    return None


def _try_external_decompile(
    apk_path: Path, out_dir: Path, warnings: List[str]
) -> Optional[str]:
    """Sistemde jadx veya apktool kuruluysa çalıştırır; yoksa sessizce geçer."""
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
            if proc.returncode == 0:
                return "jadx"
            warnings.append("jadx çalıştırıldı ancak bazı sınıflar çözülemedi (saf Python çıktısı hazır).")
        except (OSError, subprocess.TimeoutExpired) as exc:
            warnings.append(f"jadx çalıştırılamadı: {exc}")

    apktool_bin = shutil.which("apktool")
    if apktool_bin:
        apktool_out = out_dir / "apktool_out"
        try:
            proc = subprocess.run(
                [apktool_bin, "d", "-f", "-o", str(apktool_out), str(apk_path)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if proc.returncode == 0:
                return "apktool"
            warnings.append("apktool hata verdi (saf Python çıktısı kullanılıyor).")
        except (OSError, subprocess.TimeoutExpired) as exc:
            warnings.append(f"apktool çalıştırılamadı: {exc}")

    return None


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
        pos += 1  # son ULEB128 baytı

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


def _collect_scannable_files(out_dir: Path) -> List[Path]:
    """Tarama motorunun okuyabileceği tüm metin/kod/ayar dosyalarını toplar."""
    files: List[Path] = []
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file():
            continue
        # Ham (ikili) AndroidManifest.xml yerine çözümlenmiş olanı taramak daha sağlıklıdır
        if path.name == "AndroidManifest.xml" and path.parent.name in {"raw", "manifest"}:
            continue
        if path.suffix.lower() in SCANNABLE_EXTENSIONS:
            files.append(path)
    return files
