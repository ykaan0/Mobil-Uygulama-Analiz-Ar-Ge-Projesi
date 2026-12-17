"""
Mobil Uygulama Analiz Aracı - Backend Paketi (1. Ekip)

Kişi B Modülleri:
- unpacker: APK ve AAB paketlerini güvenli şekilde açar, kod/ayar dosyalarını çıkarır.
- axml_decoder: APK (Binary AXML) ve AAB (Protobuf) AndroidManifest.xml dosyalarını okunabilir XML'e çevirir.
- manifest_analyzer: AndroidManifest.xml üzerindeki izinleri ve riskli ayarları analiz eder.
- cli: Aracın terminalden tek komutla çalışmasını sağlar.
"""

from .unpacker import UnpackResult, unpack_package
from .manifest_analyzer import analyze_manifest, analyze_manifest_bytes

__all__ = [
    "UnpackResult",
    "unpack_package",
    "analyze_manifest",
    "analyze_manifest_bytes",
]
