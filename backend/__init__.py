"""
Mobil Uygulama Analiz Aracı - Backend Paketi (1. Ekip)

Modüller:
- scanner: YAML kural yükleyici, Shannon entropi, tavanlı kesinti, tarama motoru ve v1-v2 diff.
- unpacker: APK ve AAB paketlerini güvenli şekilde açar, kod/ayar dosyalarını çıkarır.
- axml_decoder: APK (Binary AXML) ve AAB (Protobuf) AndroidManifest.xml dosyalarını okunabilir XML'e çevirir.
- manifest_analyzer: AndroidManifest.xml üzerindeki izinleri ve riskli ayarları analiz eder.
- cli: Aracın terminalden tek komutla çalışmasını sağlar.
"""

from .manifest_analyzer import analyze_manifest, analyze_manifest_bytes
from .scanner import (
    calculate_deduction,
    calculate_entropy,
    compare_scans,
    load_rules,
    run_scan,
    score_to_grade,
)
from .unpacker import UnpackResult, build_extracted_data, unpack_package

__all__ = [
    "UnpackResult",
    "unpack_package",
    "build_extracted_data",
    "analyze_manifest",
    "analyze_manifest_bytes",
    "load_rules",
    "calculate_entropy",
    "calculate_deduction",
    "run_scan",
    "compare_scans",
    "score_to_grade",
]
