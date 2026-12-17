"""
Terminal Arayüzü — CLI (1. Ekip — Kişi B)

Aracın terminalden tek komutla çalışmasını sağlar.

Örnek Kullanımlar:
    python backend/cli.py ornek_uygulama.apk
    python backend/cli.py ornek_uygulama.aab --output rapor.json
    python backend/cli.py ornek_uygulama.apk --extract-dir ./cikarilanlar
    python backend/cli.py ornek_uygulama.apk --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

# Hem "python backend/cli.py" hem "python -m backend.cli" ile sorunsuz çalışması için:
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from backend.manifest_analyzer import analyze_manifest
    from backend.unpacker import UnpackError, unpack_package
else:
    from .manifest_analyzer import analyze_manifest
    from .unpacker import UnpackError, unpack_package


def run_analysis(
    target_path: str | Path,
    extract_dir: Optional[str | Path] = None,
    keep_files: bool = False,
    use_external_tools: bool = True,
) -> Dict[str, Any]:
    """
    Tek bir fonksiyonla APK/AAB dosyasını açar ve AndroidManifest.xml analizini döndürür.
    1. Ekip Kişi A (Ana Program / API) bu fonksiyonu doğrudan import ederek kullanabilir.
    """
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Hedef dosya bulunamadı: {target}")

    # Doğrudan AndroidManifest.xml verilmişse hızlı test için doğrudan analiz et
    if target.suffix.lower() == ".xml":
        manifest_report = analyze_manifest(target)
        return {
            "package": {
                "package_path": str(target),
                "package_type": "xml",
                "output_dir": str(target.parent),
                "decompiler_used": "direct-xml",
                "total_files": 1,
                "warnings": [],
            },
            "manifest_analysis": manifest_report,
        }

    unpack_result = unpack_package(
        package_path=target,
        output_dir=extract_dir,
        use_external_tools=use_external_tools,
    )

    try:
        manifest_target = unpack_result.decoded_manifest_path or unpack_result.raw_manifest_path
        if manifest_target is None:
            raise UnpackError("Paket içinde analiz edilecek AndroidManifest.xml bulunamadı.")

        manifest_report = analyze_manifest(manifest_target)
        report: Dict[str, Any] = {
            "package": unpack_result.to_dict(),
            "manifest_analysis": manifest_report,
        }
        return report
    finally:
        # Kullanıcı dosyaları saklamak istemediyse geçici klasörü temizle
        if not keep_files and extract_dir is None:
            unpack_result.cleanup()


def _print_human_report(report: Dict[str, Any]) -> None:
    """Analiz sonucunu terminalde herkesin anlayabileceği düzenli Türkçe formatta gösterir."""
    pkg = report["package"]
    analysis = report["manifest_analysis"]
    app = analysis["app_info"]
    perms = analysis["permissions"]
    findings = analysis["findings"]
    score = analysis["security_score"]

    line = "=" * 72
    print(f"\n{line}")
    print("  MOBİL UYGULAMA GÜVENLİK ANALİZ RAPORU (APK / AAB)")
    print(line)
    print(f"  Dosya          : {Path(pkg['package_path']).name} ({pkg['package_type'].upper()})")
    print(f"  Paket Adı      : {app['package_name']}")
    print(f"  Sürüm          : {app['version_name']} (Kod: {app['version_code']})")
    print(f"  SDK Seviyeleri : minSdk={app['min_sdk']} | targetSdk={app['target_sdk']}")
    print(f"  Çıkarıcı Mod   : {pkg['decompiler_used']} ({pkg['total_files']} dosya)")
    print("-" * 72)

    if score >= 80:
        grade = "İYİ (Düşük Risk)"
    elif score >= 50:
        grade = "ORTA (İyileştirme Gerekli)"
    else:
        grade = "ZAYIF (Yüksek Risk)"

    print(f"  GÜVENLİK PUANI : {score} / 100  -->  {grade}")
    sev = analysis["severity_summary"]
    print(
        f"  Bulgu Dağılımı : KRİTİK={sev['KRİTİK']} | YÜKSEK={sev['YÜKSEK']} | "
        f"ORTA={sev['ORTA']} | DÜŞÜK={sev['DÜŞÜK']}"
    )
    print(
        f"  İzin Özeti     : Toplam {perms['total_count']} izin "
        f"({perms['dangerous_count']} adet hassas/riskli)"
    )

    if pkg.get("warnings"):
        print("\n  [Uyarılar]")
        for warn in pkg["warnings"]:
            print(f"    - {warn}")

    print("\n" + "-" * 72)
    print("  TESPİT EDİLEN GÜVENLİK BULGULARI")
    print("-" * 72)

    if not findings:
        print("  Tebrikler! AndroidManifest.xml üzerinde riskli ayar veya hassas izin bulunmadı.")
    else:
        for i, item in enumerate(findings, start=1):
            print(
                f"\n  {i}. [{item['severity']}] ({item['id']}) {item['name']}"
            )
            print(f"     Kategori   : {item['category']} | OWASP: {item['owasp']} | Puan: -{item['score_penalty']}")
            print(f"     Açıklama   : {item['description']}")
            print(f"     Çözüm      : {item['remediation']}")
            print(f"     Kanıt      : {item['evidence']}")

    if perms["all"]:
        print("\n" + "-" * 72)
        print("  TÜM İSTENEN İZİNLER")
        print("-" * 72)
        dangerous_set = set(perms["dangerous"])
        for p in perms["all"]:
            tag = "[RİSKLİ]" if p in dangerous_set else "[NORMAL]"
            print(f"    {tag} {p}")

    print(f"\n{line}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mobsec-cli",
        description="Android APK ve AAB paketlerini açar, izinleri ve riskli ayarları analiz eder.",
    )
    parser.add_argument(
        "target",
        help="Analiz edilecek .apk, .aab veya AndroidManifest.xml dosyasının yolu",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Analiz sonucunu JSON dosyası olarak kaydet (ör. rapor.json)",
    )
    parser.add_argument(
        "-e",
        "--extract-dir",
        help="APK/AAB içeriğini belirtilen klasöre çıkar ve silmeden sakla",
    )
    parser.add_argument(
        "--keep-files",
        action="store_true",
        help="Analiz bitince geçici çıkarılan dosyaları silme",
    )
    parser.add_argument(
        "--no-external-tools",
        action="store_true",
        help="apktool/jadx kullanmadan yalnızca hızlı saf Python moduyla çalıştır",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Terminale özet yerine doğrudan ham JSON çıktısı bas",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    # Windows PowerShell'de Türkçe karakterlerin düzgün görünmesi için
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = run_analysis(
            target_path=args.target,
            extract_dir=args.extract_dir,
            keep_files=args.keep_files,
            use_external_tools=not args.no_external_tools,
        )
    except (FileNotFoundError, UnpackError, Exception) as exc:
        print(f"HATA: {exc}", file=sys.stderr)
        return 1

    if args.output:
        out_file = Path(args.output)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if not args.json:
            print(f"JSON raporu kaydedildi: {out_file.resolve()}")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_human_report(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
