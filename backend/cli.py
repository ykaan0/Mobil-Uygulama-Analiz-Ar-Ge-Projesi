"""
Terminal Arayüzü — CLI (1. Ekip — Kişi B)

Aracın terminalden tek komutla çalışmasını sağlar:
- APK dosyaları için varsa apk_extractor.py, yoksa/AAB ise unpacker.py ile içerik çıkarır.
- AndroidManifest.xml izin ve geliştirici ayarlarını analiz eder.
- scanner.py (load_rules + run_scan) ile kaynaklar, kodlar ve manifest üzerinde tam tarama yapar.
- scanner.py ile aynı A-F harf notu sistemini kullanır ve isteğe bağlı v1-v2 karşılaştırması sunar.

Örnek Kullanımlar:
    python backend/cli.py ornek_uygulama.apk
    python backend/cli.py ornek_uygulama.apk --rules rules/
    python backend/cli.py ornek_uygulama.aab --output rapor.json
    python backend/cli.py v1.apk --compare v2.apk --rules rules/
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Hem "python backend/cli.py" hem "python -m backend.cli" ile sorunsuz çalışması için:
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from backend.manifest_analyzer import analyze_manifest, analyze_manifest_bytes
    from backend.scanner import compare_scans, load_rules, run_scan, score_to_grade
    from backend.unpacker import UnpackError, build_extracted_data, unpack_package
else:
    from .manifest_analyzer import analyze_manifest, analyze_manifest_bytes
    from .scanner import compare_scans, load_rules, run_scan, score_to_grade
    from .unpacker import UnpackError, build_extracted_data, unpack_package


def _default_rules_source() -> Optional[Path]:
    """Proje içindeki varsayılan rules/ klasörünü otomatik bulur."""
    backend_dir = Path(__file__).resolve().parent
    candidates = [
        backend_dir.parent / "rules",
        Path.cwd() / "rules",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def _try_extract_with_apk_extractor(apk_path: Path) -> Optional[Dict[str, Any]]:
    """
    backend/apk_extractor.py modülü mevcutsa .apk dosyasını onunla çıkarır.
    Modül yoksa veya uyumsuzsa None döner ve unpacker.py yedeğine geçilir.
    """
    try:
        mod = importlib.import_module("backend.apk_extractor")
    except Exception:
        return None

    for fn_name in ("extract_apk_data", "extract_apk", "extract_package", "extract"):
        fn = getattr(mod, fn_name, None)
        if callable(fn):
            try:
                data = fn(str(apk_path))
                if isinstance(data, dict) and any(k in data for k in ("manifest", "resources", "code")):
                    return data
            except Exception:
                return None
    return None


def run_analysis(
    target_path: str | Path,
    rules_source: Optional[str | Path] = None,
    extract_dir: Optional[str | Path] = None,
    keep_files: bool = False,
    use_external_tools: bool = True,
) -> Dict[str, Any]:
    """
    APK, AAB veya AndroidManifest.xml üzerinde tam güvenlik taraması (manifest + kural + entropi) yapar.
    """
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Hedef dosya bulunamadı: {target}")

    # Kural yükleme
    resolved_rules_src = rules_source if rules_source is not None else _default_rules_source()
    rules = load_rules(resolved_rules_src) if resolved_rules_src else []

    # Doğrudan AndroidManifest.xml verilmişse
    if target.suffix.lower() == ".xml":
        manifest_bytes = target.read_bytes()
        manifest_report = analyze_manifest_bytes(manifest_bytes)
        manifest_text = manifest_bytes.decode("utf-8", errors="replace")
        scan_report = run_scan({"manifest": manifest_text, "resources": [], "code": []}, rules)
        return _build_combined_report(
            package_meta={
                "package_path": str(target),
                "package_type": "xml",
                "output_dir": str(target.parent),
                "extractor_used": "direct-xml",
                "total_files": 1,
                "warnings": [],
            },
            manifest_report=manifest_report,
            scan_report=scan_report,
            rules_loaded=len(rules),
        )

    # 1) APK için önce apk_extractor.py dene (varsa ve kullanıcı extract_dir istemediyse)
    extracted_data: Optional[Dict[str, Any]] = None
    package_meta: Dict[str, Any] = {}
    unpack_result = None

    if target.suffix.lower() == ".apk" and extract_dir is None and not keep_files:
        apk_ext_data = _try_extract_with_apk_extractor(target)
        if apk_ext_data is not None:
            extracted_data = apk_ext_data
            package_meta = {
                "package_path": str(target),
                "package_type": "apk",
                "output_dir": None,
                "extractor_used": "apk_extractor",
                "total_files": len(apk_ext_data.get("resources", [])) + len(apk_ext_data.get("code", [])) + 1,
                "warnings": [],
            }

    # 2) apk_extractor kullanılmadıysa (veya .aab ise) unpacker.py ile çıkar
    if extracted_data is None:
        unpack_result = unpack_package(
            package_path=target,
            output_dir=extract_dir,
            use_external_tools=use_external_tools,
        )
        try:
            # decoded_manifest_path None ise raw_manifest_path'ı tekrar göndermeden uyarılarla sonlandır
            if unpack_result.decoded_manifest_path is None:
                warnings_msg = (
                    "\n  - ".join(unpack_result.warnings)
                    if unpack_result.warnings
                    else "AndroidManifest.xml çözümlenemedi veya bulunamadı."
                )
                raise UnpackError(
                    f"AndroidManifest.xml okunabilir hale getirilemedi:\n  - {warnings_msg}"
                )

            extracted_data = build_extracted_data(unpack_result)
            package_meta = unpack_result.to_dict()
            package_meta["extractor_used"] = f"unpacker ({unpack_result.decompiler_used})"
        finally:
            if not keep_files and extract_dir is None:
                unpack_result.cleanup()

    # 3) Manifest analizi + scanner.py tam taraması
    manifest_text = str(extracted_data.get("manifest") or "")
    if not manifest_text.strip():
        raise UnpackError("Çıkarılan pakette okunabilir AndroidManifest.xml içeriği boş.")

    manifest_report = analyze_manifest_bytes(manifest_text.encode("utf-8"))
    scan_report = run_scan(extracted_data, rules)

    return _build_combined_report(
        package_meta=package_meta,
        manifest_report=manifest_report,
        scan_report=scan_report,
        rules_loaded=len(rules),
    )


# manifest_analyzer.py zaten derin XML analiziyle kapsadığı için scanner.py'nin
# aynı açık için ürettiği kaba YAML kurallarını tekilleştirme tablosu
_MANIFEST_OVERLAP_BY_ID: Dict[str, str] = {
    "SEC-005": "MAN-001",  # android:debuggable="true"
    "SEC-006": "MAN-002",  # android:allowBackup="true"
    "SEC-016": "MAN-003",  # android:usesCleartextTraffic="true"
}
_MANIFEST_SUPERSEDED_RULE_IDS: set[str] = {
    "SEC-007",  # Hassas kişisel veri izinleri (PERM-004..008 ile tek tek analiz edilir)
    "SEC-020",  # SMS ve arama geçmişi izinleri (PERM-001..003, PERM-009 ile analiz edilir)
    "SEC-021",  # Geniş yetki izinleri (PERM-012..015 ile analiz edilir)
    "SEC-013",  # Exported Activity (MAN-EXP-ACTIVITY-* launcher hariç doğru analiz eder)
    "SEC-014",  # Exported Service (MAN-EXP-SERVICE-* ile analiz edilir)
    "SEC-015",  # Exported Receiver (MAN-EXP-RECEIVER-* ile analiz edilir)
}


def _build_combined_report(
    package_meta: Dict[str, Any],
    manifest_report: Dict[str, Any],
    scan_report: Dict[str, Any],
    rules_loaded: int,
) -> Dict[str, Any]:
    """Manifest analizi ile scanner.py çıktısını tek standart raporda birleştirir."""
    combined_findings: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    manifest_findings = manifest_report.get("findings", [])
    manifest_ids = {str(f.get("id", "")) for f in manifest_findings if f.get("id")}
    manifest_analyzed = bool(manifest_report)

    for finding in manifest_findings:
        fid = str(finding.get("id", ""))
        if fid and fid in seen_ids:
            continue
        if fid:
            seen_ids.add(fid)
        combined_findings.append(finding)

    for finding in scan_report.get("findings", []):
        fid = str(finding.get("id", ""))
        if fid and fid in seen_ids:
            continue
        # manifest_analyzer.py ile birebir çakışan kural zaten raporlandıysa atla
        if fid in _MANIFEST_OVERLAP_BY_ID and _MANIFEST_OVERLAP_BY_ID[fid] in manifest_ids:
            continue
        # manifest_analyzer.py izin ve exported bileşenleri zaten detaylı analiz ettiyse kaba regex'i atla
        if manifest_analyzed and fid in _MANIFEST_SUPERSEDED_RULE_IDS:
            continue
        if fid:
            seen_ids.add(fid)
        combined_findings.append(finding)

    total_deducted = sum(int(f.get("deducted_points", f.get("score_penalty", 0))) for f in combined_findings)
    score = max(0, 100 - total_deducted)
    grade = score_to_grade(score)

    severity_summary = {"KRİTİK": 0, "YÜKSEK": 0, "ORTA": 0, "DÜŞÜK": 0}
    for item in combined_findings:
        sev = item.get("severity", "ORTA")
        severity_summary[sev] = severity_summary.get(sev, 0) + 1

    return {
        "package": package_meta,
        "rules_loaded": rules_loaded,
        "score": score,
        "grade": grade,
        "security_score": score,
        "severity_summary": severity_summary,
        "findings": combined_findings,
        "manifest_analysis": manifest_report,
        "scan_analysis": scan_report,
    }


def _print_human_report(report: Dict[str, Any]) -> None:
    """Analiz sonucunu terminalde düzenli Türkçe formatta ve A-F harf notuyla gösterir."""
    pkg = report["package"]
    manifest = report["manifest_analysis"]
    app = manifest["app_info"]
    perms = manifest["permissions"]
    findings = report["findings"]
    score = report["score"]
    grade = report["grade"]
    sev = report["severity_summary"]

    grade_labels = {
        "A": "MÜKEMMEL (Çok Düşük Risk)",
        "B": "İYİ (Düşük Risk)",
        "C": "ORTA (İyileştirme Gerekli)",
        "D": "ZAYIF (Yüksek Risk)",
        "F": "KRİTİK (Çok Yüksek Risk)",
    }

    line = "=" * 74
    print(f"\n{line}")
    print("  MOBİL UYGULAMA GÜVENLİK ANALİZ RAPORU (APK / AAB)")
    print(line)
    print(f"  Dosya          : {Path(pkg['package_path']).name} ({pkg['package_type'].upper()})")
    print(f"  Paket Adı      : {app['package_name']}")
    print(f"  Sürüm          : {app['version_name']} (Kod: {app['version_code']})")
    print(f"  SDK Seviyeleri : minSdk={app['min_sdk']} | targetSdk={app['target_sdk']}")
    print(f"  Çıkarıcı       : {pkg.get('extractor_used', 'unpacker')} ({pkg.get('total_files', 0)} dosya)")
    print(f"  Yüklenen Kural : {report.get('rules_loaded', 0)} adet YAML kuralı")
    print("-" * 74)
    print(f"  GÜVENLİK PUANI : {score} / 100   |   NOT: {grade} ({grade_labels.get(grade, grade)})")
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

    print("\n" + "-" * 74)
    print("  TESPİT EDİLEN GÜVENLİK BULGULARI")
    print("-" * 74)

    if not findings:
        print("  Tebrikler! Riskli ayar, hassas izin veya kural ihlali bulunmadı.")
    else:
        for i, item in enumerate(findings, start=1):
            evidences = item.get("evidences") or ([item["evidence"]] if item.get("evidence") else [])
            ev_preview = evidences[0] if evidences else "-"
            deducted = item.get("deducted_points", item.get("score_penalty", 0))
            print(f"\n  {i}. [{item['severity']}] ({item['id']}) {item['name']}")
            print(
                f"     Kategori   : {item['category']} | OWASP: {item['owasp']} | "
                f"CWE: {item.get('cwe', '-')} | Kesinti: -{deducted} (Adet: {item.get('count', 1)})"
            )
            print(f"     Açıklama   : {item['description']}")
            print(f"     Çözüm      : {item['remediation']}")
            print(f"     Kanıt      : {ev_preview}")

    if perms["all"]:
        print("\n" + "-" * 74)
        print("  TÜM İSTENEN İZİNLER")
        print("-" * 74)
        dangerous_set = set(perms["dangerous"])
        for p in perms["all"]:
            tag = "[RİSKLİ]" if p in dangerous_set else "[NORMAL]"
            print(f"    {tag} {p}")

    print(f"\n{line}\n")


def _print_comparison_report(diff: Dict[str, Any]) -> None:
    """v1-v2 karşılaştırma özetini terminalde gösterir."""
    line = "=" * 74
    print(f"\n{line}")
    print("  SÜRÜM KARŞILAŞTIRMASI (v1 -> v2)")
    print(line)
    sign = "+" if diff["score_diff"] >= 0 else ""
    print(
        f"  v1 Puanı: {diff['v1_score']} ({score_to_grade(diff['v1_score'])})  -->  "
        f"v2 Puanı: {diff['v2_score']} ({score_to_grade(diff['v2_score'])})  "
        f"[Fark: {sign}{diff['score_diff']}]"
    )
    print(
        f"  Giderilen: {len(diff['fixed_findings'])} | "
        f"Devam Eden: {len(diff['persisting_findings'])} | "
        f"Yeni Oluşan: {len(diff['new_findings'])}"
    )
    print(f"{line}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mobsec-cli",
        description="Android APK/AAB paketlerini açar, manifest izinleri ve YAML kurallarıyla tam güvenlik taraması yapar.",
    )
    parser.add_argument(
        "target",
        help="Analiz edilecek .apk, .aab veya AndroidManifest.xml dosyasının yolu",
    )
    parser.add_argument(
        "-r",
        "--rules",
        help="YAML kural klasörü veya glob deseni (örn. rules/ veya rules/*.yaml)",
    )
    parser.add_argument(
        "--compare",
        help="v1-v2 karşılaştırması için ikinci (.apk/.aab) dosya yolu",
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
            rules_source=args.rules,
            extract_dir=args.extract_dir,
            keep_files=args.keep_files,
            use_external_tools=not args.no_external_tools,
        )

        output_payload: Dict[str, Any] = report
        diff_report: Optional[Dict[str, Any]] = None
        if args.compare:
            v2_report = run_analysis(
                target_path=args.compare,
                rules_source=args.rules,
                use_external_tools=not args.no_external_tools,
            )
            diff_report = compare_scans(report, v2_report)
            output_payload = {
                "v1": report,
                "v2": v2_report,
                "comparison": diff_report,
            }
    except (FileNotFoundError, UnpackError, Exception) as exc:
        print(f"HATA: {exc}", file=sys.stderr)
        return 1

    if args.output:
        out_file = Path(args.output)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(output_payload, ensure_ascii=False, indent=2), encoding="utf-8")
        if not args.json:
            print(f"JSON raporu kaydedildi: {out_file.resolve()}")

    if args.json:
        print(json.dumps(output_payload, ensure_ascii=False, indent=2))
    else:
        _print_human_report(report)
        if diff_report is not None:
            _print_comparison_report(diff_report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
