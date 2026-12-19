"""Proje 02: Mobil Uygulama Analiz Aracı — FastAPI Ana Sunucu (1. Ekip — Kişi A).

Bu dosya:
- FastAPI uygulamasını, CORS ayarlarını ve /docs (Swagger UI) arayüzünü kurar.
- `apk_extractor.py` (Kişi A) ile `scanner.py` ve `manifest_analyzer.py` (Kişi B)
  modüllerini tek noktada birleştirir.
- `POST /analyze` ve `POST /compare` API uçlarını sunar.
- Geçersiz/bozuk dosyaları HTTP 400 ile reddeder ve geçici APK dosyalarını `finally:` ile siler.

Çalıştırma (ana dizinden):
    uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload

Çalıştırma (backend/ içinden):
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""

from __future__ import annotations

import inspect
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

# ---------------------------------------------------------------------------
# Paket Uyumlu İçe Aktarımlar (uvicorn backend.main:app ve uvicorn main:app)
# ---------------------------------------------------------------------------
try:
    try:
        from .apk_extractor import InvalidAPKError, extract_apk_data
    except ImportError:
        from apk_extractor import InvalidAPKError, extract_apk_data
    APK_EXTRACTOR_AVAILABLE = True
except ImportError:
    APK_EXTRACTOR_AVAILABLE = False

    class InvalidAPKError(ValueError):
        """Geçersiz veya bozuk APK/AAB dosyaları için hata sınıfı."""

    extract_apk_data = None  # type: ignore[assignment]

# Yedek / AAB çıkarıcı (unpacker.py — saf Python, harici bağımlılık gerektirmez)
try:
    try:
        from .unpacker import UnpackError, build_extracted_data, unpack_package
    except ImportError:
        from unpacker import UnpackError, build_extracted_data, unpack_package
    UNPACKER_AVAILABLE = True
except ImportError:
    UNPACKER_AVAILABLE = False
    UnpackError = ValueError  # type: ignore[assignment, misc]
    build_extracted_data = None  # type: ignore[assignment]
    unpack_package = None  # type: ignore[assignment]

# B Kişisinin tarama motoru (scanner.py)
try:
    try:
        from .scanner import compare_scans, load_rules, run_scan  # type: ignore[import-not-found]
    except ImportError:
        from scanner import compare_scans, load_rules, run_scan  # type: ignore[import-not-found]

    SCANNER_AVAILABLE = True
except ImportError:
    SCANNER_AVAILABLE = False

    def load_rules(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        """scanner.py henüz eklenmediyse boş kural listesi dönen geçici yedek."""
        return []

    def run_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        """scanner.py henüz eklenmediyse uyarı dönen geçici yedek."""
        return {
            "score": 100,
            "grade": "A",
            "severity_summary": {
                "KRİTİK": 0,
                "YÜKSEK": 0,
                "ORTA": 0,
                "DÜŞÜK": 0,
            },
            "findings": [],
            "warning": "scanner.py modülü bulunamadı; yalnızca APK veri çıkarımı tamamlandı.",
        }

    def compare_scans(v1_result: dict[str, Any], v2_result: dict[str, Any]) -> dict[str, Any]:
        """scanner.py henüz eklenmediyse temel fark bilgisi dönen geçici yedek."""
        return {
            "v1_score": v1_result.get("score", 100),
            "v2_score": v2_result.get("score", 100),
            "score_diff": v2_result.get("score", 100) - v1_result.get("score", 100),
            "fixed_findings": [],
            "new_findings": [],
            "persisting_findings": [],
            "warning": "scanner.py modülü bulunamadı; tam karşılaştırma için scanner.py gereklidir.",
        }

# B Kişisinin manifest analiz modülü (manifest_analyzer.py)
try:
    try:
        from .manifest_analyzer import analyze_manifest_bytes  # type: ignore[import-not-found]
    except ImportError:
        from manifest_analyzer import analyze_manifest_bytes  # type: ignore[import-not-found]

    MANIFEST_ANALYZER_AVAILABLE = True
except ImportError:
    MANIFEST_ANALYZER_AVAILABLE = False
    analyze_manifest_bytes = None


logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR.parent / "frontend"
DEFAULT_RULES_PATH = os.environ.get("RULES_PATH", str(BASE_DIR.parent / "rules"))

# manifest_analyzer.py zaten derin XML analiziyle kapsadığı için scanner.py'nin
# aynı açık için ürettiği kaba YAML kurallarını tekilleştirme tablosu
_MANIFEST_OVERLAP_BY_ID: dict[str, str] = {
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
MAX_UPLOAD_SIZE_BYTES = int(os.environ.get("MAX_APK_SIZE_MB", "200")) * 1024 * 1024
UPLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MB
ZIP_MAGIC_PREFIX = b"PK\x03\x04"

_SEVERITY_ALIASES: dict[str, str] = {
    "kritik": "KRİTİK",
    "critical": "KRİTİK",
    "yüksek": "YÜKSEK",
    "yuksek": "YÜKSEK",
    "high": "YÜKSEK",
    "orta": "ORTA",
    "medium": "ORTA",
    "moderate": "ORTA",
    "düşük": "DÜŞÜK",
    "dusuk": "DÜŞÜK",
    "low": "DÜŞÜK",
    "bilgi": "DÜŞÜK",
    "info": "DÜŞÜK",
    "informational": "DÜŞÜK",
}

_DEFAULT_SEVERITY_PENALTIES: dict[str, int] = {
    "KRİTİK": 25,
    "YÜKSEK": 15,
    "ORTA": 10,
    "DÜŞÜK": 5,
}

# ---------------------------------------------------------------------------
# FastAPI Uygulaması ve CORS Yapılandırması
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Proje 02: Mobil Uygulama Güvenlik Analiz API",
    description=(
        "Android (.apk) dosyalarının uygulama künyesini, izinlerini ve güvenlik açıklarını "
        "analiz eden; v1 (açıklı) ve v2 (düzeltilmiş) sürümlerini karşılaştıran arka plan servisi."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# 3. Ekibin geliştireceği web arayüzünün (HTML/JS) CORS engeline takılmaması için
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Kural Yükleme (Önbellekli) ve Puanlama Yardımcıları
# ---------------------------------------------------------------------------
def _load_rules_safely() -> Any:
    """B Kişisinin load_rules() fonksiyonunu parametre yapısına uyumlu biçimde çağırır."""
    sig = inspect.signature(load_rules)
    required_params = [
        p
        for p in sig.parameters.values()
        if p.default is inspect.Parameter.empty
        and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if not required_params:
        return load_rules()
    return load_rules(DEFAULT_RULES_PATH)


_RULES_LOCK = threading.Lock()
_CACHED_RULES: Any = None


def _get_rules() -> Any:
    """Kuralları bellekte önbelleğe alır; yalnızca boş olmayan kural listesini kalıcı tutar."""
    global _CACHED_RULES
    if _CACHED_RULES:
        return _CACHED_RULES

    with _RULES_LOCK:
        if _CACHED_RULES:
            return _CACHED_RULES
        loaded = _load_rules_safely()
        if loaded:
            _CACHED_RULES = loaded
        return loaded


def _normalize_severity(raw_severity: Any) -> str:
    """Farklı yazılmış risk seviyelerini (Türkçe/İngilizce, büyük/küçük harf) standart başlığa çevirir."""
    if not raw_severity:
        return "ORTA"
    cleaned = str(raw_severity).strip()
    folded = cleaned.replace("İ", "i").replace("I", "i").replace("ı", "i").lower()
    return _SEVERITY_ALIASES.get(folded, cleaned.upper())


def _calculate_grade(score: int | float) -> str:
    """100 üzerinden hesaplanan güvenlik puanına karşılık B kişisiyle uyumlu A–F harf notu döner.

    Ölçek: 85–100: A | 70–84: B | 55–69: C | 40–54: D | 0–39: F
    """
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _build_rule_penalty_lookup(rules: Any) -> dict[str, int]:
    """Yüklü kurallardan kural ID -> score_penalty eşleşme tablosu oluşturur."""
    lookup: dict[str, int] = {}
    if not isinstance(rules, (list, tuple)):
        return lookup

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_id = str(rule.get("id") or rule.get("rule_id") or "").strip()
        penalty = rule.get("score_penalty")
        if rule_id and isinstance(penalty, (int, float)):
            lookup[rule_id] = int(penalty)
    return lookup


def _extract_finding_id(finding: dict[str, Any]) -> str:
    """Bulgu sözlüğünden kural kimliğini (id / rule_id) çıkarır."""
    return str(finding.get("id") or finding.get("rule_id") or "").strip()


def _run_manifest_analyzer_safely(manifest_xml: str) -> dict[str, Any]:
    """Düz XML manifest çıktısını B Kişisinin analyze_manifest_bytes() fonksiyonuna gönderir.

    Dönen sözlükte yalnızca `findings` değil, varsa `permission_summary` (`permissions`) ve
    `components` verileri de korunarak döndürülür.
    """
    empty_result: dict[str, Any] = {
        "findings": [],
        "permission_summary": {},
        "components": {},
    }
    if not MANIFEST_ANALYZER_AVAILABLE or analyze_manifest_bytes is None or not manifest_xml:
        return empty_result

    manifest_bytes = manifest_xml.encode("utf-8")
    try:
        raw_result = analyze_manifest_bytes(manifest_bytes)
    except TypeError:
        # Olası str kabul eden varyantlara karşı yedek çağrı
        raw_result = analyze_manifest_bytes(manifest_xml)
    except Exception as exc:
        logger.warning("manifest_analyzer çalıştırılırken hata oluştu: %s", exc)
        return empty_result

    if isinstance(raw_result, list):
        return {
            "findings": [item for item in raw_result if isinstance(item, dict)],
            "permission_summary": {},
            "components": {},
        }

    if isinstance(raw_result, dict):
        raw_findings = raw_result.get("findings")
        findings = [item for item in raw_findings if isinstance(item, dict)] if isinstance(raw_findings, list) else []
        permission_summary = raw_result.get("permission_summary")
        if permission_summary is None:
            permission_summary = raw_result.get("permissions")
        components = raw_result.get("components")
        app_info = raw_result.get("app_info")
        return {
            "findings": findings,
            "permission_summary": permission_summary if permission_summary is not None else {},
            "components": components if components is not None else {},
            "app_info": app_info if isinstance(app_info, dict) else {},
            "analyzed": True,
        }

    return empty_result


def _merge_and_rescore_findings(
    scan_result: dict[str, Any],
    manifest_findings: list[dict[str, Any]],
    rules: Any,
    manifest_analyzed: bool = False,
) -> dict[str, Any]:
    """manifest_analyzer.py ve scanner.py bulgularını ID ve eşdeğer kural bazında tekilleştirip puanı hesaplar.

    Öncelik sırası `manifest_findings` -> `scanner_list` olarak işlenir; böylece aynı açık için
    hem manifest_analyzer.py (MAN-*, PERM-*, MAN-EXP-*) hem rules/*.yaml (SEC-*) raporlandığında
    çift sayım ve çift puan kesintisi önlenir.
    """
    existing_findings = scan_result.get("findings")
    scanner_list = [f for f in existing_findings if isinstance(f, dict)] if isinstance(existing_findings, list) else []

    merged: list[dict[str, Any]] = []
    index_by_id: dict[str, int] = {}
    manifest_ids = {_extract_finding_id(f) for f in manifest_findings if _extract_finding_id(f)}

    for finding in manifest_findings:
        item = dict(finding)
        fid = _extract_finding_id(item)
        if not fid:
            merged.append(item)
            continue
        if fid not in index_by_id:
            index_by_id[fid] = len(merged)
            merged.append(item)

    for finding in scanner_list:
        item = dict(finding)
        fid = _extract_finding_id(item)

        if not fid:
            merged.append(item)
            continue

        # manifest_analyzer.py ile birebir çakışan kural zaten raporlandıysa eksik alanları tamamla ve atla
        mapped_manifest_id = _MANIFEST_OVERLAP_BY_ID.get(fid)
        if mapped_manifest_id and mapped_manifest_id in index_by_id:
            current = merged[index_by_id[mapped_manifest_id]]
            for key, value in item.items():
                if key not in current or current[key] in (None, "", []):
                    current[key] = value
            continue

        # manifest_analyzer.py izin ve exported bileşenleri zaten detaylı analiz ettiyse kaba regex'i atla
        if (manifest_analyzed or manifest_ids) and fid in _MANIFEST_SUPERSEDED_RULE_IDS:
            continue

        if fid in index_by_id:
            current = merged[index_by_id[fid]]
            for key, value in item.items():
                if key not in current or current[key] in (None, "", []):
                    current[key] = value
        else:
            index_by_id[fid] = len(merged)
            merged.append(item)

    penalty_lookup = _build_rule_penalty_lookup(rules)
    severity_summary: dict[str, int] = {
        "KRİTİK": 0,
        "YÜKSEK": 0,
        "ORTA": 0,
        "DÜŞÜK": 0,
    }
    total_penalty: float = 0.0

    for item in merged:
        severity = _normalize_severity(item.get("severity"))
        item["severity"] = severity
        severity_summary[severity] = severity_summary.get(severity, 0) + 1

        # Önce scanner.py'nin hesapladığı tavanlı azalan kesinti (deducted_points) dikkate alınır
        raw_penalty = item.get("deducted_points")
        if raw_penalty is None:
            raw_penalty = item.get("score_penalty")
        if raw_penalty is None:
            raw_penalty = item.get("penalty")

        if isinstance(raw_penalty, (int, float)):
            penalty = max(0.0, float(raw_penalty))
        else:
            fid = _extract_finding_id(item)
            penalty = float(penalty_lookup.get(fid, _DEFAULT_SEVERITY_PENALTIES.get(severity, 0)))

        total_penalty += penalty

    score = max(0, min(100, int(round(100.0 - total_penalty))))
    grade = _calculate_grade(score)

    updated_result = dict(scan_result)
    updated_result["findings"] = merged
    updated_result["score"] = score
    updated_result["grade"] = grade
    updated_result["severity_summary"] = severity_summary
    if "total_findings" in updated_result:
        updated_result["total_findings"] = len(merged)

    return updated_result


def _run_scan_safely(extracted_data: dict[str, Any], rules: Any) -> dict[str, Any]:
    """3 katmanlı veriyi (manifest, resources, code) B Kişisinin run_scan() motoruna iletir.

    B Kişisinin run_scan imzası şu biçimlerden hangisiyse ona otomatik uyum sağlar:
    - run_scan(extracted_data, rules)
    - run_scan(manifest, resources, code, rules)
    - run_scan(extracted_data)
    """
    scan_layers = {
        "manifest": extracted_data["manifest"],
        "resources": extracted_data["resources"],
        "code": extracted_data["code"],
    }

    sig = inspect.signature(run_scan)
    params = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    param_names = [p.name for p in params]

    if len(params) >= 4 or ("manifest" in param_names and "resources" in param_names and "code" in param_names):
        if len(params) >= 4:
            return run_scan(scan_layers["manifest"], scan_layers["resources"], scan_layers["code"], rules)
        return run_scan(scan_layers["manifest"], scan_layers["resources"], scan_layers["code"])

    if len(params) == 1:
        return run_scan(scan_layers)

    return run_scan(scan_layers, rules)


# ---------------------------------------------------------------------------
# Geçici Dosya Yönetimi ve Tekil APK Analiz Akışı
# ---------------------------------------------------------------------------
async def _save_upload_to_temp_apk(upload_file: UploadFile, field_label: str = "file") -> Path:
    """Yüklenen dosyayı doğrular ve sunucuda geçici bir .apk/.aab dosyasına kaydeder.

    Geçersiz uzantı (.zip vb.), boş dosya, boyut aşımı veya bozuk dosya başlığı
    durumunda HTTP 400 fırlatır ve yarım kalan geçici dosyayı temizler.
    """
    filename = (upload_file.filename or "").strip()
    lower_name = filename.lower()
    if not filename or not (lower_name.endswith(".apk") or lower_name.endswith(".aab")):
        raise HTTPException(
            status_code=400,
            detail=f"Geçersiz dosya ({field_label}): Sadece .apk veya .aab uzantılı Android paketleri kabul edilir.",
        )

    suffix = ".aab" if lower_name.endswith(".aab") else ".apk"
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix, prefix="apk_scan_") as tmp:
            temp_path = Path(tmp.name)
            total_bytes = 0
            header_checked = False

            while True:
                chunk = await upload_file.read(UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break

                if not header_checked:
                    if not chunk.startswith(ZIP_MAGIC_PREFIX):
                        raise HTTPException(
                            status_code=400,
                            detail=f"Bozuk dosya ({field_label}): Yüklenen dosya geçerli bir APK yapısında değil.",
                        )
                    header_checked = True

                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_SIZE_BYTES:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            f"Dosya boyutu limiti aşıldı ({field_label}): "
                            f"En fazla {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB yüklenebilir."
                        ),
                    )
                tmp.write(chunk)

        if total_bytes == 0:
            raise HTTPException(
                status_code=400,
                detail=f"Boş dosya ({field_label}): Yüklenen .apk dosyası boş.",
            )

        return temp_path

    except HTTPException:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=400,
            detail=f"Dosya okunamadı ({field_label}): {exc}",
        ) from exc
    finally:
        await upload_file.close()


def _cleanup_temp_file(path: Path | None) -> None:
    """Geçici APK dosyasını güvenli biçimde diskten siler."""
    if path is None:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Geçici dosya silinemedi (%s): %s", path, exc)


def _extract_package_with_fallback(apk_path: Path) -> tuple[dict[str, Any], str]:
    """Önce Androguard tabanlı apk_extractor'ı dener; yoksa veya .aab ise saf Python unpacker.py'ye geçer."""
    if APK_EXTRACTOR_AVAILABLE and extract_apk_data is not None and apk_path.suffix.lower() == ".apk":
        try:
            return extract_apk_data(apk_path), "apk_extractor"
        except RuntimeError as exc:
            # Androguard kurulu değilse sessizce unpacker.py yedeğine geç
            logger.info("apk_extractor kullanılamadı (%s), unpacker.py yedeğine geçiliyor.", exc)

    if not UNPACKER_AVAILABLE or unpack_package is None or build_extracted_data is None:
        raise InvalidAPKError(
            "APK çıkarıcı modül bulunamadı. Lütfen 'pip install -r backend/requirements.txt' çalıştırın."
        )

    try:
        unpack_res = unpack_package(apk_path, use_external_tools=True)
    except UnpackError as exc:
        raise InvalidAPKError(str(exc)) from exc

    try:
        if unpack_res.decoded_manifest_path is None:
            raise InvalidAPKError("Geçersiz paket: AndroidManifest.xml çözümlenemedi veya bulunamadı.")
        layers = build_extracted_data(unpack_res)
        return (
            {
                "app_info": {},
                "permissions": [],
                "manifest": layers.get("manifest", ""),
                "resources": layers.get("resources", []),
                "code": layers.get("code", []),
            },
            f"unpacker ({unpack_res.decompiler_used})",
        )
    finally:
        unpack_res.cleanup()


def _analyze_single_apk_file(apk_path: Path, rules: Any) -> dict[str, Any]:
    """Tek bir geçici APK/AAB dosyasını çıkarır, scanner + manifest_analyzer ile tarar ve birleştirir."""
    extracted, extractor_used = _extract_package_with_fallback(apk_path)
    raw_scan_result = _run_scan_safely(extracted, rules)
    manifest_analysis = _run_manifest_analyzer_safely(extracted["manifest"])

    if isinstance(raw_scan_result, dict):
        scan_result = _merge_and_rescore_findings(
            raw_scan_result,
            manifest_analysis["findings"],
            rules,
            manifest_analyzed=bool(manifest_analysis.get("analyzed")),
        )
    else:
        scan_result = raw_scan_result

    # app_info ve permissions boşsa (unpacker yedeği kullanıldıysa) manifest_analyzer'dan doldur
    app_info = dict(manifest_analysis.get("app_info") or {})
    for k, v in (extracted.get("app_info") or {}).items():
        if v not in (None, "", "Bilinmiyor"):
            app_info[k] = v
    if not app_info.get("app_name"):
        app_info["app_name"] = app_info.get("package_name") or apk_path.stem

    permissions = extracted.get("permissions") or []
    if not permissions and isinstance(manifest_analysis.get("permission_summary"), dict):
        permissions = manifest_analysis["permission_summary"].get("all", [])

    return {
        "app_info": app_info,
        "permissions": permissions,
        "permission_summary": manifest_analysis["permission_summary"],
        "components": manifest_analysis["components"],
        "extraction_stats": {
            "extractor_used": extractor_used,
            "manifest_length": len(extracted["manifest"]),
            "resources_count": len(extracted["resources"]),
            "code_items_count": len(extracted["code"]),
        },
        "scan_result": scan_result,
    }


# ---------------------------------------------------------------------------
# API Uçları ve Frontend Sunumu
# ---------------------------------------------------------------------------
@app.get("/", tags=["Arayüz"], include_in_schema=False)
def serve_frontend() -> Any:
    """Ana sayfada web arayüzünü (frontend/index.html) sunar; yoksa API durumunu döner."""
    for candidate in (FRONTEND_DIR / "index.html", FRONTEND_DIR / "frontend-taslak.html"):
        if candidate.is_file():
            return FileResponse(candidate, media_type="text/html; charset=utf-8")
    return health_check()


@app.get("/health", tags=["Sistem"], summary="Sağlık kontrolü")
@app.get("/api/health", tags=["Sistem"], summary="API sağlık kontrolü")
def health_check() -> dict[str, Any]:
    """Backend servisinin çalışır durumda olduğunu ve kural/motor durumunu döner."""
    rules_count = 0
    if SCANNER_AVAILABLE:
        try:
            loaded = _get_rules()
            rules_count = len(loaded) if hasattr(loaded, "__len__") else 0
        except Exception as exc:
            logger.warning("Kurallar sağlık kontrolünde yüklenemedi: %s", exc)

    return {
        "status": "ok",
        "service": "Mobil Uygulama Analiz Aracı API",
        "scanner_connected": SCANNER_AVAILABLE,
        "manifest_analyzer_connected": MANIFEST_ANALYZER_AVAILABLE,
        "apk_extractor_connected": APK_EXTRACTOR_AVAILABLE,
        "unpacker_connected": UNPACKER_AVAILABLE,
        "rules_count": rules_count,
        "docs_url": "/docs",
    }


@app.post(
    "/analyze",
    tags=["Analiz"],
    summary="Tek bir APK dosyasını analiz eder",
    description=(
        "Yüklenen .apk dosyasından uygulama künyesini, izin listesini ve 3 katmanlı tarama "
        "verisini (manifest, resources, code) çıkarır; tarama motoruna gönderip sonucu JSON döner."
    ),
)
async def analyze_apk(
    file: UploadFile = File(..., description="Analiz edilecek Android .apk dosyası"),
) -> dict[str, Any]:
    """Tek bir .apk dosyasını tarar ve uygulama künyesiyle birleştirilmiş raporu döner."""
    temp_apk: Path | None = None
    try:
        temp_apk = await _save_upload_to_temp_apk(file, field_label="file")
        rules = _get_rules()
        return await run_in_threadpool(_analyze_single_apk_file, temp_apk, rules)
    except InvalidAPKError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("APK analizi sırasında beklenmeyen hata oluştu.")
        raise HTTPException(status_code=500, detail=f"Analiz sırasında sunucu hatası oluştu: {exc}") from exc
    finally:
        _cleanup_temp_file(temp_apk)


@app.post(
    "/compare",
    tags=["Karşılaştırma"],
    summary="v1 ve v2 APK sürümlerini karşılaştırır",
    description=(
        "Yarışma demosundaki 'Önce / Sonra' karşılaştırması için v1_file ve v2_file olmak üzere "
        "iki .apk dosyasını tarar ve iyileşme raporunu JSON olarak döner."
    ),
)
async def compare_apks(
    v1_file: UploadFile = File(..., description="Eski sürüm (v1 - açıklı) .apk dosyası"),
    v2_file: UploadFile = File(..., description="Yeni sürüm (v2 - düzeltilmiş) .apk dosyası"),
) -> dict[str, Any]:
    """İki .apk dosyasını (v1 ve v2) tarar ve karşılaştırma / iyileşme raporunu döner."""
    temp_v1: Path | None = None
    temp_v2: Path | None = None
    try:
        temp_v1 = await _save_upload_to_temp_apk(v1_file, field_label="v1_file")
        temp_v2 = await _save_upload_to_temp_apk(v2_file, field_label="v2_file")

        rules = _get_rules()
        v1_analysis = await run_in_threadpool(_analyze_single_apk_file, temp_v1, rules)
        v2_analysis = await run_in_threadpool(_analyze_single_apk_file, temp_v2, rules)

        comparison_report = await run_in_threadpool(
            compare_scans, v1_analysis["scan_result"], v2_analysis["scan_result"]
        )

        return {
            "v1": v1_analysis,
            "v2": v2_analysis,
            "comparison": comparison_report,
        }
    except InvalidAPKError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("APK karşılaştırması sırasında beklenmeyen hata oluştu.")
        raise HTTPException(status_code=500, detail=f"Karşılaştırma sırasında sunucu hatası oluştu: {exc}") from exc
    finally:
        _cleanup_temp_file(temp_v1)
        _cleanup_temp_file(temp_v2)


if __name__ == "__main__":
    app_target = f"{__package__}.main:app" if __package__ else "main:app"
    uvicorn.run(app_target, host="0.0.0.0", port=8000, reload=True)
