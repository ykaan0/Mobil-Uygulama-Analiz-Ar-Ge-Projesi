"""
Kural Tabanlı Tarama, Entropi ve v1-v2 Karşılaştırma Motoru (1. Ekip)

Bu modül şu 5 temel fonksiyonu sağlar:
- load_rules(rules_source) -> list[dict]
- calculate_entropy(text: str) -> float
- calculate_deduction(base_penalty: int, occurrence_count: int) -> int
- run_scan(extracted_data: dict, rules: list[dict]) -> dict
- compare_scans(v1_result: dict, v2_result: dict) -> dict
"""

from __future__ import annotations

import glob
import logging
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    import yaml  # type: ignore
except ImportError:  # PyYAML henüz kurulmadıysa yedek basit ayrıştırıcı kullanılır
    yaml = None

logger = logging.getLogger(__name__)

# Zorunlu kural alanları
REQUIRED_RULE_FIELDS = ("id", "pattern", "severity")

# Kanıt sınırları
MAX_EVIDENCES_PER_FINDING = 5
MAX_EVIDENCE_LENGTH = 140

# Shannon entropisi eşik değerleri
ENTROPY_MIN_LENGTH = 20
ENTROPY_THRESHOLD = 4.5

# Standart risk seviyesi eşlemeleri
SEVERITY_NORMALIZATION: Dict[str, str] = {
    "KRİTİK": "KRİTİK",
    "KRITIK": "KRİTİK",
    "CRITICAL": "KRİTİK",
    "YÜKSEK": "YÜKSEK",
    "YUKSEK": "YÜKSEK",
    "HIGH": "YÜKSEK",
    "ORTA": "ORTA",
    "MEDIUM": "ORTA",
    "MODERATE": "ORTA",
    "DÜŞÜK": "DÜŞÜK",
    "DUSUK": "DÜŞÜK",
    "LOW": "DÜŞÜK",
    "INFO": "DÜŞÜK",
}

# Entropi taramasında aday token çıkarmak için düzenli ifade
_TOKEN_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_\-.$!@#%^&*]{20,256}")

# Yanlış alarm (false positive) filtre desenleri
_FP_URL_RE = re.compile(r"^(?:https?|ftp|content|file|android|market|mailto)://", re.IGNORECASE)
_FP_SMALI_OR_CLASS_RE = re.compile(r"^L[a-zA-Z0-9_$/]+;$")
_FP_JAVA_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-zA-Z0-9_$]+){2,}$")
_FP_CAMEL_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_FP_PATH_RE = re.compile(r"(?:^|/)[a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]+$")
_FP_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_FP_ANDROID_CONST_RE = re.compile(r"^[A-Z0-9_]{20,}$")
_FP_JVM_SYNTHETIC_RE = re.compile(
    r"(?:^\$|Kt\$|\$lambda\$|\$\$|ComposableSingletons|\$[a-zA-Z0-9_]+\$[0-9]+)"
)


def score_to_grade(score: int) -> str:
    """100 üzerinden güvenlik puanını A-F harf notuna çevirir."""
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def normalize_severity(severity: Any) -> str:
    """Risk seviyesi metnini standart Türkçe anahtarlara (KRİTİK/YÜKSEK/ORTA/DÜŞÜK) çevirir."""
    raw = str(severity or "ORTA").strip().upper()
    return SEVERITY_NORMALIZATION.get(raw, "ORTA")


# ============================================================================
# 1) load_rules
# ============================================================================

def load_rules(rules_source: str | Path) -> List[Dict[str, Any]]:
    """
    YAML kural dosyalarını okur, doğrular ve tek bir liste halinde döndürür.

    Desteklenen girişler:
    - Klasör yolu (örn. "../rules" veya "rules"): içindeki tüm .yaml ve .yml dosyaları okunur.
    - Glob deseni (örn. "../rules/*.yaml"): eşleşen tüm dosyalar okunur.
    - Tek bir .yaml / .yml dosya yolu.

    Eksik zorunlu alan (id, pattern, severity) veya hatalı regex içeren kurallar
    programı çökertmeden atlanır ve log uyarısı verilir.
    """
    if not rules_source:
        logger.warning("Kural kaynağı belirtilmedi.")
        return []

    source_str = str(rules_source)
    yaml_files = _resolve_rule_files(source_str)
    if not yaml_files:
        logger.warning("Kural kaynağı için YAML dosyası bulunamadı: %s", source_str)
        return []

    valid_rules: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    for file_path in yaml_files:
        try:
            raw_text = file_path.read_text(encoding="utf-8-sig")
            parsed = _parse_yaml_text(raw_text)
        except Exception as exc:
            logger.warning("YAML dosyası okunamadı (%s): %s", file_path, exc)
            continue

        if parsed is None:
            continue

        if isinstance(parsed, dict):
            raw_rules = parsed.get("rules", [])
        elif isinstance(parsed, list):
            raw_rules = parsed
        else:
            logger.warning("Beklenmeyen YAML kök yapısı (%s): dict veya list olmalı.", file_path)
            continue

        if not isinstance(raw_rules, list):
            logger.warning("'rules' alanı liste değil (%s).", file_path)
            continue

        for idx, item in enumerate(raw_rules):
            validated = _validate_rule(item, file_path, idx)
            if validated is None:
                continue
            if validated["id"] in seen_ids:
                logger.warning(
                    "Tekrarlanan kural ID atlandı: %s (%s)", validated["id"], file_path.name
                )
                continue
            seen_ids.add(validated["id"])
            valid_rules.append(validated)

    return valid_rules


def _resolve_rule_files(source_str: str) -> List[Path]:
    """Klasör yolu, dosya yolu veya glob deseninden sıralı YAML dosya listesi üretir."""
    has_glob = any(ch in source_str for ch in ("*", "?", "["))
    if has_glob:
        matched = [
            Path(p).resolve()
            for p in glob.glob(source_str, recursive=True)
            if Path(p).is_file() and Path(p).suffix.lower() in {".yaml", ".yml"}
        ]
        return sorted(set(matched))

    path = Path(source_str)
    if path.is_dir():
        files = [
            p.resolve()
            for p in path.iterdir()
            if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
        ]
        return sorted(files)

    if path.is_file() and path.suffix.lower() in {".yaml", ".yml"}:
        return [path.resolve()]

    return []


def _validate_rule(item: Any, file_path: Path, idx: int) -> Optional[Dict[str, Any]]:
    """Tek bir kural sözlüğünü doğrular; hatalıysa log basıp None döndürür."""
    if not isinstance(item, dict):
        logger.warning("Geçersiz kural girdisi (%s #%d): sözlük değil.", file_path.name, idx + 1)
        return None

    missing = [f for f in REQUIRED_RULE_FIELDS if not item.get(f)]
    if missing:
        logger.warning(
            "Eksik zorunlu alanlar %s nedeniyle kural atlandı (%s #%d).",
            missing,
            file_path.name,
            idx + 1,
        )
        return None

    rule_id = str(item["id"]).strip()
    pattern = str(item["pattern"])

    # Regex derleme kontrolü
    try:
        re.compile(pattern)
    except re.error as exc:
        logger.warning(
            "Hatalı regex nedeniyle kural atlandı (%s - %s): %s",
            rule_id,
            file_path.name,
            exc,
        )
        return None

    # score_penalty sayısal doğrulama
    raw_penalty = item.get("score_penalty", 5)
    try:
        score_penalty = int(raw_penalty)
        if score_penalty < 0:
            score_penalty = 0
    except (ValueError, TypeError):
        logger.warning(
            "Geçersiz score_penalty (%r) için varsayılan 5 kullanılıyor (%s).",
            raw_penalty,
            rule_id,
        )
        score_penalty = 5

    target_raw = item.get("target", "all")
    if isinstance(target_raw, list):
        target: Any = [str(t).strip().lower() for t in target_raw if str(t).strip()]
    else:
        target = str(target_raw or "all").strip().lower()

    return {
        "id": rule_id,
        "name": str(item.get("name") or rule_id),
        "pattern": pattern,
        "target": target,
        "category": str(item.get("category") or "Genel Güvenlik"),
        "severity": normalize_severity(item.get("severity")),
        "score_penalty": score_penalty,
        "owasp": str(item.get("owasp") or "MASVS-CODE-2"),
        "cwe": str(item.get("cwe") or "CWE-200"),
        "description": str(item.get("description") or ""),
        "remediation": str(item.get("remediation") or ""),
        "case_insensitive": bool(item.get("case_insensitive", False)),
    }


def _parse_yaml_text(text: str) -> Any:
    """PyYAML varsa onu kullanır; yoksa temel kural YAML formatı için saf Python yedek ayrıştırıcı kullanır."""
    if yaml is not None:
        return yaml.safe_load(text)
    return _fallback_parse_rules_yaml(text)


def _fallback_parse_rules_yaml(text: str) -> Dict[str, List[Dict[str, Any]]]:
    """
    PyYAML kurulu olmayan ortamlarda standart kural YAML dosyalarını okuyabilen
    hafif saf Python ayrıştırıcısı.
    """
    rules: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for raw_line in text.splitlines():
        line = _strip_yaml_comment(raw_line).strip()
        if not line or line == "rules:":
            continue

        if line.startswith("- "):
            if current is not None:
                rules.append(current)
            current = {}
            rest = line[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                current[k.strip()] = _parse_yaml_scalar(v.strip())
        elif ":" in line and current is not None:
            k, v = line.split(":", 1)
            current[k.strip()] = _parse_yaml_scalar(v.strip())

    if current is not None:
        rules.append(current)

    return {"rules": rules}


def _strip_yaml_comment(line: str) -> str:
    """Tırnak içindeki '#' karakterlerini bozmadan YAML satır içi yorumlarını temizler."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_yaml_scalar(val: str) -> Any:
    """Temel YAML skaler değerlerini (string, int, bool, list) çözümler."""
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        quote = val[0]
        inner = val[1:-1]
        if quote == '"':
            # YAML çift tırnak kaçışlarını (\\, \", \n, \t) çöz
            inner = (
                inner.replace("\\\\", "\x00")
                .replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\x00", "\\")
            )
        return inner
    if val.startswith("[") and val.endswith("]"):
        items = [x.strip() for x in val[1:-1].split(",") if x.strip()]
        return [_parse_yaml_scalar(x) for x in items]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    try:
        return int(val)
    except ValueError:
        return val


# ============================================================================
# 2) calculate_entropy & yüksek entropili gizli anahtar tespiti
# ============================================================================

def calculate_entropy(text: str) -> float:
    """
    Verilen metnin Shannon entropisini (bit/karakter) hesaplar.

    Regex kalıbına uymayan, yüksek rastgelelikli (örn. uzunluk >= 20 ve entropi > 4.5)
    şüpheli API anahtarı / token dizelerini yakalamak için kullanılır.
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def is_likely_false_positive_token(token: str) -> bool:
    """
    Sıradan sınıf/metot adları, dosya/URL yolları, UUID'ler veya düz sabitleri
    yüksek entropili anahtar sanmamak için yanlış alarm filtresi uygular.
    """
    if len(token) < ENTROPY_MIN_LENGTH:
        return True
    if _FP_URL_RE.match(token):
        return True
    if _FP_SMALI_OR_CLASS_RE.match(token):
        return True
    if _FP_JAVA_PACKAGE_RE.match(token):
        return True
    if _FP_PATH_RE.search(token):
        return True
    if _FP_UUID_RE.match(token):
        return True
    if _FP_ANDROID_CONST_RE.match(token):
        return True
    if _FP_JVM_SYNTHETIC_RE.search(token):
        return True
    if token.count("$") >= 2:
        return True

    # Karakter çeşitliliği kontrolü: Gerçek anahtarlar/tokenlar genelde harf + rakam içerir
    has_lower = any("a" <= c <= "z" for c in token)
    has_upper = any("A" <= c <= "Z" for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_special = any(c in "+/=_-.$!@#%^&*" for c in token)

    # Yalnızca harflerden oluşan uzun camelCase/PascalCase metot adlarını ele
    if not has_digit and not has_special:
        return True

    # Sadece tek tip harf + alt çizgi (örn. get_user_profile_settings_data) ise ele
    if _FP_CAMEL_IDENT_RE.match(token) and not has_digit:
        return True

    # Çok sayıda nokta içeren paket/kaynak adlarını ele
    if token.count(".") >= 3:
        return True

    # En az 2 farklı karakter sınıfı + rakam (veya özel karakter + karışık büyük/küçük harf) olmalı
    class_count = sum([has_lower, has_upper, has_digit, has_special])
    if class_count < 3:
        return True

    return False


def _scan_high_entropy_secrets(
    texts: Sequence[str],
    already_matched_snippets: set[str],
    min_length: int = ENTROPY_MIN_LENGTH,
    threshold: float = ENTROPY_THRESHOLD,
) -> List[str]:
    """Metin koleksiyonundan yüksek entropili şüpheli gizli anahtar adaylarını çıkarır."""
    suspects: List[str] = []
    seen: set[str] = set()

    for block in texts:
        if not block:
            continue
        for match in _TOKEN_CANDIDATE_RE.finditer(block):
            token = match.group(0)
            if len(token) < min_length or token in seen:
                continue
            if is_likely_false_positive_token(token):
                continue
            # Zaten bir regex kuralıyla yakalanmışsa tekrar raporlama
            if any(token in m or (len(m) >= 8 and m in token) for m in already_matched_snippets):
                continue
            ent = calculate_entropy(token)
            if ent > threshold:
                seen.add(token)
                suspects.append(f"{_truncate_evidence(token, 90)} (entropi={ent:.2f})")

    return suspects


# ============================================================================
# 3) calculate_deduction
# ============================================================================

def calculate_deduction(base_penalty: int, occurrence_count: int) -> int:
    """
    Tavanlı azalan kesinti formülünü uygular:
    - occurrence_count <= 0 ise 0 döner.
    - İlk eşleşmede tam score_penalty, sonraki her tekrar için +1 puan eklenir.
    - Toplam kesinti ceil(base_penalty * 1.5) değerini geçemez.
    """
    if occurrence_count <= 0 or base_penalty <= 0:
        return 0
    cap = math.ceil(base_penalty * 1.5)
    raw = base_penalty + (occurrence_count - 1)
    return min(raw, cap)


# ============================================================================
# 4) run_scan
# ============================================================================

def run_scan(extracted_data: Dict[str, Any], rules: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Çıkarılmış uygulama verileri (manifest, resources, code) üzerinde YAML kurallarını
    ve Shannon entropi taramasını çalıştırır.

    Beklenen extracted_data yapısı:
        {
            "manifest": "<manifest ...>",
            "resources": ["..."],
            "code": ["..."]
        }
    """
    layers = _normalize_extracted_data(extracted_data)
    findings: List[Dict[str, Any]] = []
    matched_snippets_for_entropy: set[str] = set()

    # Aynı ID'li kuralları tekilleştirerek sırayla çalıştır
    aggregated_by_id: Dict[str, Dict[str, Any]] = {}
    rule_order: List[str] = []

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_id = str(rule.get("id", "")).strip()
        pattern_str = str(rule.get("pattern", ""))
        if not rule_id or not pattern_str:
            continue

        flags = re.MULTILINE
        if rule.get("case_insensitive"):
            flags |= re.IGNORECASE

        try:
            compiled = re.compile(pattern_str, flags)
        except re.error as exc:
            logger.warning("Tarama sırasında hatalı regex atlandı (%s): %s", rule_id, exc)
            continue

        target_texts = _select_target_texts(layers, rule.get("target", "all"))
        if not target_texts:
            continue

        matches: List[str] = []
        for text in target_texts:
            for m in compiled.finditer(text):
                matched_text = m.group(0).strip()
                if not matched_text:
                    continue
                matches.append(matched_text)
                matched_snippets_for_entropy.add(matched_text)

        if not matches:
            continue

        if rule_id not in aggregated_by_id:
            rule_order.append(rule_id)
            aggregated_by_id[rule_id] = {
                "rule": rule,
                "count": 0,
                "evidences": [],
                "seen_evidences": set(),
            }

        bucket = aggregated_by_id[rule_id]
        bucket["count"] += len(matches)
        for m_text in matches:
            clipped = _truncate_evidence(m_text, MAX_EVIDENCE_LENGTH)
            if (
                clipped not in bucket["seen_evidences"]
                and len(bucket["evidences"]) < MAX_EVIDENCES_PER_FINDING
            ):
                bucket["seen_evidences"].add(clipped)
                bucket["evidences"].append(clipped)

    for rule_id in rule_order:
        bucket = aggregated_by_id[rule_id]
        rule = bucket["rule"]
        count = bucket["count"]
        base_penalty = _safe_nonneg_int(rule.get("score_penalty", 5), default=5)
        deducted = calculate_deduction(base_penalty, count)

        findings.append(
            {
                "id": rule_id,
                "name": str(rule.get("name") or rule_id),
                "category": str(rule.get("category") or "Genel Güvenlik"),
                "severity": normalize_severity(rule.get("severity")),
                "score_penalty": base_penalty,
                "deducted_points": deducted,
                "owasp": str(rule.get("owasp") or "MASVS-CODE-2"),
                "cwe": str(rule.get("cwe") or "CWE-200"),
                "count": count,
                "evidences": bucket["evidences"],
                "description": str(rule.get("description") or ""),
                "remediation": str(rule.get("remediation") or ""),
            }
        )

    # Shannon entropisi ile regex'e yakalanmayan olası gizli anahtar/token taraması
    entropy_corpus = layers["resources"] + layers["code"]
    entropy_hits = _scan_high_entropy_secrets(entropy_corpus, matched_snippets_for_entropy)
    if entropy_hits:
        ent_base = 8
        ent_deducted = calculate_deduction(ent_base, len(entropy_hits))
        findings.append(
            {
                "id": "ENT-001",
                "name": "Yüksek Entropili Şüpheli Gizli Anahtar / Token",
                "category": "Gizli Bilgi",
                "severity": "ORTA",
                "score_penalty": ent_base,
                "deducted_points": ent_deducted,
                "owasp": "MASVS-STORAGE-2",
                "cwe": "CWE-798",
                "count": len(entropy_hits),
                "evidences": entropy_hits[:MAX_EVIDENCES_PER_FINDING],
                "description": (
                    "Bilinen anahtar kalıplarına uymayan ancak yüksek rastgelelik (Shannon entropisi > 4.5) "
                    "gösteren şüpheli metin dizeleri tespit edildi. Bu dizeler gizli API anahtarı, "
                    "özel erişim belirteci (token) veya şifreleme anahtarı olabilir."
                ),
                "remediation": (
                    "Tespit edilen yüksek entropili dizeleri gözden geçirin; gizli anahtar veya token ise "
                    "uygulama kodundan çıkarıp güvenli bir sunucu tarafı kasada saklayın."
                ),
            }
        )

    total_deducted = sum(item["deducted_points"] for item in findings)
    score = max(0, 100 - total_deducted)
    grade = score_to_grade(score)

    severity_summary = {"KRİTİK": 0, "YÜKSEK": 0, "ORTA": 0, "DÜŞÜK": 0}
    for item in findings:
        sev = item["severity"]
        severity_summary[sev] = severity_summary.get(sev, 0) + 1

    return {
        "score": score,
        "grade": grade,
        "severity_summary": severity_summary,
        "findings": findings,
    }


def _normalize_extracted_data(extracted_data: Optional[Dict[str, Any]]) -> Dict[str, List[str]]:
    """extracted_data içindeki manifest, resources ve code alanlarını metin listelerine dönüştürür."""
    data = extracted_data or {}

    def _to_str_list(val: Any) -> List[str]:
        if val is None:
            return []
        if isinstance(val, str):
            return [val] if val else []
        if isinstance(val, Iterable):
            return [str(x) for x in val if x]
        return [str(val)]

    return {
        "manifest": _to_str_list(data.get("manifest")),
        "resources": _to_str_list(data.get("resources")),
        "code": _to_str_list(data.get("code")),
    }


def _select_target_texts(layers: Dict[str, List[str]], target: Any) -> List[str]:
    """Kuralın target alanına göre yalnızca ilgili katman metinlerini döndürür."""
    if isinstance(target, list):
        targets = [str(t).strip().lower() for t in target]
    else:
        targets = [str(target or "all").strip().lower()]

    if "all" in targets:
        return layers["manifest"] + layers["resources"] + layers["code"]

    selected: List[str] = []
    for t in targets:
        if t in layers:
            selected.extend(layers[t])
    return selected


def _truncate_evidence(text: str, max_len: int = MAX_EVIDENCE_LENGTH) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def _safe_nonneg_int(val: Any, default: int = 5) -> int:
    try:
        num = int(val)
        return max(0, num)
    except (ValueError, TypeError):
        return default


# ============================================================================
# 5) compare_scans
# ============================================================================

def compare_scans(v1_result: Dict[str, Any], v2_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Eski (v1) ve yeni (v2) tarama sonuçlarını karşılaştırır.

    Bulguları sabit id (aynı id birden fazla kez geçiyorsa id + ilk kanıt) bazında
    eşleştirip giderilen, devam eden ve yeni oluşan açıkları döndürür.
    """
    v1_score = _extract_score(v1_result)
    v2_score = _extract_score(v2_result)

    v1_findings = v1_result.get("findings", [])
    v2_findings = v2_result.get("findings", [])

    v1_id_counts = Counter(str(f.get("id", "")) for f in v1_findings)
    v2_id_counts = Counter(str(f.get("id", "")) for f in v2_findings)
    shared_id_counts = v1_id_counts | v2_id_counts

    v1_map = _index_findings(v1_findings, shared_id_counts)
    v2_map = _index_findings(v2_findings, shared_id_counts)

    fixed_findings = [v1_map[k] for k in v1_map if k not in v2_map]
    persisting_findings = [v2_map[k] for k in v2_map if k in v1_map]
    new_findings = [v2_map[k] for k in v2_map if k not in v1_map]

    return {
        "v1_score": v1_score,
        "v2_score": v2_score,
        "score_diff": v2_score - v1_score,
        "fixed_findings": fixed_findings,
        "persisting_findings": persisting_findings,
        "new_findings": new_findings,
    }


def _extract_score(result: Dict[str, Any]) -> int:
    if "score" in result:
        return int(result["score"])
    if "security_score" in result:
        return int(result["security_score"])
    return 0


def _index_findings(
    findings: Sequence[Dict[str, Any]],
    id_counts: Optional[Counter[str]] = None,
) -> Dict[Tuple[str, ...], Dict[str, Any]]:
    """
    Bulguları sabit ID'ye göre indeksler. Aynı ID bir sonuçta birden fazla kez varsa
    (id, evidence) çiftiyle ayrıştırır.
    """
    counts = id_counts if id_counts is not None else Counter(str(f.get("id", "")) for f in findings)
    indexed: Dict[Tuple[str, ...], Dict[str, Any]] = {}

    for finding in findings:
        fid = str(finding.get("id", ""))
        if counts[fid] > 1:
            evidences = finding.get("evidences") or []
            ev_key = str(evidences[0]) if evidences else str(finding.get("evidence", ""))
            key: Tuple[str, ...] = (fid, ev_key)
        else:
            key = (fid,)
        indexed[key] = finding

    return indexed
