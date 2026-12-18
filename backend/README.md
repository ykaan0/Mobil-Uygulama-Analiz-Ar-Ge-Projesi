# 1. Ekip — Mobil Uygulama Güvenlik Analiz Motoru (`backend/`)

Bu klasör, **Proje 02: Mobil Uygulama Analiz Aracı** projesinin arka plan Python analiz motorunu içerir.

## Dosya Listesi

| Dosya | Görevi |
| :--- | :--- |
| `scanner.py` | YAML kural yükleyici (`load_rules`), Shannon entropisi (`calculate_entropy`), tavanlı azalan puan kesintisi (`calculate_deduction`), katman bazlı tarama motoru (`run_scan`) ve v1–v2 karşılaştırma (`compare_scans`). |
| `manifest_analyzer.py` | `AndroidManifest.xml` üzerindeki hassas izinleri, riskli geliştirici ayarlarını (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`, SDK seviyeleri) ve sabit ID'li dışa açık bileşenleri (`activity`, `service`, `receiver`, `provider`) analiz eder. |
| `axml_decoder.py` | APK içindeki ikili (**Binary AXML**), AAB içindeki (**Protobuf XML**) ve düz UTF-8/BOM'lu `AndroidManifest.xml` dosyalarını okunabilir XML'e dönüştürür. |
| `unpacker.py` | `.apk` ve `.aab` paketlerini Zip Slip ve Zip Bomb korumasıyla açar; ikili `res/*.xml` dosyalarını ayıklar, DEX metin sabitlerini ve (kuruluysa) `jadx`/`apktool` çıktılarını `scanner.py` formatına hazırlar. |
| `cli.py` | Terminalden tek komutla tam tarama (manifest + YAML kuralları + entropi) ve isteğe bağlı v1–v2 karşılaştırması yapan komut satırı arayüzü. |
| `test_sample.py` | `com.campuspay.demo` paket yapısıyla ikili AXML, AAB Protobuf, manifest kuralları, YAML okuma, entropi, tavanlı kesinti ve v1–v2 karşılaştırmasını doğrulayan kapsamlı test betiği. |
| `requirements.txt` | Backend için gerekli Python paket listesi (`fastapi`, `uvicorn[standard]`, `python-multipart`, `androguard`, `PyYAML`, `lxml`). |

## Kurulum ve Çalıştırma

1. Gerekli paketleri kurun:
   ```bash
   pip install -r backend/requirements.txt
   ```
2. Tüm doğrulama testlerini çalıştırın:
   ```bash
   python backend/test_sample.py
   ```
3. Terminalden tek komutla APK veya AAB tarayın:
   ```bash
   python backend/cli.py uygulama.apk --rules rules/
   python backend/cli.py uygulama.aab --rules "rules/*.yaml" --output rapor.json
   python backend/cli.py demo_v1.apk --compare demo_v2.apk --rules rules/
   ```

## `scanner.py` Kullanım Örneği

```python
from backend.scanner import load_rules, run_scan, compare_scans

rules = load_rules("rules/")  # veya load_rules("rules/*.yaml")

v1_res = run_scan(extracted_v1, rules)
v2_res = run_scan(extracted_v2, rules)
diff = compare_scans(v1_res, v2_res)

print(v1_res["score"], v1_res["grade"])   # örn. 28, "F"
print(diff["score_diff"])                 # örn. +68
```
