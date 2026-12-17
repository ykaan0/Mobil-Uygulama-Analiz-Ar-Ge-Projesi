# 1. Ekip (Kişi B) — Dosya Açma, İzin Kontrolü ve Terminal Desteği

Bu klasör, **Proje 02: Mobil Uygulama Analiz Aracı** projesinde **1. Ekip — Kişi B** görevlerini yerine getiren Python modüllerini içerir.

## Dosya Yapısı

| Dosya | Görevi |
| :--- | :--- |
| `unpacker.py` | `.apk` ve `.aab` paketlerini güvenli şekilde (Zip Slip korumalı) açar, `AndroidManifest.xml` ve `classes.dex` metinlerini/kodlarını çıkarır. |
| `axml_decoder.py` | APK içindeki ikili (Binary AXML) ve AAB içindeki Protobuf `AndroidManifest.xml` dosyalarını okunabilir XML'e dönüştürür. |
| `manifest_analyzer.py` | İstenen izinleri, riskli geliştirici ayarlarını (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`) ve korumasız dışa açık bileşenleri analiz eder. |
| `cli.py` | Aracın terminalden tek komutla çalışmasını sağlar (Türkçe özet rapor + JSON çıktısı). |
| `test_sample.py` | Gerçek bir APK olmadan bile sistemin çalıştığını doğrulayan hazır test betiği. |

## Kurulum ve Çalıştırma

1. Bilgisayarınıza **Python 3.10+** kurun (kurulum ekranında **"Add python.exe to PATH"** kutucuğunu mutlaka işaretleyin).
2. Proje klasöründe terminal açıp hazır testi çalıştırın:
   ```bash
   python backend/test_sample.py
   ```
3. Gerçek bir APK veya AAB dosyasını analiz etmek için:
   ```bash
   python backend/cli.py uygulama.apk
   python backend/cli.py uygulama.aab --output rapor.json
   python backend/cli.py uygulama.apk --extract-dir ./cikarilan_dosyalar
   ```

## 1. Ekip — Kişi A ile Entegrasyon Örneği

Kişi A, web sunucusundan gelen APK/AAB dosyasını şu iki satırla açıp analiz edebilir:

```python
from backend import unpack_package, analyze_manifest

# 1) Paketi aç (çıkarılan tüm taranabilir dosyalar unpack_res.scannable_files içindedir)
unpack_res = unpack_package("yuklenen_uygulama.apk")

# 2) Manifest izinlerini ve riskli ayarları analiz et
manifest_sonuc = analyze_manifest(unpack_res.decoded_manifest_path)

# 3) Kişi A kendi kural tarayıcısını unpack_res.scannable_files üzerinde çalıştırabilir
for dosya in unpack_res.scannable_files:
    pass  # YAML kurallarını uygula

# İş bitince geçici klasörü temizle
unpack_res.cleanup()
```
