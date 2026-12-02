# ModGate (Model Gümrüğü) — Aşama 1: Karantina ve Kayıt

Kapalı ağa alınacak bir model (tek dosya ya da Hugging Face tarzı dizin) bu aşamada:

1. **Güvenli şekilde toplanır.** Dizin symlink takip edilmeden gezilir. Symlink, FIFO veya cihaz dosyası, `..` içeren ya da kontrol karakteri içeren isimler görülürse girişin tamamı reddedilir.
2. **Karantinaya kopyalanır ve aynı anda hash'lenir.** SHA-256, diske yazılan baytların kendisinden hesaplanır. Bu yüzden hash, kaynağın bir an önceki hâlini değil saklanan kopyayı tarif eder (TOCTOU'ya karşı). Kaynak `O_NOFOLLOW` ile açılır.
3. **Formatı içerikten tespit edilir.** Uzantıya bakılmaz, magic byte'lara bakılır. **Hiçbir şey deserialize edilmez.** Tespit karantinadaki kopya üzerinde yapılır.
4. **Manifest ve manifest özeti çıkarılır.** Özet, tüm dosyaların (yol, boyut, sha256) üçlüsünden hesaplanır.
5. **Bilinen-kötü kontrolü yapılır.** Daha önce `REJECTED` olmuş bir dosyayla aynı hash'e sahip dosya varsa giriş otomatik reddedilir. Dosya yeniden adlandırılmış olsa da yakalanır.
6. **Tek bir DB transaction'ı içinde** kayıt yapılır, staging → karantina taşıması atomik `rename` ile yapılır ve kopya salt okunur hâle getirilir.
7. **Hash zincirli audit log'a** bir kayıt düşülür.

Bağımlılık yok, sadece Python standart kütüphanesi (≥3.10) kullanılıyor. Bu sayede kapalı ağa doğrudan taşınabilir.

## Kurulum ve kullanım

```bash
pip install -e '.[test]'
export MODGATE_STORE=/srv/modgate        # varsayılan: ./modgate-store

modgate intake ./bert-tiny --source hf://prajjwal1/bert-tiny
modgate list [--status QUARANTINED]
modgate show <id> [--json]
modgate verify <id>          # karantinadaki kopyayı yeniden hash'le, registry ile karşılaştır
modgate reject <id> --reason "..."
modgate audit-verify         # audit zincirini doğrula
```

Çıkış kodları: `0` başarılı · `1` hata · `3` girişte reddedildi · `4` doğrulama başarısız.
Kodlar CI/pipeline'da doğrudan kullanılabilir.

Örnek çıktı:

```
20261126T080301Z-f6197788  QUARANTINED  risk=high  4 files, 154 B
manifest sha256: 92cba027...
  [    low] text           config.json
  [    low] safetensors    model.safetensors  (1 tensors)
  [   high] python_source  modeling_custom.py  (python source (trust_remote_code risk))
  [    low] text           sub/tokenizer.json
```

## Format tespiti ve risk ipucu

Risk seviyesi bir **karar değil, yönlendirme ipucudur.** Asıl kararı tarama aşaması verir.

| Format | Nasıl tanınır | Risk |
|---|---|---|
| safetensors | u64 header uzunluğu + JSON header + offset tutarlılığı | low (sondan fazla bayt varsa / offset bozuksa medium) |
| pickle | `\x80` + protokol 2–5; protokol 0/1 için uzantı | **high** |
| PyTorch zip | zip içinde `.pkl` | **high** |
| Keras v3 (.keras) | zip içinde `config.json` + `.weights.h5` | **high** (Lambda katmanları) |
| Python kaynak (.py) | uzantı | **high** (`trust_remote_code`) |
| NumPy .npy | `\x93NUMPY`; `object` dtype ise | medium / **high** |
| GGUF | `GGUF` | medium (Jinja chat_template) |
| HDF5, ONNX, TF SavedModel | magic / dosya adı | medium |
| JSON/TXT/YAML | uzantı + geçerli UTF-8 | low |
| bilinmeyen / başka zip | — | unknown (şüpheli say) |

Uzantı ile içerik uyuşmazsa (ör. `model.safetensors` adlı bir pickle) not düşülür ve risk en az `medium` yapılır.

## Depo yapısı

```
<store>/
  registry.db                   SQLite: intakes, files, status_history
  audit.log                     JSONL, her satır önceki satırın hash'ini taşır
  quarantine/<id>/manifest.json salt okunur
  quarantine/<id>/files/...     salt okunur kopya
  .staging/<id>/                sadece giriş sürerken
```

## Durum makinesi

```
QUARANTINED → SCANNING → CONVERTING → SIGNING → RELEASED
      ↘           ↘            ↘          ↘          ↘
                        REJECTED  (RELEASED → REJECTED = geri çekme)
```

Geçişler `Registry.set_status()` içinde kontrol edilir. Her geçiş `status_history` tablosuna kaydedilir.
Sonraki aşamalar (tarama, dönüştürme, imzalama) bu API'yi kullanacak.

## Sonraki aşamaya arayüz

Tarama aşaması şunu yapacak:

```python
store, reg = Store(root), Registry(Store(root).db)
for row in reg.list(Status.QUARANTINED):
    reg.set_status(row["id"], Status.SCANNING, "scanner")
    for f in reg.files(row["id"]):       # format + risk ipucuna göre tarayıcı seç
        path = store.files_dir(row["id"]) / f["path"]
        ...
```

## Üretim için notlar (rapora da girebilir)

- Salt okunur dosya izinleri sadece kazara değişikliğe karşı koruma sağlar. Gerçek ortamda karantina dizini **ayrı bir servis kullanıcısına** ait olmalı ve `noexec,nosuid,nodev` ile mount edilmeli.
- Audit log kurcalamayı *fark ettirir* ama tek başına engellemez. Son hash, imzalama aşamasındaki attestation'a gömülerek sabitlenmeli.
- `verify` komutu, tarama başlamadan hemen önce çalıştırılabilir. Karantinadayken değişen model taramaya girmez.

## Testler

```bash
python -m pytest -q     # 19 test
```

Testlerin kapsadığı durumlar: format tespiti (kılık değiştirmiş pickle dahil), symlink/FIFO/kötü isim reddi, boyut limiti, kurcalama tespiti, bilinen-kötü hash ile otomatik ret, aynı içerik uyarısı, durum geçişleri, audit zincirinde değişiklik tespiti, uçtan uca CLI.
