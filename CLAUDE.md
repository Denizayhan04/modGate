# ModGate (Model Gümrüğü)

Kapalı ağlara alınacak AI modelleri için güvenlik hattı. Model önce karantinaya alınır,
statik olarak taranır, gVisor sandbox'ında davranışı gözlenir, safetensors'a dönüştürülür,
imzalanır ve kurum içi registry'ye yayınlanır. Kubernetes admission webhook imzasız modeli
çalıştırmaz.

Ekip: Deniz (DevOps/DevSecOps: sandbox, imza, registry, admission, CI) ve
Eren (AI/veri: statik analiz, veri setleri, karar politikası, dönüştürme).
Bitirme projesi (teslim: Ocak 2027) ve hazırlanmakta olan bir makale.

## DEĞİŞMEZ KURALLAR

Bunlar pazarlık konusu değil. Bir görev bunlardan birini çiğnemeyi gerektiriyorsa dur ve sor.

1. **Model dosyaları sandbox dışında asla deserialize edilmez.** `pickle.load(s)`,
   `torch.load`, `joblib.load`, `numpy.load(allow_pickle=True)`, `keras.models.load_model`,
   `from_pretrained` ve benzerleri yalnızca `sandbox/` içinden, gVisor container'ında çağrılır.
   Statik analiz yalnızca bayt okur (`pickletools.genops`, zip central directory, header).
   Testler dahil.
2. **Held-out test verisine dokunulmaz.** `data/heldout/` (PickleBall veri seti) okunmaz,
   listelenmez, içinden örnek alınmaz. Sadece `bench/` final koşusu, kullanıcı açıkça
   istediğinde ve karar kuralları dondurulduktan sonra kullanır.
3. **Fail-closed.** Tarayıcı hatası, zaman aşımı, parse edilemeyen çıktı, bilinmeyen format
   → `ERROR` sinyali → karar REJECT. Hiçbir hata sessizce yutulmaz veya "temiz" sayılmaz.
4. **Kararı sadece `decide/` verir.** Diğer modüller sinyal üretir, karar vermez.
5. **Çekirdek stdlib-only.** `intake`, `registry`, `audit`, `decide`, sinyal modeli dış
   bağımlılık almaz. Dış araçlar (picklescan, modelscan, fickling, modelaudit, torch)
   ayrı virtualenv'de, subprocess olarak çağrılır; sürümleri `tools/requirements-*.txt`
   içinde hash'leriyle sabitlenir.
6. **Test örnekleri yalnızca zararsız payload içerir.** Bkz. `test-samples` skill'i.
   Gerçek reverse shell, veri sızdırma, silme vb. payload yazılmaz.
7. **Her değişiklik testlerle gelir.** `python -m pytest -q` yeşil olmadan iş bitmiş sayılmaz.

## Mevcut durum

```
src/modgate/
  formats.py    içerik tabanlı format tespiti (sadece bayt okur)
  intake.py     karantina + kayıt (intake(), verify())
  registry.py   SQLite registry, Status durum makinesi, TRANSITIONS
  audit.py      hash zincirli JSONL audit log
  store.py      depo dizin düzeni
  util.py       sha256_file, canonical_json, utcnow_iso
  cli.py        `modgate` komutları
tests/          pytest (conftest.py'de zararsız örnek üreticiler)
```

## Hedef yapı (yeni modüller buraya eklenir)

```
src/modgate/
  signals.py    Signal/Severity veri modeli + registry tablosu
  static/       tarayıcı sarmalayıcıları + kendi opcode analizimiz
  sandbox/      SandboxBackend arayüzü, gVisor uygulaması, davranış toplayıcı
  decide/       sinyalleri birleştiren politika motoru
  convert/      sandbox içinde safetensors dönüşümü + eşdeğerlik testi
  sign/         OpenSSF model_signing (OMS) + attestation
  release/      OCI registry (zot + ORAS)
  bench/        benchmark modu + karşılaştırma düzeneği
admit/          Kubernetes admission webhook (Go)
tools/          dış araçların sabitlenmiş gereksinimleri ve kurulum betikleri
data/dev/       geliştirme verisi (SafePickle HF verisi + sentetik örnekler)
data/heldout/   PickleBall veri seti — DOKUNMA
```

Yeni bir hat aşaması eklerken `modgate-stage` skill'ini, yeni bir dış tarayıcı sararken
`scanner-wrapper` skill'ini, test örneği üretirken `test-samples` skill'ini oku.

## Komutlar

```bash
python -m pytest -q                 # tüm testler
python -m pytest tests/test_x.py -q # tek dosya
ruff check src tests                # lint
modgate --store ./modgate-store intake <yol>
```

## Ortamlar

- **M1 Mac (geliştirme):** intake, static, decide, sign, bench, CLI. Model yükleme yok.
- **Masaüstü Ubuntu x86_64 (laboratuvar):** sandbox, convert, release, admit, final benchmark.
  gVisor yalnızca burada (veya ağı kapalı ARM Linux VM'de, sadece sentetik örneklerle).

## Kod stili

- Python ≥3.10, `from __future__ import annotations`, dataclass'lar, type hint'ler.
- Tanımlayıcılar ve kod yorumları İngilizce; README ve raporlar Türkçe.
- Zaman damgaları UTC ISO-8601 (`util.utcnow_iso`). Hash'ler SHA-256 hex.
- Dosya yolları her zaman intake'e göreli POSIX yolu (`FileEntry.path` ile aynı).
- Yeni registry tablosu = `registry.py` içindeki `SCHEMA`'ya `CREATE TABLE IF NOT EXISTS`.

## Değerlendirme hijyeni (makale için kritik)

- Geliştirme ve test setleri SHA-256 düzeyinde ayrıştırılır; çakışan dosya dev setinden çıkar.
- MalHug ve Casey et al. örnekleri PickleBall test setinin kaynağıdır; dev setine girmez.
- Karar kuralları PickleBall koşusundan önce dondurulur; dondurma commit hash'i kaydedilir.
- Her tarayıcının sürümü ve ayarları sonuç dosyasına yazılır.
