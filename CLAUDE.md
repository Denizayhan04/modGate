# ModGate (Model Gümrüğü)

Kapalı ağlara alınacak AI modelleri için güvenlik hattı. Model önce karantinaya alınır,
statik olarak taranır, gVisor sandbox'ında davranışı gözlenir, safetensors'a dönüştürülür,
imzalanır ve kurum içi registry'ye yayınlanır. Kubernetes admission webhook imzasız modeli
çalıştırmaz.

Tek geliştirici (Deniz); proje baştan sona tek bir Ubuntu x86_64 masaüstünden (laboratuvar makinesi) yürütülür.
İşi başkasına devretmeyi veya ikinci bir makineyi varsayma. Bitirme projesi (teslim: Ocak 2027) ve hazırlanmakta olan bir makale.
`sudo` gerektiren her şeyi kullanıcı çalıştırır: komutları ve ne yaptıklarını önce göster.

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
5. **Çekirdek stdlib-only.** `intake`, `registry`, `audit`, `decide`, `sign`, `bench`, sinyal modeli dış
   bağımlılık almaz. Dış araçlar (picklescan, modelscan, fickling, modelaudit, model-signing, torch)
   ayrı virtualenv'de, subprocess olarak çağrılır; sürümleri `tools/requirements-*.txt`
   içinde hash'leriyle sabitlenir.
6. **Test örnekleri yalnızca zararsız payload içerir.** Bkz. `test-samples` skill'i.
   Gerçek reverse shell, veri sızdırma, silme vb. payload yazılmaz.
7. **Her değişiklik testlerle gelir.** `python -m pytest -q` yeşil olmadan iş bitmiş sayılmaz.

## Mevcut durum

```
src/modgate/
  formats.py    içerik tabanlı format tespiti (sadece bayt okur; metin uzantılı pickle akışı text sayılmaz)
  intake.py     karantina + kayıt (intake(), verify())
  registry.py   SQLite registry, Status durum makinesi, TRANSITIONS; tablolar: signals, decisions,
                sandbox_runs, conversions, signatures, blocked_files
  audit.py      hash zincirli JSONL audit log
  signals.py    Signal/Severity veri modeli
  static/       beş analizci: picklescan, modelscan, fickling, modelaudit (dış, venv) + opcode (kendi, süreç içi)
  decide/       policy.json + engine: sinyallerden ACCEPT / CONVERT_ONLY / NEEDS_DYNAMIC / REJECT
  sandbox/      SandboxBackend, gVisor uygulaması, strace ayrıştırıcı, davranış kuralları, convert/observe modları
  convert/      CONVERTING -> SIGNING: sandbox çıktısının (conversions kaydı) yeniden doğrulanması
  sign/         OpenSSF model_signing (anahtar tabanlı), attestation, release dizini
  bench/        benchmark: ModGate (static_only, full) + dört tarayıcı vanilla
  store.py util.py cli.py
tools/          setup_scanners.sh, setup_sandbox.sh, build_guest.sh, requirements-*.txt (hash'li),
                fetch_devset.py, select_interim.py, dev_decisions.py, dev_sandbox.py, sandbox/ (sarmalayıcı)
tests/          pytest (conftest.py'de zararsız örnek üreticiler)
data/dev/       geliştirme verisi (MANIFEST.tsv git'te, dosyalar git dışı)
data/interim/   ara test seti: SELECTION.md ve MANIFEST.tsv git'te, dosyalar git dışı; v1 için bir kez koşuldu, v2'den
                itibaren geliştirme verisi
data/heldout/   PickleBall veri seti — DOKUNMA
```

Henüz yok: yayın (`release/`: zot + ORAS) ve `admit/` (Kubernetes admission webhook, Go).

Yeni bir hat aşaması eklerken `modgate-stage` skill'ini, yeni bir dış tarayıcı sararken
`scanner-wrapper` skill'ini, test örneği üretirken `test-samples` skill'ini oku.

## Komutlar

```bash
python -m pytest -q                 # tüm testler
python -m pytest tests/test_x.py -q # tek dosya
ruff check src tests                # lint
modgate --store ./modgate-store intake <yol>
modgate bench --dataset data/dev --sandbox   # sonuç bench-results/ altına (git dışı)
```

## Ortam

Tek makine: Ubuntu x86_64 masaüstü (laboratuvar). Tarayıcı venv'leri `tools/venvs/`, gVisor (`runsc`) ve kök sahipli
sarmalayıcı `tools/setup_sandbox.sh` ile (sudo'yu kullanıcı çalıştırır), torch'lu konuk ortamı `tools/build_guest.sh` ile
kurulur. Sandbox yalnızca `modgate-store/` altındaki işleri kabul eder (`/etc/modgate/sandbox.conf`). Zararlı örnekler
(dev/interim) yalnızca opak bayt olarak indirilir; modelleri yükleyen her şey sandbox içindedir.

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
- Ara test seti (`data/interim/`): seçim kuralları (`SELECTION.md`) aday listesine bakılmadan yazılır; set dondurmadan
  önce taranmaz/açılmaz ve dondurmadan sonra **bir kez** koşulur (`modgate bench --final`, `policy.json` `frozen: true`
  gerekir). Sonuca bakıp kural değiştirmek seti tüketir; yeni sürüm yeni ara set ister.
- Dondurma: `policy.json` `frozen: true`/`version: "1"` tek commit; `git tag rules-v1`; hash `data/interim/FREEZE.md`'ye
  ayrı commit'te yazılır. Ayrıntı README'de ("Ara test seti ve dondurma prosedürü").
- Her tarayıcının sürümü ve ayarları sonuç dosyasına yazılır.
