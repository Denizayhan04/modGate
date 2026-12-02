# Prompt 01 — Sinyal modeli, statik aşama iskeleti, tarayıcı sarmalayıcıları, CI
# Sahibi: Deniz · Hafta 1 · Ortam: M1 Mac

Önce CLAUDE.md'yi ve `.claude/skills/` altındaki üç skill'i oku. Sonra mevcut kodu
(`src/modgate/`, `tests/`) incele. Kodlamaya başlamadan bana kısa bir plan göster ve
onay bekle.

## Hedef

ModGate'in 2. aşaması olan statik taramanın altyapısını kur. Bu PR'da kendi opcode
analizimiz YOK (o Eren'in işi, ayrı PR); sadece ortak sinyal modeli, statik aşama
çerçevesi ve dört dış tarayıcının sarmalayıcıları.

## İstenenler

1. **`src/modgate/signals.py`** (stdlib-only)
   - `Severity` enum: `CRITICAL`, `SUSPICIOUS`, `INFO`, `ERROR`.
   - `Signal` frozen dataclass: `source`, `severity`, `file`, `kind`, `evidence: dict`, `at`.
   - Registry'ye `signals` tablosu (`intake_id`, `stage`, alanlar, `evidence` JSON) ve
     `record(registry, intake_id, stage, signals)` / `load(registry, intake_id)` fonksiyonları.
   - Aynı aşama ikinci kez çalışırsa o aşamanın eski sinyalleri değiştirilsin (idempotent).

2. **`src/modgate/static/`**
   - `base.py`: `StaticAnalyzer` protokolü — `name`, `version()`, `analyze(path) -> list[Signal]`.
   - `runner.py`: bir intake için: `verify()` → durum `SCANNING` → her dosyaya, format
     ipucuna göre uygun analizörleri çalıştır → sinyalleri kaydet → audit'e yaz.
     Durumu SCANNING'de bırak (kararı ileride `decide/` verecek).
   - Analizör seçimi: pickle / pytorch_zip / numpy(object) / unknown → hepsi;
     safetensors / text → sadece `INFO kind="skipped_safe_format"`.

3. **Dört sarmalayıcı** (`scanner-wrapper` skill'ine birebir uy):
   picklescan, modelscan, fickling, modelaudit.
   - `tools/requirements-<ad>.txt` (sürümler sabit, hash'li) ve `tools/setup_scanners.sh`.
   - Her biri subprocess, zaman aşımı (varsayılan 120 s), JSON çıktı varsa onu kullan.
   - Ciddiyet eşleme tablosunu her sarmalayıcının docstring'ine yaz.
   - Fixture tabanlı parser testleri + `@pytest.mark.scanner` entegrasyon testleri.

4. **CLI**: `modgate scan <id>` ve `modgate signals <id> [--json]`.

5. **CI**: `.github/workflows/ci.yml` — ubuntu-latest ve macos-latest, Python 3.11 ve 3.13,
   `ruff check` + `pytest -q -m "not scanner"`. Ayrı bir job'da ubuntu üzerinde
   `setup_scanners.sh` + `pytest -m scanner`.

## Kabul kriterleri

- Mevcut 19 test + yenileri yeşil.
- Kılık değiştirmiş canary pickle (`model.safetensors` adında) en az bir tarayıcıdan
  `CRITICAL` veya `SUSPICIOUS` alıyor.
- Tarayıcı venv'i silinince ilgili dosya için `ERROR` sinyali çıkıyor (fail-closed testi).
- Hiçbir testte ya da kodda model deserialize edilmiyor (`grep -rn "pickle.load\|torch.load" src tests`
  sadece yorum/dokümantasyon döndürmeli).
- README'ye "Aşama 2: Statik tarama" bölümü (Türkçe) eklendi.

Bittiğinde: değişen dosyaların listesi, her tarayıcının sabitlenen sürümü ve
ciddiyet eşleme tablosunun özetini ver.
