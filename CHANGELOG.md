# Değişiklik günlüğü

## v2-dev: "detector" profili (2026-12-20, çalışma sürümü, henüz donmadı)

**Bu tasarım ara test seti v1 sonuçları görüldükten sonra yapıldı.** Ara set (`results/interim-v1/`) kurallar v1 (`rules-v1`)
için tüketilmiştir ve sonuçları olduğu gibi raporlanır. v2 kurallarının ölçümünde ara set **kullanılmaz**; v2 yalnızca dev
setinde ölçülür, dondurulur ve gerçek test PickleBall'dur (kullanıcı açıkça isterse, `--final` ve `frozen: true` ile).
Nedenleri `results/interim-v1/ANALYSIS.md` açıklar: v1'in "kapı" ölçüsü ("bırakılabilir mi?") ile "zararlı mı?" ölçüsü
karışıyordu; zararlıların 17'si yalnızca `weights_only` reddiyle, benign'lerin tamamı aynı mekanizmayla bloklandı.

Değişenler:

- `decide/policy.json`: `version: "2-dev"`, yeni `detector` bloğu. **`gate` profili (üst düzey alanlar) bayt bayt aynı
  kuralları taşır**; sonuçları `modgate:gate` olarak (eski adı `modgate:full`) yeniden üretilebilir.
- `decide/engine.py`: `evaluate_detector` (saf fonksiyon). Alarm = `opcode@1` çözülmüş `dangerous_import` CRITICAL (cloudpickle ve
  dill kod nesnesi kurucuları hariç) **veya** observe koşusunda `sandbox@1` CRITICAL davranış. Dış tarayıcı CRITICAL'i, ERROR,
  kapsam eksikliği, `load_failed` ve kod nesnesi alarm sayılmaz; ayrı sütunlarda raporlanır.
- `bench/`: sistemler `modgate:gate-static` (eski `static_only`), `modgate:gate` (eski `full`), `modgate:detector`,
  `modgate:detector-static`, `modgate:detector-dynamic` + dört vanilla. Detector için observe koşusu **tüm** pickle tabanlı
  dosyalarda (`pickle`, `pytorch_zip`) çalışır, yalnızca NEEDS_DYNAMIC olanlarda değil. Ek tablo: alarm olmayan bulgular.
- `sandbox/`: bellek sınırı yapılandırılabilir (`--memory-mb`, varsayılan 2048, en çok 12288; kök sarmalayıcı aynı sınırı
  uygular, istek aralık dışındaysa reddeder). Kayıt dosyası (strace) sınıra takılırsa `ERROR trace_limit`. Kurulu sarmalayıcı
  eskiyse `--memory-mb` yalnızca varsayılandan farklı istenirse gönderilir (eski sarmalayıcı varsayılanla çalışır).
- `tools/freeze.py`: kurulu sarmalayıcı, runsc ve konuk ağacı denetimleri v2 için de geçerli.

Değişmeyenler: v1 kuralları, `rules-v1` etiketi, `results/interim-v1/results.*`, ara set manifesti, PickleBall'a dokunulmadı.

## v1 (2026-12-20, `rules-v1`, `3ac47f0`)

Kurallar donduruldu; ara set bir kez koşuldu. Ayrıntı: `data/interim/FREEZE.md`, `results/interim-v1/`.
