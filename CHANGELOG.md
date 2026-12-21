# Değişiklik günlüğü

## v2-dev: güçlendirme (2026-12-21, çalışma sürümü, henüz donmadı)

**Ara set v2'den itibaren geliştirme verisidir.** Aşağıdaki kararların hepsi dev ve ara set verisi görüldükten sonra
verildi; aşağıdaki v2 notundaki "ara set kullanılmaz" cümlesi artık geçerli değildir. Bağımsız test yalnızca PickleBall'dur.
v1 kayıtları (`rules-v1`, `results/interim-v1/`) değişmez.

- **Deny-list:** dört tarayıcının kurulu sürümlerindeki tehlikeli-import listeleri birleştirildi
  (`static/denylist_tools.json`, `tools/merge_denylists.py`; her girdi araç@sürüm etiketli). Benign model dosyalarını
  işaretleyeceği için dışarıda tutulanlar ve gerekçeleri araçtaki `KEEP_OUT_*` listelerindedir (ör. `_frozen_importlib*`
  modülleri dill dosyalarında geçtiği görüldükten sonra).
- **İsim alanı kuralı** (`detector.namespace_rule`, varsayılan **kapalı**): deny-list'te ve izin listesinde olmayan
  stdlib/numpy importu `unlisted_core_import`. torch ve üçüncü parti sınıflar kapsam dışı. İzin listesi eklemeleri
  `static/allowlists/CHANGELOG.md`'de gerekçeleriyle.
- **17 ara set gadget'ı** deny-list'e eklendi (`interim` etiketi, sympy ve test modülleri aile girişi). Dev sonrası eski
  eklemeler `dev` etiketi aldı.
- **Sandbox:** bellek üst sınırı 12288 yerine **5120 MB**; OOM/iz sınırı ile biten koşular ayrı `resource_limit`
  sütunudur, detector'da alarm değildir.
- **Bench:** dosya ve model düzeyi ayrı tablolar (manifestte isteğe bağlı `model` sütunu; yoksa dosya = model),
  `detector+ns` satırları; `--final` şartı yalnızca `data/heldout` için (veri seti dizini veya manifest satırındaki yol).
- **Düzeltme (büyük modeller):** uzantı düzeltmesi artık dosyayı deponun `.staging` dizinine hardlink'ler. Eskiden
  `/tmp`'ye (tmpfs) kopyalıyordu; GB'lık bir `.bin`'de kopya sığmıyor, beş analizci de hata veriyordu. Dev ve ara set
  dosyaları küçük olduğu için onların sonuçları etkilenmedi. Sahte 3 GiB torch zip ile bulundu.
- **PickleBall manifesti:** `tools/make_pickleball_manifest.py` (donan kümenin dışında; yalnızca yol ve SHA-256).

Ölçüm (detector satırı, TP/TN/FP/FN):

| Aşama | dev, kural kapalı | dev, açık | ara set, kapalı | ara set, açık |
|---|---|---|---|---|
| liste birleştirme (`9c12c05`, `results/*-v2-run2`, `*-run1`) | 30/56/3/0 | 30/46/13/0 | 51/69/0/9 | 58/25/44/2 |
| +17 gadget (`6e0c5cf`, `results/*-v2-run3`, `*-run2`) | 30/56/3/0 | 30/46/13/0 | 60/69/0/0 | 60/25/44/0 |

17 gadget'tan birleştirilmiş listeler statik olarak 2'sini, observe koşusu 6'sını yakalıyordu; 9'u kaçıyordu. İkinci
satırın ara set sonucu **döngüseldir** (kurallar o dosyalardan yazıldı) ve genelleme kanıtı değildir.

## v2-dev: "detector" profili (2026-12-20)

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
