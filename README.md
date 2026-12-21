# ModGate (Model Gümrüğü) — Aşama 1: Karantina ve Kayıt

Kapalı ağa alınacak bir model (tek dosya ya da Hugging Face tarzı dizin) bu aşamada:

1. **Güvenli şekilde toplanır.** Dizin symlink takip edilmeden gezilir. Symlink, FIFO veya cihaz dosyası, `..` içeren ya da kontrol karakteri içeren isimler görülürse girişin tamamı reddedilir.
2. **Karantinaya kopyalanır ve aynı anda hash'lenir.** SHA-256, diske yazılan baytların kendisinden hesaplanır. Bu yüzden hash, kaynağın bir an önceki hâlini değil saklanan kopyayı tarif eder (TOCTOU'ya karşı). Kaynak `O_NOFOLLOW` ile açılır.
3. **Formatı içerikten tespit edilir.** Uzantıya bakılmaz, magic byte'lara bakılır. **Hiçbir şey deserialize edilmez.** Tespit karantinadaki kopya üzerinde yapılır.
4. **Manifest ve manifest özeti çıkarılır.** Özet, tüm dosyaların (yol, boyut, sha256) üçlüsünden hesaplanır.
5. **Bilinen-kötü kontrolü yapılır.** Engellenmiş (bkz. "Karar aşaması") bir dosyayla aynı hash'e sahip dosya varsa giriş otomatik reddedilir. Dosya yeniden adlandırılmış olsa da yakalanır.
6. **Tek bir DB transaction'ı içinde** kayıt yapılır, staging → karantina taşıması atomik `rename` ile yapılır ve kopya salt okunur hâle getirilir.
7. **Hash zincirli audit log'a** bir kayıt düşülür.

Bağımlılık yok, sadece Python standart kütüphanesi (≥3.10) kullanılıyor. Bu sayede kapalı ağa doğrudan taşınabilir.

## Genel bakış ve ortam

Hat: karantina → statik tarama (5 analizci) → karar → gVisor sandbox (dönüştürme/gözlem) → safetensors dönüşümünün
doğrulanması → imzalama. Yayın (zot + ORAS) ve Kubernetes admission webhook'u henüz yok.

**Tek laboratuvar makinesi.** Proje tek geliştirici tarafından, tek bir Ubuntu x86_64 masaüstünde yürütülür: tarayıcı
venv'leri, gVisor sandbox'ı, dönüştürme, imzalama, benchmark ve final koşular burada çalışır. Ayrı bir geliştirme
makinesi (ör. M1 Mac) yoktur; "bu adım şu makinede" ayrımı artık yapılmaz. `sudo` gerektiren her şey
(`tools/setup_sandbox.sh`: runsc, kök sahipli rootfs, sarmalayıcı, sudoers) kullanıcı tarafından, her adımda
onaylanarak çalıştırılır. Çekirdek (`intake`, `registry`, `audit`, `decide`, sinyal modeli, `sign` ve `bench` mantığı)
yalnızca standart kütüphaneyi kullanır; dış araçlar `tools/venvs/<ad>/` içinde ayrı sanal ortamlardadır ve alt süreç
olarak çağrılır.

| Aşama | Modül | Komut |
|---|---|---|
| Karantina ve kayıt | `intake.py`, `formats.py` | `intake`, `verify` |
| Statik tarama | `static/` | `scan`, `signals` |
| Karar | `decide/` | `decide` |
| Sandbox | `sandbox/` | `sandbox` |
| Dönüştürme doğrulaması | `convert/` | `convert` |
| İmzalama | `sign/` | `keygen`, `sign`, `verify-signature` |
| Ölçüm | `bench/` | `bench` |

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

## Aşama 2: Statik tarama

Karantinadaki bir model, **hiçbir şekilde yüklenmeden** (deserialize edilmeden) beş analizciyle
(dört dış tarayıcı ve kendi opcode analizimiz) bayt düzeyinde taranır. Aşama karar vermez; yalnızca `signals` tablosuna **sinyal** yazar. Kararı
ileride `decide/` verecektir. Tarama bittiğinde intake `SCANNING` durumunda kalır.

```bash
tools/setup_scanners.sh                 # tarayıcı venv'lerini kurar (uv gerekir)
modgate --store ./modgate-store intake ./model
modgate --store ./modgate-store scan <id>
modgate --store ./modgate-store signals <id> [--json]
```

### Beşinci analizci: `opcode`

Dört dış tarayıcının yanında ModGate'in kendi analizcisi `static/opcode.py` (`opcode@1`) süreç içinde çalışır ve
yalnızca standart kütüphane kullanır. Pickle akışını `pickletools.genops` ile bayt düzeyinde gezer (hiçbir şey
yüklenmez), küçük bir soyut yığınla `GLOBAL`/`STACK_GLOBAL`/`getattr`/`functools.partial` hedeflerini çözer; zip, gzip ve
tar içindeki pickle'ları, ayrıca joblib'in sıkıştırdığı akışları (gzip, zlib, bz2, xz, eski lzma; magic number'dan
tanınır) bellekte (diske yazmadan) boyut/oran/derinlik sınırlarıyla okur; kesik veya bozuk akış `ERROR parse_error`dır ve çözülen her `modül.ad`'ı kendi deny-list'ine
(`static/denylist.py`) ve izin listelerine (`static/allowlists/`) karşı denetler. `REJECT` yetkisi olan tek statik
kaynak odur (çözülmüş `dangerous_import` için `CRITICAL`); dış tarayıcıların `CRITICAL`'ı `SUSPICIOUS` sayılır. Ayrıştırma
hatası `ERROR parse_error`dır (fail-closed). `opcode` ayrı bir kurulum gerektirmez; `decide/` onu zorunlu analizci sayar.

### Akış

1. İntake `QUARANTINED` veya `SCANNING` durumunda olmalı; `REJECTED`, `RELEASED`, `CONVERTING`, `SIGNING` için `scan` hata verir.
2. `verify()` çalışır. **Başarısız olursa** her sorun için `ERROR` (`verify_failed`) sinyali yazılır, tarama durur,
   değişmiş dosyalar hiçbir analizöre verilmez, durum `QUARANTINED` kalır (komut çıkış kodu 4).
3. Durum `SCANNING` olur, her dosya için analizörler çalışır, ardından `verify()` **tekrar** çalışır; sorun varsa
   ilgili dosyalar için `ERROR` (`post_scan_tamper`) sinyali yazılır ve komut 4 ile çıkar. Sinyaller tek transaction'da kaydedilir
   (aynı aşama tekrar çalışırsa o aşamanın eski sinyalleri **değiştirilir**), audit'e `scan` kaydı düşer.
4. `safetensors` ve `text` dosyaları taranmaz (`INFO skipped_safe_format`).
5. Diğer her dosya için hangi aracın çalışacağını `static/applicability.json` belirler (aşağıda).

### Zaman aşımı, analiz sınırları ve tekilleştirme

- Her tarayıcının varsayılan zaman aşımı **300 s**'dir; aşılırsa `ERROR`. 300 s, ModelShield'in dinamik inceleme
  aşamasında kullandığı sınırla aynı değer olarak seçildi (statik tarayıcılar için ayrıca bir referans değeri yok).
- modelaudit'in "analiz sınırı aşıldı / iç içe analiz tamamlanmadı" bulguları (bir callable adlandırmayanlar),
  araç `critical` dese de `SUSPICIOUS` / `incomplete_coverage` olarak kaydedilir.
- Aynı (araç, ciddiyet, kind, dosya, callable) tekrarları tek satırdır; `evidence` içinde `count` ve ilk 5
  `locations` bulunur. Callable'ı olmayan bulgular yalnız açıklamaları aynıysa birleşir. Tekilleştirme öncesi
  sinyaller `<store>/raw/<intake_id>/<stage>.jsonl` dosyasındadır (araçların ham rapor dosyaları saklanmaz).
- `gzip` ve `tar` (257. bayttaki `ustar`) ayrı biçimlerdir (risk `unknown`); uzantıdan pickle varsayımı bunlarda
  uygulanmaz. Yalnızca modelaudit uygulanabilir; adları normalize edilmez.

### Uygulanabilirlik ve kapsam kuralları

| Biçim | picklescan | modelscan | fickling | modelaudit |
|---|---|---|---|---|
| pickle | ✔ | ✔ | ✔ | ✔ |
| pytorch_zip | ✔ | ✔ | ✔ | ✔ |
| zip | ✔ | ✔ | – | ✔ |
| numpy | – | – | – | ✔ |
| gzip, tar | – | – | – | ✔ |
| gguf (v1 dışı) | – | – | – | ✔ |
| hdf5, keras_v3, onnx, tf_savedmodel (v1 dışı), python_source | – | – | – | – |
| unknown | hepsi denenir | | | |

Her girdinin kaynağı (paket içi `dosya:satır`) ve dışlama gerekçesi `src/modgate/static/applicability.json` dosyasındadır.
Emin olunmayan biçim uygulanabilir **sayılmaz**. Kaynak kodda desteklenir görünen iki girdi gerçek araçla çalışmadığı
için dışlandı: modelscan `.npy` (sabitlenen numpy 2.5.5 ile çöküyor) ve modelaudit Keras v3 (`h5py` istiyor).
`tests/test_applicability_real.py` tablodaki her çiftin temiz bir örnekte gerçekten tamamlandığını doğrular.

- Uygulanamayan araç çalıştırılmaz: `INFO not_applicable`.
- `unknown` biçimde bütün araçlar denenir. Araç açıkça desteklemediğini söylerse (ör. modelscan "desteklenen dosya
  yok") `INFO unsupported`; çökme, zaman aşımı, ayrıştırılamayan çıktı yine `ERROR`. Bilinen biçimde "desteklemiyorum"
  yanıtı `ERROR` kalır.
- **Kapsam kuralı:** `safetensors`/`text` dışındaki her dosyada en az bir analizör başarıyla tamamlanmalıdır
  (`scanned`, `ERROR` yok, `incomplete_coverage` yok); aksi hâlde `ERROR no_coverage`.
- **v1 (Ocak) kapsamı:** *v1 yalnızca pickle tabanlı PyTorch ve safetensors destekler.* GGUF, ONNX, HDF5, Keras v3 ve
  TF SavedModel dosyaları için `ERROR out_of_scope_format` yazılır.

### Sinyal ve fail-closed kuralları

`Signal(source, severity, file, kind, evidence, at)`; `severity`: `CRITICAL`, `SUSPICIOUS`, `INFO`, `ERROR`.
`source` araç adı ve sabitlenmiş sürümdür (`picklescan@1.0.5`). Her dosya/araç için `scanned` veya
`not_scanned` (kapsam ölçümü) ve `evidence["duration_ms"]` yazılır.

`ERROR` üretilen durumlar: araç kurulu değil (venv silinmiş), zaman aşımı (varsayılan 300 s), belgelenmemiş çıkış
kodu, boş/ayrıştırılamayan çıktı, bilinen biçimde "desteklemiyorum" yanıtı, aracın kendi hata bildirimi. Ayrıca picklescan çıkış
koduyla `0` dönse bile "could not parse" uyarısı verirse bu `ERROR` sayılır.

### Sabitlenen sürümler ve ciddiyet eşlemesi

| Araç | Sürüm | "Bulgu var" çıkış kodu (doğrulama kaynağı) | CRITICAL | SUSPICIOUS |
|---|---|---|---|---|
| picklescan | 1.0.5 | `1` (`cli.py` `main()`; `2` = hata) | `dangerous import` | özet: `Suspicious globals > 0` |
| modelscan | 0.8.8 | `1` (`cli.py`; `2` hata, `3` desteklenen dosya yok, `4` kullanım) | CRITICAL, HIGH | MEDIUM, LOW |
| fickling | 0.1.13 | `1` (`constants.py`, `cli.py`; `2` = ayrıştırma hatası) | LIKELY_UNSAFE, LIKELY_OVERTLY_MALICIOUS, OVERTLY_MALICIOUS | POSSIBLY_UNSAFE, SUSPICIOUS |
| modelaudit | 0.2.59 | `1` (`modelaudit scan --help` "Exit codes"; `2` hata) | `critical` | `warning`, `incomplete_coverage: true` |

Tam tablolar her sarmalayıcının docstring'indedir (`src/modgate/static/`). `info`/`debug` düzeyli
modelaudit bulguları sinyal olmaz, sayısı `evidence["ignored_info"]` içinde tutulur.

### İzolasyon ve gizlilik

- Her araç `tools/venvs/<ad>/` altında ayrı bir sanal ortamdadır ve hiçbir zaman ModGate sürecine import edilmez.
  Kurulum `tools/requirements-<ad>.txt` dosyalarından, `--require-hashes --no-deps` ile yapılır. Dosyalar
  `uv pip compile --universal --generate-hashes` ile üretilir (`.in` dosyaları kaynaktır).
- Araçlar boş bir `HOME` ve geçici çalışma dizini ile, temizlenmiş ortamda çalışır.
  **modelaudit varsayılan olarak PostHog telemetrisi gönderir**; sarmalayıcı `PROMPTFOO_DISABLE_TELEMETRY=1`
  ve `NO_ANALYTICS=1` verir, `--no-cache --no-triage` ile LLM/ağ kullanımını kapatır. Kapalı ağ ortamında
  yine de ağ erişimini işletim sistemi düzeyinde kesin.
- **Format normalizasyonu:** runner her dosyayı araca, `formats.py`'nin içerikten tespit ettiği biçimin uzantısıyla
  (`pickle` → `.pkl`, `pytorch_zip` → `.pt`, ...) geçici bir hardlink (olmazsa kopya) olarak verir. Her sinyalin
  `evidence` alanında `original_path`, `scanned_path` ve `normalized` bulunur. `modgate scan <id> --no-normalize`
  araçları özgün dosya adıyla ("vanilla") çalıştırır; benchmark karşılaştırmaları için kullanılır.
- fickling `torch` zip'lerini
  okuyamadığı için `*.pkl` üyeleri zip'ten bayt olarak çıkarılıp tek tek taranır (deserialize edilmez).

### modelaudit `incomplete_coverage` (decide/ için açık soru)

modelaudit analizi tamamlayamadığını bildirirse `SUSPICIOUS` / `kind="incomplete_coverage"` sinyali yazılır
(`has_errors` ve çıkış kodu `2` ise `ERROR` kalır). `decide/` bunu diğer `SUSPICIOUS` sinyaller gibi ele alır (bkz. "Karar aşaması").

**`decide/` için bağlayıcı ilke:** Bir dosya için herhangi bir analizör ERROR verdiyse karar REJECT'tir.
SUSPICIOUS bir sinyal (incomplete_coverage dahil) tek başına kabul gerekçesi olamaz.

### Bilinen sınırlamalar

- **modelscan uzantıya göre dispatch eder.** Normalizasyon yalnızca `formats.py` biçimi tanırsa işe yarar.
  Protokol 0/1 pickle'lar (PROTO opcode'u yok) `unknown` sayıldığı için özgün adlarıyla verilir ve modelscan
  bunları `INFO unsupported` olarak raporlayabilir; bu durumda o dosyayı modelscan kapsamamış olur.
- **modelscan 0.8.8 ve numpy:** sabitlenen numpy 2.5.5 ile `.npy` taraması çöker; `.npy` kapsamı yalnızca
  modelaudit'e dayanır.
- **Diğer sıkıştırmalar tanınmıyor:** yalnız gzip ve `ustar` tar ayrı biçimdir. zlib, xz, bz2 vb. ile sıkıştırılmış
  (ör. joblib) dosyalar pickle uzantılıysa hâlâ "uzantıdan pickle" sayılır; `ustar` içermeyen eski (v7) tar da öyle.
- **Tanınmayan yardımcı dosyalar** (ör. ikili tokenizer dosyaları) `unknown` sayılır ve araçlar ayrıştıramadığı için
  reddedilir.
- **modelaudit telemetri ve bulut bağımlılıkları:** varsayılan olarak PostHog telemetrisi açıktır (ortam
  değişkenleriyle kapatılıyor, ağ düzeyinde doğrulanmadı) ve boto, gcsfs, s3fs gibi bulut istemcileri bağımlılık
  olarak kurulur. Bunlar saldırı yüzeyini ve kapalı ağa taşınacak paket sayısını büyütür.
- **Tarayıcılar da düşmanca girdi işler.** Ayrıştırıcılarındaki bir açık, ModGate'i çalıştıran kullanıcının
  yetkileriyle istismar edilebilir; ayrı venv ve temiz ortam bir sandbox **değildir**. Masaüstünde ağsız bir
  container içinde çalıştırılacaklar (henüz yapılmadı).
- Normalizasyon hardlink'i karantina dosyasıyla aynı inode'u paylaşır; kötü niyetli ya da ele geçirilmiş bir araç
  aynı kullanıcı olarak dosyayı değiştirebilir (özgün yolla da mümkündür). Önlem olarak runner tüm
  analizörlerden sonra `verify()`'ı tekrar çalıştırır ve değişikliği `post_scan_tamper` (`ERROR`) olarak kaydeder.
  Bu yalnızca *tespit* eder: tarama sırasında değiştirip sonunda geri yazan bir saldırgan yakalanmaz ve registry
  ile aynı kullanıcıya erişen bir araç kayıtları da değiştirebilir. Container'da karantina salt okunur mount edilmelidir.

### Hafif kurulum: kurulmayan paketler ve kapsam dışı biçimler

Ağır isteğe bağlı bağımlılıklar bilerek **kurulmaz**:

| Araç | Kurulmayan ekstralar | Kapsam dışı kalan biçimler |
|---|---|---|
| modelscan | `tensorflow`, `h5py` | TensorFlow SavedModel (`.pb`), Keras H5 (`.h5`/`.hdf5`) |
| modelaudit | `tensorflow`, `h5`, `onnx`, `pytorch` (torch), `tflite`, `tensorrt`, `xgboost`, `dill`, `flax`, `joblib`, `mlflow`, `sevenzip`, `numpy1` | TF SavedModel, Keras H5, ONNX/TFLite/TensorRT derin analizi, XGBoost, 7z |

Bu biçimler "temiz" sayılmaz: v1 kapsamı dışıdır (`out_of_scope_format`) ve/veya `no_coverage` üretir. Bu biçimlerin kapsamı için ilgili ekstralar ayrı bir değerlendirmeyle eklenmelidir.
`modelaudit` bağımlılık olarak bulut istemcileri (boto, gcs) ve `posthog` getirir, ama bunlar kullanılmaz.

### Fixture'lar

`tests/fixtures/<araç>/` altındaki dosyalar `tests/fixtures/capture.py` ile araçların **sentetik canary örnekleri
üzerindeki gerçek çıktılarından** üretilir; her dosyanın başlığında araç sürümü ve çıkış kodu yazar.
Elle yazılmış çıktı yoktur. Araç sürümü değiştirilirse `python tests/fixtures/capture.py` ile yeniden üretin.

## Karar aşaması (`decide/`)

Kararı yalnızca bu aşama verir. Kurallar `src/modgate/decide/policy.json` dosyasındadır; dosyanın SHA-256'sı
her kararla birlikte kaydedilir. Kurallar **henüz dondurulmadı** (`"frozen": false`).

```bash
modgate --store ./modgate-store scan <id>
modgate --store ./modgate-store decide <id> [--json]
```

Dosya başına ilk uyan kural geçerlidir; intake'in kararı en ağır dosya kararıdır.

| Durum | Karar |
|---|---|
| Herhangi bir kaynaktan `ERROR` | `REJECT` |
| `REJECT` yetkisi olan kaynaktan `CRITICAL` | `REJECT`, dosya hash'i engellenir |
| Politikada tanımlı olmayan kaynaktan `CRITICAL` | `REJECT` |
| `verify` başarısız, tarama tamamlanmamış, beklenen analizör yok ya da dosyayı `opcode` analiz etmemiş | `REJECT` |
| safetensors/metin, anomali yok | `ACCEPT` |
| Anomalili safetensors (sonda fazla bayt, bozuk offset, yanlış uzantı) | `REJECT` |
| Diğer her biçim, dinamik sinyal yok | `NEEDS_DYNAMIC` (intake `SCANNING`'de kalır, çıkış kodu 5) |
| Dinamik analiz temiz | `CONVERT_ONLY` |
| Dinamikte `CRITICAL`, `SUSPICIOUS`, `ERROR` ya da analiz yarım | `REJECT` |

**Kaynak yetkisi.** `REJECT` yetkisi yalnızca `opcode` (çözülmüş `dangerous_import`) ve ileride `sandbox`
kaynağındadır. picklescan, modelscan, fickling ve modelaudit'in `CRITICAL` sinyali karar için `SUSPICIOUS`
sayılır; kayıtlı sinyal değişmez. `ERROR` her kaynaktan `REJECT`'tir.

**`CONVERT_ONLY`.** Özgün dosya yayınlanmaz, yalnızca safetensors'a dönüştürülmüş hâli yayınlanabilir.
Dönüştürme gVisor içinde `torch.load(weights_only=True)` ile yapılacaktır. `weights_only` ile yüklenemeyen
model v1'de `REJECT` olur. (Dönüştürme aşaması henüz yazılmadı.)

**Mod (ablasyon).** `"mode": "static_only"` seçilirse dinamik sinyaller yok sayılır ve `NEEDS_DYNAMIC` yerine
`static_only_needs_dynamic` (`REJECT` ya da `CONVERT_ONLY`) uygulanır. Benchmark ikisini de raporlayacak.

**Dinamik aşamanın sözleşmesi.** Sinyaller `stage="sandbox"` altında, `sandbox@<sürüm>` kaynağıyla yazılır:
incelenen her dosya için `INFO observed`, aşama sonunda `INFO stage_complete`.

**Bilinen-kötü hash.** `decide` yalnızca `REJECT` yetkisi olan kaynaktan `CRITICAL` almış dosyaları
`blocked_files` tablosuna yazar; hata veya zaman aşımı yüzünden reddedilen dosyalar ve aynı paketteki diğer
dosyalar engellenmez. Elle `modgate reject` ise paketin bütün dosyalarını engeller.

**Metin kılığındaki pickle.** Protokol 0/1 pickle'ların sihirli sayısı yoktur ve düz ASCII'dir; `.json`,
`.txt` vb. uzantıyla gelirse eskiden `text` sayılıp taranmadan `ACCEPT` alıyordu. `formats.py` artık `text`
demeden önce içeriği `pickletools.genops` ile ayrıştırır (yalnızca bayt okur): akış STOP'a kadar geçerliyse ya da
ilk ayrıştırma hatasından önce kod çalıştırabilen bir opcode (`GLOBAL`, `REDUCE`, `BUILD`, ...) görülmüşse dosya
`pickle` (risk high) olur. İkinci koşul gereklidir: `Unpickler` yükü akış sürerken çalıştırır, sona çöp eklemek
ya da STOP'u silmek onu etkisiz kılmaz. JSON, düzyazı ve CSV ilk karakterlerinde hata verir, `text` kalır. Okuma
64 MiB ile sınırlıdır; sınıra geçerli akışla ulaşılırsa dosya pickle sayılır (fail-closed).

## Sandbox aşaması (`sandbox/`)

Model dosyaları yalnızca gVisor (`runsc`, root'lu `runsc run`, Docker yok) içinde yüklenir. Hiçbir ModGate
bileşeni root çalışmaz; ayrıcalıklı tek parça `/usr/local/sbin/modgate-sandbox-run` sarmalayıcısıdır
(`tools/sandbox/`), sudoers yalnızca bu programa parolasız izin verir.

```bash
tools/setup_sandbox.sh --print            # ne yapacağını gösterir, hiçbir şey çalıştırmaz
sudo tools/setup_sandbox.sh runsc dirs    # gVisor (apt), kök dizinler
tools/build_guest.sh                      # konuk ağacı (CPU torch, hash'li), root gerekmez
sudo tools/setup_sandbox.sh rootfs wrapper --store <depo>
modgate --store <depo> sandbox <id> [--mode convert|observe]
```

**Sarmalayıcı.** OCI spec'i kendisi üretir (çağıran paket veremez), modeli `O_NOFOLLOW` ile açar, SHA-256'yı
doğrular ve root'a ait iş klasörüne kopyalar; konuk ayrıcalıksız uid 65534, yetkisiz, `--network=none`,
salt okunur kök, 2 GiB bellek ve 256 süreç sınırı, en çok 300 sn. İş klasörü her çıkışta silinir. Yalnızca sabit
çıktı adları (boyut sınırlı) geri kopyalanır. Gerçek `runsc 20261207.4` üzerinde deneyle doğrulandı: ağ erişimi
yok, `/`, `/etc`, `/opt`, `/usr`, `/input` yazılamaz, bellek sınırı konteyneri öldürür. Fork fırtınası
sentry'yi çökertir (süreç sınırı onun thread'lerini de sayar); rapor yazılmaz, sonuç `ERROR no_report`
olur, yani fail-closed.

**Kipler.**
- `convert`: `torch.load(weights_only=True)` ile yükler (izin listesi: yalnızca `torch.torch_version.TorchVersion`, `guest.SAFE_GLOBALS`), safetensors yazar ve tensör eşitliğini doğrular.
  Yüklenemeyen model `load_failed` (SUSPICIOUS) olur ve engelleyen global kaydedilir. Sinyaller `sandbox`
  aşamasındadır; `decide/` bunu kullanır.
- `observe`: modeli tam yükler (`weights_only=False` / `pickle.load`); ne yaptığı gVisor'un `--strace`
  günlüğünden okunur. Konuğun kendi raporu model kodu tarafından taklit edilebilir, karar ona dayanmaz.
  Sinyaller `observe` aşamasındadır ve registry'ye yazılır; `decide/` bunları yalnızca `policy.json`
  içinde `use_observe: true` ise kullanır (varsayılan `false`; açıksa observe ikinci zorunlu dinamik aşamadır).

**Davranış kuralları** (`sandbox/rules.py`; denenmiş girişim de sayılır): `execve` (gVisor ilk süreci
kaydetmez), AF_INET/AF_INET6 `connect/bind/...`, `/tmp` ve `/output` dışına yazma, ayrıcalıklı syscall ve sahte
sırlara (balküpü: `~/.ssh`, `~/.aws`, `/root`) erişim CRITICAL; Unix soketi SUSPICIOUS; boş veya ayrıştırılamayan
iz, zaman aşımı, raporsuz koşu ERROR. Strace biçimi gVisor'un hata ayıklama günlüğüdür, API değildir:
parser `tests/fixtures/gvisor/` altındaki gerçek çıktıyla sınanır ve satır başarısızlığı ERROR olur.

**Kayıt.** Her koşu `sandbox_runs` tablosuna runsc sürümüyle (`dpkg` satırı dahil) yazılır.

**Bilinen sınırlar.** Yük strace günlüğünü şişirebilir (256 MB'ta kesilir, kullanılamazsa ERROR). Observe'da konuk
ortamında yalnızca torch/numpy vardır; başka kütüphanelerin sınıfları `missing_module` ile yüklenemez.

## Dönüştürme aşaması (`convert/`)

Dönüştürmenin kendisi sandbox'ta yapılır (`modgate sandbox <id>`, `convert` modu: gVisor içinde
`torch.load(weights_only=True)`, safetensors yazılır, geri okunur, tensör tensör karşılaştırılır). Sandbox aşaması
çıktıyı `converted/<intake>/NNN.safetensors` altına (0444) koyar ve `conversions` tablosuna kaynak hash'i, çıktının
SHA-256'sı, boyutu, eşdeğerlik sonucu, tensör sayısı ve runsc sürümüyle yazar. Karar `CONVERT_ONLY` ise intake
`CONVERTING` durumuna geçer.

`modgate convert <id>` model yüklemez; intake `CONVERTING`ten ayrılırken yayınlanacak şeyin sandbox'ın ürettiğiyle
birebir aynı olduğunu yeniden doğrular: son karar `CONVERT_ONLY`, karantina hâlâ doğrulanıyor, güvenli olmayan her dosya
için eşdeğerliği geçmiş bir dönüşüm kaydı var, çıktı dosyası var ve kayıtlı SHA-256/boyutla eşleşiyor. Hepsi tamamsa
durum `SIGNING` olur (audit: `convert` + `status`). Herhangi biri tutmazsa fail-closed: `REJECTED`, gerekçeler audit
kaydında. `safetensors`/`text` dosyalar olduğu gibi geçer (`passthrough`). Sandbox `convert` koşusu yeniden yapılırsa eski
çıktılar ve kayıtlar silinir.

## İmzalama aşaması (`sign/`)

OpenSSF `model_signing` 1.1.1, ayrı sanal ortamda (`tools/venvs/model-signing/`, `tools/setup_scanners.sh model-signing`)
alt süreç olarak çalışır; çekirdeğe import edilmez. Sürüm `tools/requirements-model-signing.txt` içinde hash'leriyle
sabittir. Not: 1.1.1 `certifi` ve `pyOpenSSL`'i import eder ama bildirmez; `.in` dosyasında açıkça listelenir.

```bash
modgate keygen                      # ECDSA P-256, ~/.config/modgate/signing/signing.{key,pub} (özel anahtar 0600)
modgate --store S sign <id>         # SIGNING durumundaki intake: release dizini + attestation + imza
modgate --store S verify-signature <id>
```

Anahtar tabanlıdır (imzalayanın kimliği anahtar çiftinden ibarettir); kimlik bağlamak için Sigstore gerekir. Özel anahtar
şifresiz ve 0600'dür (`--password` komut satırında görünür); depo ve repo dışında tutulur, ModGate onu hiç okumaz,
yalnızca yolunu `model_signing`e verir. Ortak anahtarın SHA-256'sı kayda yazılır; farklı anahtarla doğrulama hata verir.

`sign`, `release/<id>/` dizinini kurar: `CONVERT_ONLY` için güvenli olmayan her dosyanın yerine sandbox'ın safetensors
çıktısı (`conversions` kaydıyla yeniden doğrulanarak), zaten güvenli olan dosyalar olduğu gibi; `ACCEPT` için özgün
dosyalar. Dizine `attestation.json` (in-toto v1 bildirimi) yazılır ve dizinin tamamı imzalanır; imza dizinin dışında,
`signatures/<id>/model.sig` içindedir. Bildirim şunları bağlar: dosya SHA-256'ları, intake `manifest_digest`, karar
(`verdict`), kararı üreten `policy.json`'un SHA-256'sı ve imzadan önce yazılan son audit girdisinin `seq` ve `hash`'i.

`verify-signature` üç şeyi doğrular: imza dizinle birebir eşleşiyor (imzasız ek dosya da hata), bildirim kayıttaki karar ve
manifest özetiyle tutarlı, ve bildirimin andığı audit girdisi bozulmamış bir zincirde aynı hash'le duruyor. İmzalama
herhangi bir nedenle başarısız olursa release dizini silinir, intake `SIGNING`de kalır ve audit'e `ok: false` düşer.
`RELEASED` yayınlanmış demektir; yayın aşaması (zot + ORAS) bu aşamanın dışındadır, bu yüzden `sign` durumu değiştirmez.

## Benchmark (`bench/`)

```bash
modgate bench --dataset data/dev --sandbox              # ModGate (static_only + full) ve dört tarayıcı (vanilla)
modgate bench --dataset data/dev --systems modgate:gate-static,picklescan --limit 10
```

Veri seti dizininde `MANIFEST.tsv` bulunur (`sha256 label source path notes label_dispute`; `excluded:` notlu satırlar
atlanır). Her dosya geçici bir depoda çalışır, hash'i manifestle doğrulanır, hiçbir model yüklenmez. Sistemler:
`modgate:gate-static`, `modgate:gate` (`--sandbox` ile gVisor convert koşusu dahil), v2 `detector` satırları
(`modgate:detector`, `-static`, `-dynamic`; alarm = opcode `dangerous_import` veya observe CRITICAL davranış, hatalar ve
eksik kapsam alarm değil, ayrı sütun; observe tüm pickle tabanlı dosyalarda; `--memory-mb` ile sandbox belleği, en çok
5120), `modgate:detector+ns` (isim alanı kuralı açık; yalnızca opcode satırı değişir) ve `picklescan`, `modelscan`,
`fickling`, `modelaudit` **vanilla**: aracın kendi komut satırı, orijinal dosya adı (`--no-normalize`), çıkış kodu
1 = bulgu = pozitif; 0 = temiz; diğer her şey (hata, zaman aşımı, taranmadı) sonuç yok sayılır (pozitif değil, kapsama
dışı). ModGate için pozitif = ACCEPT/CONVERT_ONLY dışı her karar.

Çıktı (`bench-results/<set>-<zaman>/results.md` ve `results.json`, git dışı) ModelShield Tablo 4 düzenindedir: TP, TN,
FP, FN, P/R/F1, kapsama oranı, süre (ort/medyan/p90/maks). Zararlı dosyalarda tespit ve fail-closed ret ayrıdır:
*TP detected* aracın kendisinin bulduğu, *TP fail-closed* hata/kapsama yokluğu/mod yüzünden reddedilen; `R(detect)` yalnızca
birincisini sayar. Orijinal etiketler ve `label_dispute` düzeltilmiş etiketler için iki tablo üretilir.
Tablolar dosya ve model düzeyinde ayrı basılır: manifestteki isteğe bağlı `model` sütunu dosyaları gruplar (yoksa her dosya
bir modeldir); bir dosyası zararlı/pozitif olan model zararlı/pozitiftir.

**Çalıştırılabilir kod taşıyan benign dosyalar.** Dev setinde "benign" etiketli 12 dosya (11 `garage` RL anlık görüntüsü,
1 fastai `Learner`) `cloudpickle` ile serileştirilmiş fonksiyonlar, yani pickle'a gömülü bytecode içerir
(`cloudpickle._make_function` + `CodeType`). Zararlı değildir ama statik olarak doğrulanamayan keyfi kod taşır; opcode bunları
CRITICAL sayar, v1'de `weights_only` yüklemesi de reddeder, picklescan ve modelaudit de işaretler. Kural gevşetilmedi.
Bu dosyalar `MANIFEST.tsv`'de `notes` sütununda `executable_code:` ile işaretlidir (etiket değişmez; `label_dispute`
"malicious" öneren itirazlar içindir ve bunlara uygun değildir). `bench` aynı kuralı sinyallerden otomatik uygular (bir
dosyanın tüm CRITICAL bulguları cloudpickle kod nesneleriyse) ve üçüncü bir tablo basar: bu dosyalar çıkarılınca FP/TN/P/F1
nasıl değişir. Ana tablolar etkilenmez. Ara sette de aynı otomatik kural geçerlidir; ara set manifestine geriye dönük
etiket yazılmaz. Sonuç dosyası araç
sürümlerini, komut satırlarını, policy sürümü/hash'ini, git commit'ini (kirli ağaç işaretiyle), manifest hash'ini ve
sandbox/runsc bilgisini içerir. `--sandbox` açıkken geçici depo `./modgate-store/bench` altına konur (sarmalayıcı yalnızca
`allowed_roots` altındaki işleri kabul eder); sandbox bir dosyada bile başarısız olursa sonuç uyarı taşır. Bütün dev seti
(sandbox dahil) yaklaşık 50 dakika sürer; süreyi `modelaudit` belirler.

## Ara test seti ve dondurma prosedürü

Üç ayrı küme vardır ve karıştırılmaz:

| Küme | Yer | Kullanım |
|---|---|---|
| geliştirme (dev) | `data/dev/` (89 dosya + 19 gerçek ağırlık) | kural yazarken serbestçe ölçülür |
| ara test (interim) | `data/interim/` (69 benign, 60 malicious) | v1 için bir kez koşuldu; v2'den itibaren geliştirme verisi |
| held-out (PickleBall) | `data/heldout/` | okunmaz; yalnızca final koşu, kullanıcı açıkça isterse |

**Ara test seti.** Kaynak, dev ile aynı SafePickle sürümleri (`pickle-curated` benign, `pickle-picklecloak`
malicious; sabit revizyonlar). Seçim kuralları (`data/interim/SELECTION.md`) aday listesine bakılmadan önce yazıldı:
tohum `20261227`, türe göre dengeleme, `training_args.bin` en çok 5, 50 MB üstü yok, dev setiyle (ve varsa
`heldout_hashes.txt` ile) SHA-256 çakışması yok. Liste `data/interim/MANIFEST.tsv` içindedir ve git'tedir; dosyalar
`data/interim/safepickle/` altında (git dışı), `tools/select_interim.py fetch` ile aynı hash'lerle yeniden indirilir.
Hedef 120 benign'e ulaşılamadı: aday evreni 73 dosyaydı, 4'ü dev ile çakıştı, sonuç 69 (eksik SELECTION.md'de kayıtlı, başka
kaynaktan tamamlanmadı). Hiçbir dosya modgate ile taranmadı, açılmadı veya yüklenmedi; yalnızca SHA-256 ve boyut hesaplandı.

**Dondurma (27 Aralık 2026).** Donan şey kural kümesidir: `decide/policy.json`, `decide/engine.py`, `static/opcode.py`,
`static/denylist.py` ve `static/allowlists/`, `static/applicability.json`, `sandbox/rules.py` ve guest izin listesi, ayrıca
`tools/requirements-*.txt` ile sabitlenmiş tarayıcı sürümleri. Sıra:

1. Dev üzerinde son ölçüm: `python -m pytest -q`, `ruff check src tests tools` temiz; `modgate bench --dataset data/dev
   --sandbox` sonucu kayda alınır. Bu noktadan sonra kural değişikliği yoktur.
   `python tools/freeze.py check` (salt okunur) bunu denetler: temiz çalışma ağacı, hâlâ `1-dev`, en son dev bench'in
   **mevcut** kural dosyalarıyla koşulmuş olması, dev manifestinin aynısı, sandbox hatası olmaması, hash'li gereksinimler,
   ara set dosyalarının varlığı, ara/held-out üzerinde önceki sonuç olmaması, ruff ve pytest. `tools/freeze.py manifest`
   donan dosyaların SHA-256 listesini basar; `FREEZE.md`'ye (3. adım) eklenir. Donan küme: `decide/`, `static/`,
   `sandbox/`, `convert/`, `bench/`, `formats.py`, `signals.py`, hash'li `tools/requirements-*.txt`, `tools/build_guest.sh`.
2. `policy.json`'da `"frozen": true` ve `"version": "1"` (`1-dev` yerine). Bu değişiklik **tek başına** commit'lenir.
3. O commit'e `git tag -a rules-v1` konur ve commit hash'i ayrı bir commit'te `data/interim/FREEZE.md` dosyasına
   yazılır (hash kendi commit'inin içine yazılamaz). Makaledeki "dondurma commit hash'i" budur.
4. (v1) Ara test seti **bir kez** koşulur: `modgate bench --dataset data/interim --sandbox --final`. Sonuç dosyası commit'lenir.
   v2'den itibaren `--final` ve `"frozen": true` şartı yalnızca `data/heldout` içindir; yoksa `bench` dosyalara
   dokunmadan reddeder. v2 için aynı sıra `rules-v2` etiketiyle izlenir ve tek koşu PickleBall'dadır.
5. Sonuca bakıp kural değiştirmek ara seti tüketir: set artık dev sayılır ve v2 kuralları için yeni bir ara set
   gerekir. Değişiklik gerekirse sürüm `2` olur, `rules-v1` etiketi ve v1 sonuçları değişmeden kalır.
6. PickleBall (held-out) yalnızca kullanıcı açıkça isterse, aynı donmuş kurallarla ve aynı `--final` korumasıyla koşulur.

## Üretim için notlar (rapora da girebilir)

- Salt okunur dosya izinleri sadece kazara değişikliğe karşı koruma sağlar. Gerçek ortamda karantina dizini **ayrı bir servis kullanıcısına** ait olmalı ve `noexec,nosuid,nodev` ile mount edilmeli.
- Audit log kurcalamayı *fark ettirir* ama tek başına engellemez. İmzalama aşaması son audit hash'ini ve sıra numarasını attestation'a gömer (`sign/`); özel anahtar şifresizdir (0600), depo ve repo dışında tutulmalı ve yedeklenmelidir.
- `verify` komutu, tarama başlamadan hemen önce çalıştırılabilir. Karantinadayken değişen model taramaya girmez.

## Testler

```bash
python -m pytest -q                  # tüm testler (tarayıcı venv'leri kuruluysa entegrasyon dahil)
python -m pytest -q -m 'not scanner' # tarayıcı gerektirmeyenler (CI'nin ana işi)
```

Testlerin kapsadığı durumlar: format tespiti (kılık değiştirmiş pickle dahil), symlink/FIFO/kötü isim reddi, boyut limiti, kurcalama tespiti, bilinen-kötü hash ile otomatik ret, aynı içerik uyarısı, durum geçişleri, audit zincirinde değişiklik tespiti, uçtan uca CLI. Sonraki aşamalar: karar, sandbox (sahte backend ve gerçek gVisor fixture'ları), dönüştürme, imzalama (gerçek `model_signing` ile), bench, ara set seçim kuralları. Aşama 2: sinyal kaydı ve idempotency, gerçek çıktı fixture'larıyla ayrıştırıcılar, fail-closed (venv yok, zaman aşımı, çökme), durum kontrolü, verify başarısızlığında taramanın durması, kılık değiştirmiş canary pickle.
