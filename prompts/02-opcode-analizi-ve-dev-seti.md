# Prompt 02 — Kendi opcode analizimiz + geliştirme veri seti
# Sahibi: Eren · Hafta 1–2 · Ortam: M1 Mac · Önkoşul: Prompt 01 merge edildi

Önce CLAUDE.md'yi ve `.claude/skills/` altındaki skill'leri oku. Kodlamaya başlamadan
kısa bir plan göster ve onay bekle.

## Bölüm A — `src/modgate/static/opcode.py` (stdlib-only, `StaticAnalyzer`)

Pickle'ı **yüklemeden**, `pickletools.genops` ile opcode akışını çıkar. PyTorch zip'lerinde
zip içindeki her `.pkl` girdisini ayrıca analiz et (zip'i diske açmadan, `ZipFile.open`).

Üretilecek sinyaller (her birinde opcode konumu ve modül.isim `evidence`'ta):

| kind | Ne zaman | Ciddiyet |
|---|---|---|
| `dangerous_import` | `os`, `subprocess`, `builtins.eval/exec/__import__`, `socket`, `shutil`, `runpy`, `importlib`, `pty`… (liste `static/denylist.py`'de, kaynakçalı) | CRITICAL |
| `unknown_import` | Framework'ün bilinen-iyi listesinde olmayan her GLOBAL/STACK_GLOBAL | SUSPICIOUS |
| `multiple_stop` | Birden fazla STOP opcode'u veya STOP'tan sonra veri | SUSPICIOUS |
| `nested_payload` | Pickle içinde pickle/zip/base64 benzeri gömülü bayt dizisi | SUSPICIOUS |
| `getattr_chain` | `getattr`/`__getattribute__` ile dolaylı erişim | SUSPICIOUS |
| `parse_error` | genops istisna fırlatırsa | ERROR |

Bilinen-iyi listeler: `static/allowlists/<framework>.json` (torch, numpy, collections,
transformers, sklearn…). Başlangıç noktası olarak PyTorch'un weights-only unpickler
izin listesini kullan; her girdinin kaynağını dosyada belirt.

Testler: `test-samples` skill'ine uygun sentetik örneklerle her `kind` için en az bir
pozitif ve bir negatif test; STACK_GLOBAL ve protokol 0–5 varyantları; torch zip içi pickle.

> **Not (Aşama 2'den):** formats.py protokol 0/1 pickle'ları (PROTO opcode'u olmayan)
> unknown olarak sınıflıyor; opcode analizörü pickletools ile bunları da pickle olarak
> tanıyıp formats.py'ye geri besleyebilir.

### Ek gereksinimler (Aşama 2 denemesinden)

- **Sıkıştırılmış/arşivlenmiş pickle'lar:** gzip, tar ve legacy torch tar içindeki pickle'lar
  diske açılmadan, bellekte ve boyut sınırıyla açılıp opcode analizinden geçirilir. Sıkıştırma
  bombasına karşı hem açılmış **toplam boyut** hem **açılma oranı** sınırlanır; sınır aşılırsa
  `ERROR` (sessizce kesip "temiz" sayma).
- **`getattr` çözümleme:** `getattr` / `__getattribute__` çağrılarında hedef nesne ve isim opcode
  akışından çözülür.
  - Hedef framework izin listesinde (ör. `torch.nn`) **ve** isim de izinliyse sinyal üretilmez.
  - Hedef `os` / `subprocess` / `builtins` vb. ise `CRITICAL`.
  - Çözülemiyorsa `SUSPICIOUS`.
  - Bu kural yukarıdaki tablodaki `getattr_chain` satırının yerini alır.
- **Değerlendirme:** `data/dev`'deki 5 temiz dosyanın bu kurallarla kaç sinyal ürettiği (dosya
  başına, ciddiyete göre) ölçülür ve raporlanır.

## Bölüm B — Geliştirme veri seti

> **Not:** `tools/fetch_devset.py` yazıldı: `data/dev/MANIFEST.tsv`'deki (git'te) sabit revision'lı
> dosyaları indirir ve sha256 doğrular. Yeni örnekler MANIFEST'e eklenerek genişletilir; MalHug ile
> çakışabileceği için `pickle-curated` zararlıları şimdilik eklenmedi.

1. `tools/fetch_devset.py`: SafePickle'ın Hugging Face'teki etiketli veri setini
   (`huggingface.co/HFscanner1231`) `data/dev/safepickle/` altına indirir. İndirme
   sırasında dosyalar sadece diske yazılır, asla yüklenmez.
2. `tests/samplegen.py`: canary payload'lı sentetik zararlılar (doğrudan import,
   STACK_GLOBAL, getattr dolaylılığı, çoklu STOP, torch zip içinde gizli) ve temiz
   karşılıkları. `data/dev/synthetic/` altına üretir.
3. `data/dev/MANIFEST.tsv`: `sha256  label  source  path`.
4. `tools/hash_heldout.sh`: `data/heldout/` altındaki tüm dosyaların SHA-256 listesini
   `data/heldout_hashes.txt`'e yazar. **Bu betiği SEN ÇALIŞTIRMA** — sadece yaz;
   kullanıcı masaüstünde PickleBall'u indirdikten sonra kendisi çalıştıracak.
5. `tools/dedupe_devset.py`: `heldout_hashes.txt` varsa MANIFEST'teki çakışan dosyaları
   işaretler ve dev setinden çıkarır; kaç dosya çıktığını raporlar.

## Bölüm C — Dev seti üzerinde ilk ölçüm

`modgate bench --dataset data/dev --stage static` (basit sürüm): her dosyayı intake →
static çalıştırır, dosya başına "en yüksek ciddiyet"i etiketle karşılaştırır, TP/TN/FP/FN,
precision/recall/F1 ve süre istatistiklerini (ortalama, medyan, p90, maks) yazar.
Bu sadece geliştirme ölçümü; held-out'a dokunmaz.

## Kabul kriterleri

- Tüm testler yeşil; hiçbir yerde deserialize yok.
- Dev seti MANIFEST'i oluştu, sentetik örneklerin hepsi canary payload'lı.
- Dev seti ölçüm tablosu çıktı; hangi tarayıcının hangi örnekleri kaçırdığı listelendi.
