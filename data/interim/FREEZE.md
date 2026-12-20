# Dondurma kaydı: kurallar v1 ve ara test seti

Bu dosya iki aşamada yazılır. Birinci aşama (bu bölüm, **Ön kayıt**) kurallar dondurulmadan ve ara set koşulmadan
önce commit'lenir; ikinci aşama (**Dondurulan kod ve ortam**) dondurma commit'inden sonra, ayrı bir commit'te eklenir.
Ön kayıt, sonuçları görmeden yazılmıştır ve sonuçlara göre değiştirilmez.

## Ön kayıt: ara set sonuçları nasıl raporlanacak

Koşu: `modgate bench --dataset data/interim --sandbox --final`, `rules-v1` etiketinden açılan ayrı bir git worktree'sinden,
**bir kez**. Girdi: `data/interim/MANIFEST.tsv` (69 benign, 60 malicious; `SELECTION.md`'deki kurallarla seçilmiş,
dosyalar dondurmadan önce taranmamış veya açılmamıştır). Sistemler: `modgate:static_only`, `modgate:full`, ve dört
tarayıcının vanilla koşusu (picklescan, modelscan, fickling, modelaudit). Sonuç dosyası `results/interim-v1/` altına
`results.json` ve `results.md` olarak kaydedilir; ham koşu çıktısı ve günlük de aynı dizindedir.

Rapor, `bench-results/dev-run5/results.md` ile aynı biçimdedir ve aşağıdaki bölümlerden oluşur. Sonuç ne çıkarsa çıksın
bölüm sırası, sütunlar, yuvarlama (yüzdeler tek ondalık, süreler milisaniye tamsayı) ve tanımlar değişmez:

1. **Ana tablo: orijinal etiketler** (`## original labels`). Her sistem için TP, TN, FP, FN, P %, R %, F1 %,
   R(detect) %, TP detected, TP fail-closed, Coverage %, ve süre istatistikleri. Pozitif sınıf malicious'tır.
   Bu tablo birincil sonuçtur; makalede ilk bu verilir.
2. **Etiket itirazları ayrı tablo** (`## disputed labels corrected`): yalnızca manifestte **koşudan önce**
   `label_dispute` sütununa yazılmış satırlar için etiket düzeltilir (`label` sütunu hiçbir zaman değiştirilmez). Ara set
   manifestinde koşu öncesinde itirazlı satır yoktur (0), dolayısıyla bu tablo ana tabloyla aynı çıkacaktır. Koşudan sonra
   fark edilen etiket şüpheleri tablolara girmez; yalnızca metinde, kanıtıyla birlikte not olarak yazılır.
3. **Çalıştırılabilir kod taşıyan benign dosyalar ayrı** (`## benign files that carry executable code ...`): kural
   `bench`'te kodlanmıştır (bir dosyanın tüm opcode CRITICAL bulguları `cloudpickle.cloudpickle` olması); ara set manifestine
   elle not yazılmaz. Bu dosyalar çıkarılmış üçüncü bir tablo basılır; ana tablolar etkilenmez.
4. **Tespit ve fail-closed ret ayrımı.** "Tespit" aracın zararlıyı kendi bulgusuyla bulmasıdır (`TP detected`,
   `R(detect)`). "Fail-closed ret" hata, eksik kapsama, zaman aşımı veya mod yüzünden reddedilmedir (`TP fail-closed`).
   Zararlıda ikisi ayrı sütundur; benign için aynı ayrım `REJ:detected` ve `REJ:fail-closed` dökümüyle ayrıca verilir
   (zararlı ve benign için ayrı sayımlar). Vanilla araçlarda "sonuç yok" (kapsam dışı, hata, zaman aşımı) pozitif sayılmaz
   ve `Coverage %` sütununda görünür.
5. **Süre istatistikleri:** dosya başına duvar saati, her sistem için ortalama, medyan, p90 (en yakın sıra) ve maksimum.
6. **Araç sürümleri ve ayarlar** (`## tool versions and settings`): analizci sürümleri, vanilla komutlar ve zaman
   aşımları, politika sürümü ve hash'i, `frozen: true`, git commit, manifest hash'i, runsc sürümü.

Raporun yanına şunlar yazılır ve başka hiçbir çıkarım eklenmez: dosya sayıları, `sandbox_failed_files` (0 olmalı; 0 değilse
`modgate:full` sütunu geçersiz sayılır ve bu açıkça yazılır, koşu tekrarlanmaz, yeni set gerekir), ve ModGate'in kaçırdığı
her zararlı dosyanın (FN) adı ile hangi sinyalin eksik olduğu.

**Koşu sonrası kurallar.** Sonuçlara bakıp kural, politika, tarayıcı sürümü veya ortam değişikliği yapılmaz. Değişiklik
gerekirse sürüm `2` olur, `rules-v1` etiketi ve bu sonuçlar değişmeden kalır, yeni bir ara set seçilir. Koşu bir kez
yapılır: hata nedeniyle yarım kalırsa nedenin altyapı olduğu (ör. disk, sandbox kurulumu) kayda geçirilip aynı etiket ve
aynı kodla yeniden başlanabilir; kuralların sonuca göre değiştirilmesi bu kapsamda değildir. PickleBall (held-out) bu koşunun
parçası değildir.

## Dondurulan kod ve ortam

(Dondurma commit'inden sonra eklenir.)
