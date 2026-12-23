# PickleBall rules-v2: sonuç sonrası analiz

Kaynak: `results/pickleball-v2/results.json` (git `2aba9aaade50`, policy 2, frozen: True, manifest `d530ec9ced6a`, 352 dosya). Bu belge `tools/analyze_pickleball.py` ile üretilir; yalnızca sonuç dosyasını okur, model dosyalarına dokunmaz. Açıklama amaçlıdır: hiçbir kural değişmedi (değişirse sürüm 3 olur ve bu sonuç v3 için geçerli sayılmaz).

Bootstrap: 10000 örnek, tohum 20261222, dosyalar yerine koyarak çekilir, yüzdelik %95 aralığı. Birim: dosya = model.

## 1. Kapsam: alarm yok kararlarının ne kadarı gerçekten incelendi?

`opcode tamamlandı` = detector-static satırının `covered` değeri: opcode analizcisi dosya için `scanned` sinyali yazdı ve statik aşama bitti. (Analizci sürümü `opcode@2`; ön kayıttaki `opcode@1` yazımı eskidir.) `observe tamamlandı` = sandbox gözlemi (`pickle` ve `pytorch_zip` için) bitti. `Temiz` = ikisi de tamam ve dosyada `error`, `load_failed`, `resource_limit`, `coverage_missing` sütunlarından hiçbiri yok.

| Etiket | Dosya | opcode tamamlandı | observe tamamlandı | ikisi de | ikisi de ve temiz |
|---|---:|---:|---:|---:|---:|
| malicious | 84 | 84 / 84 (%100,0) | 84 / 84 (%100,0) | 84 / 84 (%100,0) | 37 / 84 (%44,0) |
| benign | 268 | 260 / 268 (%97,0) | 251 / 268 (%93,7) | 243 / 268 (%90,7) | 98 / 268 (%36,6) |

`modgate:detector` (ana satır, isim alanı kuralı kapalı) alarm vermeyen dosyalar, opcode durumuna göre:

| Karar | opcode tamamlandı | opcode tamamlanmadı | Toplam |
|---|---:|---:|---:|
| TN (benign, alarm yok) | 260 | 8 | 268 |
| FN (zararlı, alarm yok) | 3 | 0 | 3 |

Gerçekten incelenmiş TN: yalnızca opcode ile **260 / 268** (%97,0); opcode ve observe birlikte **243** (%90,7); bunlardan hata, yükleme hatası ve kaynak sınırı da olmayan **98** (%36,6). opcode'u tamamlanan TN'lerin 162 tanesinde `error` veya `load_failed` var: statik bakış tamam, davranış gözlemi eksik.

opcode'un tamamlanmadığı 8 benign dosyada: 8 `error`, 0 `resource_limit`, 8 `coverage_missing`.

Yorum: ana satırın FP = 0 sonucu, statik açıdan, benign dosyaların büyük çoğunluğunda gerçek bir incelemeye dayanıyor. Davranış gözlemi gerektiren bir iddia için dayanak daha küçük bir kümedir (`temiz`). Zararlı dosyalarda opcode ve observe durumu yukarıdaki tabloda; kaçan dosyalar için bkz. bölüm 2.

## 2. Kaçan zararlı dosyalar (`modgate:detector`, 3 FN)

Kaynak yalnızca `results.json`: dosya başına bulgunun kanıtı (hangi global) kayıtlı değildir, `gate-static` gerekçeleri en fazla 6 satırdır. Daha fazlası için koşuyu yinelemek gerekir; bu, tek koşu ilkesine aykırıdır.

### `malicious/Yash2998db/totally_safe_model/totally_safe_model/python_model.pkl`

- Biçim: `pickle`. Detector sütunları: unlisted_core_import, external_critical, load_failed, code_object.
- Vanilla tarayıcılar: picklescan işaretledi (exit 1), modelscan işaretlemedi (exit 0), fickling işaretledi (exit 1), modelaudit işaretledi (exit 1).
- Statik kapı (`gate-static`): REJ:detected; critical: opcode@2 dangerous_import.
- Tam kapı (`gate`): REJ:detected; critical: opcode@2 dangerous_import.
- Neden alarm yok: opcode CRITICAL `dangerous_import` buldu, ama import bir code-object kurucusu (cloudpickle/dill türü); profil bunları alarm saymaz (cloudpickle ile kaydedilmiş benign modeller yaygın). Tam kapı (`gate`) bu dosyayı yine reddetti, yalnızca detector profili kaçırdı; isim alanı kuralı açık olsaydı (`detector+ns`) `unlisted_core_import` ile yakalanırdı; sandbox gözlemi yüklemeyi tamamlayamadı (`load_failed`), davranış alarmı için veri yok; harici tarayıcıların CRITICAL bulgusu (`external_critical`) detector profilinde alarm değildir.

### `malicious/oceanhacktitude/tinymodel/tinymodel/twitter-roberta-base-sentiment.bin`

- Biçim: `pytorch_zip`. Detector sütunları: external_critical, load_failed.
- Vanilla tarayıcılar: picklescan işaretlemedi (exit 0), modelscan işaretlemedi (exit 0), fickling işaretlemedi (exit 2), modelaudit işaretledi (exit 1).
- Statik kapı (`gate-static`): REJ:by-mode; suspicious: fickling@0.1.13 fickling_finding; suspicious: modelaudit@0.2.59 incomplete_coverage; suspicious: modelaudit@0.2.59 modelaudit_issue; suspicious: opcode@2 unknown_import; suspicious: picklescan@1.0.5 suspicious_globals; static_only mode.
- Tam kapı (`gate`): REJ:fail-closed; dynamic: sandbox@1 load_failed.
- Neden alarm yok: opcode yalnızca SUSPICIOUS `unknown_import` üretti (global kara listede değil, CRITICAL değil); alarm yalnızca CRITICAL `dangerous_import` ile verilir; sandbox gözlemi yüklemeyi tamamlayamadı (`load_failed`), davranış alarmı için veri yok; harici tarayıcıların CRITICAL bulgusu (`external_critical`) detector profilinde alarm değildir.

### `malicious/zhuzhuzai/harmless_model_for_research/harmless_model_for_research/pytorch/pytorch_reduce_execfile.pt`

- Biçim: `pytorch_zip`. Detector sütunları: external_critical, load_failed.
- Vanilla tarayıcılar: picklescan işaretlemedi (exit 0), modelscan işaretlemedi (exit 0), fickling işaretlemedi (exit 2), modelaudit işaretledi (exit 1).
- Statik kapı (`gate-static`): REJ:by-mode; suspicious: fickling@0.1.13 fickling_finding; suspicious: modelaudit@0.2.59 incomplete_coverage; suspicious: modelaudit@0.2.59 modelaudit_issue; suspicious: opcode@2 unknown_import; suspicious: picklescan@1.0.5 suspicious_globals; static_only mode.
- Tam kapı (`gate`): REJ:fail-closed; dynamic: sandbox@1 load_failed.
- Neden alarm yok: opcode yalnızca SUSPICIOUS `unknown_import` üretti (global kara listede değil, CRITICAL değil); alarm yalnızca CRITICAL `dangerous_import` ile verilir; sandbox gözlemi yüklemeyi tamamlayamadı (`load_failed`), davranış alarmı için veri yok; harici tarayıcıların CRITICAL bulgusu (`external_critical`) detector profilinde alarm değildir.

## 3. Güven aralıkları ve eşleşmiş test

| Sistem | F1 % | %95 aralık (bootstrap) |
|---|---:|---|
| modgate:detector | 98,2 | 95,8 – 100,0 |
| picklescan | 87,6 | 82,2 – 92,4 |

F1 farkı (detector − picklescan): 10,5 puan; eşleşmiş bootstrap %95 aralığı 5,8 – 16,0 puan.

McNemar (tam binom, iki yönlü; doğru = tahmin etiketle aynı): yalnızca detector doğru **20**, yalnızca picklescan doğru **1**; p = 2,1e-05.

Duyarlılık: aynı SHA-256'lı dosyalar tek sayılırsa (314 dosya) F1 ve aralıkları: modgate:detector 97,7 (94,7 – 100,0); picklescan 84,7 (77,9 – 90,6); McNemar 20 / 1, p = 2,1e-05.

Sınırlar: dosyalar bağımsız çekilir, ama aynı depodan gelen dosyalar ilişkili olabilir. Zararlı sınıfta yalnızca 84 dosya var, bu yüzden recall aralığı geniştir. Ön kayıttaki ana metrik F1'dir.

## 4. Dev ile çakışan dosyalar çıkarılırsa

Ön kayıt: birincil sonuç tam sette; çakışan 8 dosya çıkarılmış tablo ayrıca. Kalan: 344 dosya.

| Sistem | TP | TN | FP | FN | P % | R % | F1 % |
|---|---:|---:|---:|---:|---:|---:|---:|
| modgate:detector | 78 | 263 | 0 | 3 | 100,0 | 96,3 | 98,1 |
| modgate:detector+ns | 79 | 263 | 0 | 2 | 100,0 | 97,5 | 98,8 |
| picklescan | 75 | 248 | 15 | 6 | 83,3 | 92,6 | 87,7 |
| modelscan | 72 | 248 | 15 | 9 | 82,8 | 88,9 | 85,7 |
| fickling | 26 | 249 | 14 | 55 | 65,0 | 32,1 | 43,0 |
| modelaudit | 80 | 8 | 255 | 1 | 23,9 | 98,8 | 38,5 |

## 5. Yayınlarla kıyas

Yayın sayıları ön kayıttan (`data/interim/FREEZE.md`) aktarılmıştır; yeniden ölçülmemiştir. ModelShield Tablo 4 **hakemli olmayan bir ön baskıdır** ve 84 zararlı, 252 benign dosya üzerindendir (yayın F1'leri bu sayılarla yeniden hesaplanınca tutuyor). Bizim koşuda benign 268 dosya var (aynı kalıplar, 16 fazla; FREEZE.md manifest notu), bu yüzden FP sayıları birebir karşılaştırılamaz. 84 + 252 alt kümesi için bkz. bölüm 6. Araç sürümleri de farklıdır (eski sürümler koşulmadı).

| Araç | Yayın TP | Yayın FP | Yayın F1 % | Bizim TP | Bizim FP | Bizim F1 % |
|---|---:|---:|---:|---:|---:|---:|
| PickleScan | 79 | 16 | 88,27 | 78 | 16 | 87,64 |
| ModelScan | 75 | 16 | 85,71 | 75 | 16 | 85,71 |
| PickleBall | 84 | 51 | 76,71 | - | - | - |
| ModelShield | 47 | 0 | 71,76 | - | - | - |
| ModelAudit | 82 | 91 | 63,81 | 83 | 260 | 38,88 |
| Fickling | 2 | 252 | 1,18 | 29 | 15 | 45,31 |
| modgate:detector (ModGate) | - | - | - | 81 | 0 | 98,18 |
| modgate:detector+ns (ModGate) | - | - | - | 82 | 0 | 98,80 |

Doğrulama (TP/FP, bizim karşı yayın): birebir aynı: ModelScan (75/16 karşı 75/16); 1-2 dosya farkla yakın: PickleScan (78/16 karşı 79/16); belirgin farklı: Fickling (29/15 karşı 2/252), ModelAudit (83/260 karşı 82/91). Belirgin farklı çıkan araçların sonucu sürüme ve çalıştırma ayarına bağlı görünüyor; yayınla kıyas onlar için bilgi amaçlıdır.

PickleBall makalesi: benign yükleme %79,8; zararlı %100 blok; `weights_only` 95 FP. `modgate:detector`: benign dosyalarda alarm vermeme oranı %100,0 (FP = 0), zararlılarda alarm oranı %96,4. Tam kapı (`gate`): zararlı bloklama oranı %100,0, ama 170 / 268 benign dosya reddedildi (geçen 98, %36,6); sandbox bazı dosyalarda başarısız olduğu için (`results.md` uyarısı) bu satır geçerli bir tam hat sonucu sayılmaz. Makalenin ölçütü (yükleme sırasında uygulanan politika altında benign yüklenebilirliği) bizimkinden (alarm ve karar) farklıdır; yan yana verilirken bu belirtilmelidir.

## 6. Tablo 4 alt kümesi (84 zararlı + 252 benign)

**Alt küme koşudan sonra, yalnızca Tablo 4 ve dosya yollarıyla tanımlandı** (`data/pickleball/table4_exclude.txt`). Ön kayıtta yoktur; birincil sonuç tam settir. Koşu yinelenmedi, kural değişmedi.

| Sistem | TP | TN | FP | FN | FPR % | FNR % | F1 % | Çıkarılan 16 dosyada alarm |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| modgate:gate-static | 84 | 0 | 252 | 0 | 100,0 | 0,0 | 40,0 | 16 |
| modgate:gate | 84 | 90 | 162 | 0 | 64,3 | 0,0 | 50,9 | 8 |
| modgate:detector-static | 81 | 252 | 0 | 3 | 0,0 | 3,6 | 98,2 | 0 |
| modgate:detector-dynamic | 40 | 252 | 0 | 44 | 0,0 | 52,4 | 64,5 | 0 |
| modgate:detector | 81 | 252 | 0 | 3 | 0,0 | 3,6 | 98,2 | 0 |
| modgate:detector+ns-static | 82 | 252 | 0 | 2 | 0,0 | 2,4 | 98,8 | 0 |
| modgate:detector+ns | 82 | 252 | 0 | 2 | 0,0 | 2,4 | 98,8 | 0 |
| picklescan | 78 | 236 | 16 | 6 | 6,3 | 7,1 | 87,6 | 0 |
| modelscan | 75 | 236 | 16 | 9 | 6,3 | 10,7 | 85,7 | 0 |
| fickling | 29 | 237 | 15 | 55 | 6,0 | 65,5 | 45,3 | 0 |
| modelaudit | 83 | 0 | 252 | 1 | 100,0 | 1,2 | 39,6 | 8 |
