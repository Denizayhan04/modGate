# Ara test seti: seçim kuralları

Bu dosya, aday listesine bakılmadan **önce** yazılmıştır ve seçimden sonra değiştirilmez; bir kural
değişecekse yeni bir commit'te gerekçesiyle değişir. Ara test seti, v1 kuralları dondurulduktan (27 Aralık 2026)
sonra **bir kez** çalıştırılır; o güne kadar bu set modgate ile taranmaz, açılmaz, yüklenmez, içeriğine bakılmaz.

## Kaynak

HFscanner1231 SafePickle veri seti, dev setiyle aynı sabit revizyonlar (böylece kaynak yeniden üretilebilir):

| Etiket | Depo | Revizyon | Dizin | Hedef |
|---|---|---|---|---|
| benign | `hf://datasets/HFscanner1231/pickle-curated` | `894a07e191fb610448745d719fcde9ba7aaaec76` | `files/benign/` | 120 |
| malicious | `hf://datasets/HFscanner1231/pickle-picklecloak` | `1b2f9de55905e67283c713a7550e48f1459e3c22` | `files/malicious/` | 60 |

Etiket, kaynak veri setinin dizin etiketidir. Bu aşamada etiket düzeltilmez. İleride bir etiket itirazı çıkarsa
dev setindeki gibi `label_dispute` sütununa yazılır, `label` değiştirilmez.

## Aday evreni

Revizyondaki ilgili dizinin her dosyası, şu koşulların **hepsi** sağlanırsa adaydır:

1. Dev setinde (`data/dev/MANIFEST.tsv`) aynı depo yoluyla bulunmaz.
2. SHA-256'sı dev setindeki hiçbir dosyanın SHA-256'sıyla (dışlanmış satırlar dahil) çakışmaz.
3. SHA-256'sı `data/heldout_hashes.txt` içinde yoktur (dosya varsa; yoksa bu koşul boştur ve bu dosyada
   belirtilir). `data/heldout/` dizinine hiçbir koşulda bakılmaz.
4. Boyutu 0'dan büyük ve **en çok 50 000 000 bayt** (50 MB, ondalık) olur.
5. Aynı SHA-256'ya sahip ara set dosyalarından yalnızca biri (aşağıdaki sıralamada ilki) tutulur.

## Tür tabakaları

Tür = dosya adının küçük harfli uzantısı (noktasız; uzantı yoksa `none`). Özel tabaka: dosya adı (dizinsiz)
`^(\d+_)?training_args.*\.bin$` desenine uyan dosyalar `training_args.bin` tabakasıdır (`.bin` tabakasına girmez).

> **Düzeltme (aynı gün, indirmeden önce).** İlk sürümde desen yalnızca `training_args*.bin` idi. `plan` komutu ad
> listesini çıkarınca veri setinin dosyalarının `0003_training_args.bin` gibi sıra numarası öneki taşıdığı görüldü;
> eski desen 448 dosyayı `.bin` tabakasına sokup 60 tanesini seçecekti, bu da "en çok 5" kuralının amacına aykırıdır.
> Desene `(\d+_)?` eklendi. Düzeltme yalnızca dosya adlarına bakılarak yapıldı; içerik, etiket ve tarama bilgisi
> kullanılmadı, hiçbir dosya indirilmemişti.
**`training_args.bin` tabakası en çok 5 dosya** katkı verir (benign ve malicious için ayrı ayrı).

## Dengeleme (dosya türüne göre)

Her etiket için ayrı ayrı, hedef sayı N ve tabaka kapasiteleri (aday sayısı; `training_args.bin` için
`min(5, aday sayısı)`):

1. Aktif tabakalar = kapasitesi 1 veya daha fazla olanlar. `pay = N_kalan // aktif_sayısı`.
2. Kapasitesi `pay` veya daha az olan her tabaka tüm adaylarını verir; N_kalan düşürülür, tabaka aktif
   olmaktan çıkar. Hiçbiri kalmayana kadar 1. adıma dönülür.
3. Kalan aktif tabakaların her biri `pay` alır; artan `N_kalan - pay * aktif_sayısı` dosya, tabaka adına göre
   alfabetik sırayla birer birer dağıtılır (kapasiteyi aşmamak koşuluyla).
4. Toplam aday sayısı N'den azsa hepsi alınır ve eksiklik `MANIFEST.tsv` ile birlikte raporlanır; başka depodan
   tamamlanmaz.

## Tabaka içi seçim

- Sabit tohum: **`20261227`** (dondurma tarihi, `YYYYMMDD`).
- Her (etiket, tabaka) için adaylar depo yoluna göre artan sıralanır, sonra
  `random.Random(f"20261227:{etiket}:{tabaka}")` ile `shuffle` edilir. Bu sıra, tabakanın seçim sırasıdır.
- Sıradan, kota dolana kadar adaylar alınır; **SHA-256 çakışması** (koşul 2, 3 veya 5) olan aday atlanır ve sıradaki
  alınır. Çakışma, indirilen dosyanın SHA-256'sı hesaplandığında bilinir; bu yüzden dosyalar seçim sırasıyla
  indirilir.

## Yasak ve izinli işlemler

- Dosyalar yalnızca opak bayt olarak indirilir; SHA-256 ve boyut hesaplanır. `modgate` tarayıcıları, `formats.detect`,
  `pickletools`, `pickle`, `torch` veya benzeri hiçbir şey çalıştırılmaz; dosyalar açılmaz.
- Seçim aşamasında bir dosyanın zararlı mı temiz mi, taramada ne çıkacağı yönünde hiçbir bilgi kullanılmaz.
- Dosyalar `data/interim/` altında dev setiyle aynı yerleşimde tutulur ve git'e eklenmez
  (`data/interim/MANIFEST.tsv` ve bu dosya eklenir).

## Çıktı

`data/interim/MANIFEST.tsv`, dev manifestiyle aynı sütunlar: `sha256  label  source  path  notes  label_dispute`.
`source` revizyona sabitlenmiş `hf://datasets/<depo>@<revizyon>/<yol>` biçimindedir; `tools/fetch_devset.py --set interim`
dosyaları indirip SHA-256'larını doğrular. Manifest commit'lendiği anda set sabittir.

## Sonuç (seçim uygulandı)

| Etiket | Hedef | Seçilen | Not |
|---|---|---|---|
| benign | 120 | **69** | 64 `pkl` + 5 `training_args.bin`. Aday evreni 73 dosyayla sınırlıydı (68 `pkl`, `training_args.bin` üst sınırı 5); 4 `pkl` dev setiyle SHA-256 çakıştığı için atlandı, yedek aday kalmadı. Eksik 51 başka kaynaktan tamamlanmadı (kural 4). |
| malicious | 60 | **60** | 59 `pkl` + 1 `keras`; birkaç SHA-256 çakışması atlanıp sıradaki aday alındı. |

Kullanıcı kararı: 73 benign ile devam (120 hedefi karşılanamadı, `training_args.bin` sınırı gevşetilmedi). Seçilen kümede
yinelenen SHA-256 yoktur. `data/heldout_hashes.txt` yoktu, o koşul boş uygulandı. Dosyalar indirildi ve yalnızca SHA-256 ve
boyutları hesaplandı; hiçbiri açılmadı, taranmadı ve yüklenmedi.
