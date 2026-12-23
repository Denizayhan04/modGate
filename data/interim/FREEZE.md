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

Dondurma commit'i: `3ac47f06ed18d8ae30d440ebbccb9d8632636aac` (`policy.json`: `version: "1"`, `frozen: true`; yalnızca
bu dosya değişti). Etiket: `rules-v1` (annotated), aynı commit'i gösterir. Bu dosyanın ön kayıt bölümü
`2704f76` commit'inde, dondurmadan önce yazılmıştır. Son dev ölçümü: `bench-results/dev-run5` (git `ba8c4d7`, kural dosyaları
dondurma commit'iyle aynı); `python tools/freeze.py check` tüm maddelerde geçti (516 test, ruff temiz).

Donan dosyaların SHA-256'sı (`python tools/freeze.py manifest`), ara set koşusundan önce `python tools/freeze.py verify
data/interim/FREEZE.md --root <worktree>` ile koşan kodla karşılaştırılır. Kapsam: `src/modgate/{decide,static,sandbox,convert,bench}`,
`formats.py`, `signals.py`, `tools/requirements-*.txt`, `tools/build_guest.sh`, `tools/sandbox/`.

<!-- frozen-files:begin -->
bac8d71565c6f99c873c4457f3b44805c46faa25c847180e05464d994f63e220  src/modgate/bench/__init__.py
b510eb2bc528822f06cf783422da9a2e3776aa598c281b36de2783a12ab62b72  src/modgate/bench/metrics.py
0f24b24d0c52e472a029ad6410bb341d16645a56e3b9f0d0a291c3e959a32091  src/modgate/convert/__init__.py
ca7267cd84e80b6458aa2eaa0760bb20994e6c63f0549fd52bd12721692e382c  src/modgate/decide/__init__.py
b78f67abb6f5a28294a6270b39d7c0e3a0ed9bf8a7181ec400da920800b3a8f6  src/modgate/decide/engine.py
94bb57758b7e161005b998fa3be2f7306c20dd045ce1b562f0d5ff3c7f6db87b  src/modgate/decide/policy.json
b664e4b1432fe3fd23b755918b4be6bdff632a10450c465de50a379d6989a235  src/modgate/decide/policy.py
87b4f2e8fb33b021b8298be6161e313cc3f27efdf57880960fcc0c70847dad05  src/modgate/formats.py
ed98fe59f344e3d85b97a743dfab2e177af3f5aa1f8df7734048e7e1dc4b2fe8  src/modgate/sandbox/__init__.py
58b95e257b14f8d81f7824b1691293a42d7c75261252377c9426613a79133b3f  src/modgate/sandbox/base.py
f49dd2a85d55173c636dc80b7cf5f3e1b35a545a3e66468779c16c318a0d097d  src/modgate/sandbox/guest.py
892f3cde43f06d4ccd711f64a62fcbf16cf1a9b78c84a5e8539c6052f6c345d3  src/modgate/sandbox/gvisor.py
3a140e5971f7c27a357468659e596470f43d5428826b3e9963b57f619ea982fd  src/modgate/sandbox/rules.py
852567b0ca12add4be892d1dedb1fd7eb5ce79c6f4d209e6ee50741513a1b8b3  src/modgate/sandbox/stage.py
66004f8b3ec1360de8769b5e217f1cec60d69c593fcf556f1b1cbdc91da63820  src/modgate/sandbox/strace.py
f0343a701a38794a4f237e5873503e9179ab37ad58f353a4cae1115ad7d2c97f  src/modgate/signals.py
422946e5677977abee039a2de655cd0b4299683e8da28434123389f60d66c573  src/modgate/static/__init__.py
1f1b5171dbf8f459aeb68122ecfd72ab72d42fdc8b630554fa8bfe1b664fe7b8  src/modgate/static/allowlist.py
08737f7b2f45a6b2729731d2d989e9c80cda48a849ecc5bbda1d7c3933ecab8a  src/modgate/static/allowlists/CHANGELOG.md
81e61b1be4a900648517d400bc67f4b1b522a5ca60fe7bb76f3df7e43a32c7e4  src/modgate/static/allowlists/numpy.json
ef6b5ab6135fa3aebd168691fd8961a1559f426215f7709080ead904dae10084  src/modgate/static/allowlists/stdlib.json
86c6a3f0b26695024be5b6a792945e03a2cc4036b0f8d7e7a33ec1f7710e7b67  src/modgate/static/allowlists/torch.json
10303a3f34a302b618602c9a003010c99cf1f72b96c828724ad8e0de9b0bf9df  src/modgate/static/applicability.json
40bebca7df3002ca5b62692a9ecad0d47f6b3307ab6cac5e42c600c5a587d888  src/modgate/static/applicability.py
be6f90c7bebc44bc014def6e98e11d2a9e083305766998cd18e71ae9befad8e7  src/modgate/static/base.py
9518027bed05a8a6e01eb5a2a8969295af0fb8f3b843a8f7d1dfe07077d30ba1  src/modgate/static/denylist.py
a09a24d66365e64409104b6ab2fef1ddec3972adb9b054c802b137ca22baa3d1  src/modgate/static/external.py
2855ca2cb33ccb6b03da523cf5efbd6ba53608470bcfeb193aecc3cc5695837b  src/modgate/static/fickling.py
4ee256a49ee690cf1450638bbaa495b1c79d43c441cb07db6cbd578adde15276  src/modgate/static/modelaudit.py
80d59349e31cdabdcc163495c66c335fbbf9a3516ffd506e91bc50fa48b21c30  src/modgate/static/modelscan.py
1d88507f0904bee9d663892905928fad3ccc4886f10e6e0da494b71d0abd989f  src/modgate/static/normalize.py
bb84ebdb6b4c4edd60d60b347a5f3ddf6373b15c0706ac0cdf8e1b4b7b8e1904  src/modgate/static/opcode.py
2e7c750e98fb5218bdf6cdc5c5f52ca8ca4a22113687958c0decbe9d36e63564  src/modgate/static/picklescan.py
1bb0de4e943f4481584d04e03e1d71ca987a6701669c63872bc8cf3da998f8cd  src/modgate/static/runner.py
f45f135646cde1ca2072076bf4ee2628327d32038c073ec97a845055f79facde  tools/build_guest.sh
87b543b5e3fb5657c816535941c71cf513bc80634b8fcf063d5708592c1aea79  tools/requirements-fickling.txt
12ae158efa7194a1b4e93a5da3d8c786c5ad36006705c0792fa8746f0226aa9c  tools/requirements-guest.txt
0ff4ccc0be5944511c19bb823b7c1542560031adab77a36399d47c1410bfe19e  tools/requirements-model-signing.txt
a1ef4d0ee0b909afc5c9ff54325fd813eae4630c0a1c73753a2e6c8c9715221c  tools/requirements-modelaudit.txt
e7d6866f89ee340ad4d839419fba60371bc246eb223f20e337263f273fcc8ecb  tools/requirements-modelscan.txt
42c6fd85ccbee5dfbf9bf65551571f164ae38b11f76a42cd4894f6d430bb149e  tools/requirements-picklescan.txt
c03027eef1f1dbd0d40d3361820c1386c12d66032233f6abd47ce2d52f55e0d7  tools/sandbox/modgate-sandbox-run
<!-- frozen-files:end -->

```json
{
  "runsc_version": "runsc version release-20261207.4",
  "runsc_sha256": "22d81b723a1be7c99c40fb0a569f981f85159d6d4e57d1d41bca8e5206d9a8c4",
  "sandbox_wrapper_installed_sha256": "c03027eef1f1dbd0d40d3361820c1386c12d66032233f6abd47ce2d52f55e0d7",
  "sandbox_wrapper_repo_sha256": "c03027eef1f1dbd0d40d3361820c1386c12d66032233f6abd47ce2d52f55e0d7",
  "sandbox_conf_sha256": "539ad32b0bc20bb02c680c357028eacbc2eed2080cfc3f45b8a3a385d2a1ce67",
  "guest_build_manifest_sha256": "67afef2e6d0552c57aa7bc13ebdc987c8c320924257449fda1e9fc681bd5599e",
  "guest_installed_manifest_sha256": "67afef2e6d0552c57aa7bc13ebdc987c8c320924257449fda1e9fc681bd5599e",
  "guest_py_in_build_sha256": "f49dd2a85d55173c636dc80b7cf5f3e1b35a545a3e66468779c16c318a0d097d",
  "guest_py_in_repo_sha256": "f49dd2a85d55173c636dc80b7cf5f3e1b35a545a3e66468779c16c318a0d097d",
  "python": "3.14.4"
}
```

## v2 (detector) notu: ara set sonuçları görüldükten sonra

Ara set v1 sonuçları (`results/interim-v1/`) görüldükten **sonra**, `CHANGELOG.md`'de tarif edilen "detector" profili
tasarlandı. Bu v1 kayıtlarını değiştirmez: yukarıdaki `rules-v1` hash'leri, ön kayıt ve ara set sonuçları geçerlidir.
2026-12-21'den itibaren **ara set geliştirme verisidir**: v2 kuralları dev ve ara set bilgisine dayanarak yazılmış ve
ikisinde de ölçülmüştür; hiçbiri v2 için bağımsız test değildir. Makalede bu açıkça belirtilmelidir.

## Ön kayıt: rules-v2, PickleBall

Bu bölüm PickleBall koşusundan ve `rules-v2` dondurmasından önce yazılmıştır; sonuçlara göre değiştirilmez.

### Veri

PickleBall değerlendirme seti (`/data/heldout/pickleball`). Yapı, veri setinin `evaluation/README.md` ve
`evaluation/enforcement/load_all.py` dosyalarından alınmıştır; veri dosyaları açılmamıştır.

- Zararlı: `malicious.tar.gz` kendi klasörüne açılır; kökteki `model-list.txt` satırları (beklenen 84).
- Benign: `benign.tar.gz.part*` birleştirilip kendi klasörüne açılır; kök özyinelemeli taranır, kalıplar `*.bin`,
  `*.pkl`, `*pt`, `*pth`; adı `training_args.bin` veya `tfevents.bin` olanlar hariç (beklenen yaklaşık 252).
- Manifest `tools/make_pickleball_manifest.py` ile üretilir (yalnızca yol ve SHA-256). Araçlara yalnızca bu dosyalar
  verilir. Sayılar 84 / 252'den farklıysa fark koşudan **önce** buraya not edilir.
- Dev ve ara setle aynı SHA-256'ya sahip dosyalar `overlap.tsv`'ye yazılır. Birincil sonuç tam set üzerindedir;
  çakışma varsa sayısı ve çakışanlar çıkarılmış tablo ayrıca verilir.

### Koşu

`rules-v2` etiketinden açılan ayrı worktree'den, **bir kez**, kullanıcı "koş" dediğinde:
`modgate bench --dataset <manifest dizini> --sandbox --final`. Sonuçlar `results/pickleball-v2/` altına kaydedilir.
Koşu altyapı hatasıyla (disk, güç, sandbox kurulumu) sonuç üretmeden kesilirse neden kayda geçirilip aynı etiket ve
kodla baştan başlanabilir. Sandbox belleği 2048 MB, sandbox zaman aşımı 120 s.

**Ortam notu (dondurmadan sonra, PickleBall koşusundan önce eklendi; kuralları değiştirmez).** Koşu bir `systemd-run`
sistem servisi olarak, kullanıcı `deniz` ile, `MemoryMax=5G` ve `OOMPolicy=continue` ile başlatılır (makinede işletim
sisteminin gördüğü bellek 7,2 GiB; `systemd-oomd` bir deneme koşusunda uygulamayla birlikte bench'i kapattı). Sınır
bench ve tarayıcı süreçlerini kapsar; sandbox kendi cgroup'unda 2048 MB ile çalışır. Sınır yüzünden ölen bir tarayıcı
süreci sonuçta `error` olarak görünür.

**Manifest notu (2026-12-21, PickleBall koşusundan önce; seçim kuralını ve karar kurallarını değiştirmez).**

- Zararlı 84 (beklenen 84), 67 farklı SHA-256. Benign **268** (beklenen yaklaşık 252), 247 farklı SHA-256. İki etiket
  arasında ortak SHA-256 yok. Toplam 163,24 GiB.
- Benign kalıpları değiştirilmez, 268 dosyanın tamamı koşulur. 16 dosyalık farkın nedeni belirlenmedi. Adlarına göre
  8 dosya `openvino_model*.bin` (pickle olmayabilir; içerik incelenmedi). Kıyas tablolarındaki sayılar 252 benign
  üzerinden olduğundan FP ve F1 birebir aynı küme üzerinde değildir.
- Dev setiyle aynı SHA-256: 8 dosya (3 zararlı, 5 benign); ara setle 0. Birincil sonuç tam set üzerindedir, bu 8 dosya
  çıkarılmış tablo ayrıca verilir.
- Aynı SHA-256'lı dosyalar ayrı satır olarak sayılır (birim: dosya = model).
- `data/pickleball/MANIFEST.tsv` SHA-256: `d530ec9ced6a1eb8f4aec07847661e738d9a6f5359ce8321de9ee1347cb3dbc3`;
  `overlap.tsv`: `b10a9dcc5b7be6094fcb785c5964a37cb537c35a994d06b30fffa742bb13dc57`.

### Ne raporlanacak

1. **Ana satır: `modgate:detector`, `namespace_rule` kapalı.** Gerekçe (geliştirme ölçümü): kural açıkken dev'de yeni
   yakalama yokken 10 yeni FP; ara sette 17 gadget eklenmeden önce +7 TP karşılığında 44 FP (precision %100 → %56,9).
2. **İkincil satırlar:** `modgate:detector+ns` (kural açık), `detector-static`, `detector+ns-static`,
   `detector-dynamic`, `gate`, `gate-static`, dört vanilla tarayıcı. Hiçbiri sonradan ana satır yapılmaz.
3. **Birim: dosya = model** (manifestte `model` sütunu yoktur; dosya ve model tabloları aynıdır).
4. **Ana metrik F1.** Yanında P, R, FP, FN ve `resource_limit` sayısı. Detector'da hata, zaman aşımı ve kaynak sınırı
   alarm değildir (zararlı bir dosyada FN olarak görünür); `error`, `coverage_missing`, `load_failed` sütunları da verilir.
5. Koşu öncesi manifestte yazılmayan etiket itirazları tablolara girmez; yalnızca metinde kanıtıyla not edilir.

### Kıyas noktaları

Aşağıdaki değerler yayınlardan aktarılmıştır; bu projede yeniden ölçülmemiştir.

- PickleBall makalesi: benign yükleme %79,8; zararlı %100 blok; `weights_only` 95 FP.
- ModelShield Tablo 4 (**hakemli değil, ön baskı**). TP / FP, F1:

| Araç | TP | FP | F1 % |
|---|---:|---:|---:|
| PickleScan | 79 | 16 | 88,27 |
| ModelScan | 75 | 16 | 85,71 |
| PickleBall | 84 | 51 | 76,71 |
| ModelShield | 47 | 0 | 71,76 |
| ModelAudit | 82 | 91 | 63,81 |
| Fickling | 2 | 252 | 1,18 |

### Dış tarayıcılar ve sınırlılıklar

- picklescan, modelscan, fickling, modelaudit bu depoda sabitlenmiş sürümleriyle (`tools/requirements-*.txt`), vanilla
  koşulur; pozitif = aracın "sorun bulundu" çıkış kodu.
- **Sınırlılık:** ModelShield'in kullandığı eski tarayıcı sürümleri zaman nedeniyle koşulmaz; o tablodaki sayılarla
  buradaki vanilla satırlar farklı sürümlere aittir.
- Kural kümesi dev ve ara set bilgisiyle yazılmıştır; PickleBall tek bağımsız testtir.
- Bilinen risk: `numpy.core._ufunc_reconstruct` deny-list'tedir; numpy ufunc'ı taşıyan benign bir pickle da alarm verir.

**Koşu sonrası.** Sonuç görüldükten sonra kural değişirse sürüm `3` olur ve bu PickleBall sonucu v3 için geçerli
sayılmaz. `rules-v2` etiketi ve sonuçları değişmeden kalır.

Geliştirme ölçümleri (test sonucu değildir): `results/dev-v2-run3/`, `results/interim-v2dev-run2/`.

## Dondurulan kod ve ortam: rules-v2

Dondurma commit'i: `2aba9aaade50467f98d16241e5be7f1af896e0d5` (`policy.json`: `version: "2"`, `frozen: true`; yalnızca bu dosya değişti). Etiket:
`rules-v2` (annotated), aynı commit'i gösterir. Ön kayıt `59cb998` commit'inde, dondurmadan önce yazıldı. Son dev ölçümü:
`results/dev-v2-run5/` (git `59cb998`, kararlar `dev-v2-run4` ile aynı); `python tools/freeze.py check` tüm maddelerde
geçti (628 test, ruff temiz). Doğrulama: `python tools/freeze.py verify data/interim/FREEZE.md --root <worktree>`
(dosyadaki **son** bloğu denetler).

<!-- frozen-files:begin -->
13560402ec32ccc5136c01e0117de11c36359fa645ea9472fefa22b1cf7c01aa  src/modgate/bench/__init__.py
71a25b9b0572bb13c8ed631a22e661e76dc854fe44b8ba2b5e2d3955dff4fcbb  src/modgate/bench/metrics.py
0f24b24d0c52e472a029ad6410bb341d16645a56e3b9f0d0a291c3e959a32091  src/modgate/convert/__init__.py
add3819dd2c99b46c5838126cc1cd9adbcc7f78bef552680e5d4e8e03acd17a6  src/modgate/decide/__init__.py
b39b83a41ac25567b6a4ad00112de166abfd183249b45362f7bd138a1229f62f  src/modgate/decide/engine.py
a431e8f7c299d65a4cdd85cffbe3db03647d99f40eaf06ab56b5231659d2a7c7  src/modgate/decide/policy.json
c9076144eee0a982533bb578428ecf8c6358fee57e31f5c4f117eb5738413151  src/modgate/decide/policy.py
87b4f2e8fb33b021b8298be6161e313cc3f27efdf57880960fcc0c70847dad05  src/modgate/formats.py
ed98fe59f344e3d85b97a743dfab2e177af3f5aa1f8df7734048e7e1dc4b2fe8  src/modgate/sandbox/__init__.py
b36a022b2cb8edc5db007604887bc2ba90cdf3eae51ee19b8a336387b914c6af  src/modgate/sandbox/base.py
f49dd2a85d55173c636dc80b7cf5f3e1b35a545a3e66468779c16c318a0d097d  src/modgate/sandbox/guest.py
20fbb021008712714ed738fbfbd8db0657561c1f40600a20d866b5b0382e7b60  src/modgate/sandbox/gvisor.py
06273d4ee0dc375fee46084e1755dcd7ade50c7f486c2bcda4e752d845254c7b  src/modgate/sandbox/rules.py
7f27891f2a32fb822396c1b06018719df012100830a89482504150d137581e0d  src/modgate/sandbox/stage.py
66004f8b3ec1360de8769b5e217f1cec60d69c593fcf556f1b1cbdc91da63820  src/modgate/sandbox/strace.py
f0343a701a38794a4f237e5873503e9179ab37ad58f353a4cae1115ad7d2c97f  src/modgate/signals.py
422946e5677977abee039a2de655cd0b4299683e8da28434123389f60d66c573  src/modgate/static/__init__.py
bd672d6bd0ae012b5f6c74e7c2b74d950895708a9e41b84f44055c96536d953c  src/modgate/static/allowlist.py
602645d2906cf1f4801e1b406bb39ebd9741f081020972ece299d598f518e57a  src/modgate/static/allowlists/CHANGELOG.md
905c73bf45c1e4c4956b8bc24c61720c1700614bbd3a0f7102a1fb0bfee9427a  src/modgate/static/allowlists/numpy.json
d9424d94cb208778453dc11dbe02a107af771c2c0529c1d8c1bd5611fa8c2acf  src/modgate/static/allowlists/stdlib.json
86c6a3f0b26695024be5b6a792945e03a2cc4036b0f8d7e7a33ec1f7710e7b67  src/modgate/static/allowlists/torch.json
cd68200f8740632f8e3cb7e6bda5980cff8daf94e772381e528568fed2f99f0c  src/modgate/static/applicability.json
40bebca7df3002ca5b62692a9ecad0d47f6b3307ab6cac5e42c600c5a587d888  src/modgate/static/applicability.py
be6f90c7bebc44bc014def6e98e11d2a9e083305766998cd18e71ae9befad8e7  src/modgate/static/base.py
99823531b9cfc374576ca0edd023e208cfe115e6e642948cf9a5c420861dfa51  src/modgate/static/denylist.py
15701e7a6e2ae4cf582ad9be023e95628a6d44ac6ffca53c19485b47b66e257e  src/modgate/static/denylist_tools.json
a09a24d66365e64409104b6ab2fef1ddec3972adb9b054c802b137ca22baa3d1  src/modgate/static/external.py
2855ca2cb33ccb6b03da523cf5efbd6ba53608470bcfeb193aecc3cc5695837b  src/modgate/static/fickling.py
4ee256a49ee690cf1450638bbaa495b1c79d43c441cb07db6cbd578adde15276  src/modgate/static/modelaudit.py
80d59349e31cdabdcc163495c66c335fbbf9a3516ffd506e91bc50fa48b21c30  src/modgate/static/modelscan.py
956636f217ba62b073fb6d6d08ebe2ac41c0300d10a0703ef763d9cc3588bcfd  src/modgate/static/namespaces.json
3f0b56b7d1730840320b23747e7c66aceb170cf2b7637f491d85091749dbbf43  src/modgate/static/normalize.py
0ca970e26568073f01bc0a862cd8e801ec20e2fefa126cd0d3479f7fa50101fb  src/modgate/static/opcode.py
2e7c750e98fb5218bdf6cdc5c5f52ca8ca4a22113687958c0decbe9d36e63564  src/modgate/static/picklescan.py
bd757bfa752ac1fc6e0fe7800af8734189d8dd009105010f30ab55d7b31f2691  src/modgate/static/runner.py
f45f135646cde1ca2072076bf4ee2628327d32038c073ec97a845055f79facde  tools/build_guest.sh
87b543b5e3fb5657c816535941c71cf513bc80634b8fcf063d5708592c1aea79  tools/requirements-fickling.txt
12ae158efa7194a1b4e93a5da3d8c786c5ad36006705c0792fa8746f0226aa9c  tools/requirements-guest.txt
0ff4ccc0be5944511c19bb823b7c1542560031adab77a36399d47c1410bfe19e  tools/requirements-model-signing.txt
a1ef4d0ee0b909afc5c9ff54325fd813eae4630c0a1c73753a2e6c8c9715221c  tools/requirements-modelaudit.txt
e7d6866f89ee340ad4d839419fba60371bc246eb223f20e337263f273fcc8ecb  tools/requirements-modelscan.txt
42c6fd85ccbee5dfbf9bf65551571f164ae38b11f76a42cd4894f6d430bb149e  tools/requirements-picklescan.txt
2be6d9c5a1364e8a41f42ece9d2d1809321762f7309a10451bb6d9c9292617ab  tools/sandbox/modgate-sandbox-run
<!-- frozen-files:end -->

```json
{
  "runsc_version": "runsc version release-20261207.4",
  "runsc_sha256": "22d81b723a1be7c99c40fb0a569f981f85159d6d4e57d1d41bca8e5206d9a8c4",
  "sandbox_wrapper_installed_sha256": "2be6d9c5a1364e8a41f42ece9d2d1809321762f7309a10451bb6d9c9292617ab",
  "sandbox_wrapper_repo_sha256": "2be6d9c5a1364e8a41f42ece9d2d1809321762f7309a10451bb6d9c9292617ab",
  "sandbox_conf_sha256": "539ad32b0bc20bb02c680c357028eacbc2eed2080cfc3f45b8a3a385d2a1ce67",
  "guest_build_manifest_sha256": "67afef2e6d0552c57aa7bc13ebdc987c8c320924257449fda1e9fc681bd5599e",
  "guest_installed_manifest_sha256": "67afef2e6d0552c57aa7bc13ebdc987c8c320924257449fda1e9fc681bd5599e",
  "guest_py_in_build_sha256": "f49dd2a85d55173c636dc80b7cf5f3e1b35a545a3e66468779c16c318a0d097d",
  "guest_py_in_repo_sha256": "f49dd2a85d55173c636dc80b7cf5f3e1b35a545a3e66468779c16c318a0d097d",
  "python": "3.14.4"
}
```

## Koşudan sonra eklenen notlar

**Tablo 4 alt kümesi (2026-12-23).** Alt küme koşudan sonra, yalnızca Tablo 4 ve dosya yollarıyla tanımlandı:
268 benign dosyadan `data/pickleball/table4_exclude.txt` içindeki 16 yol çıkarılınca 84 zararlı + 252 benign kalır.
Dosya içeriği kullanılmadı, koşu yinelenmedi, kural değişmedi. Ön kayıtta yoktur; birincil sonuç tam set
üzerindedir. Sayılar: `results/pickleball-v2/ANALYSIS.md`, bölüm 6.
