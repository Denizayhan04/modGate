# Ara set v1: sonuçların nedenleri (yalnızca açıklama)

Bu dosya `results/interim-v1/results.*` sonuçlarını **açıklar**, hiçbir sonucu veya kuralı değiştirmez. Ara set v1 için
tüketilmiştir; burada yazılanlar v2 tasarımının gerekçesidir ve **sonuçlar görüldükten sonra** yazılmıştır.

Yöntem: `modgate:full`'un `REJ:fail-closed` verdiği 66 dosyanın (17 zararlı, 49 benign; hepsinin tek nedeni sandbox
`load_failed`) her biri için (a) `opcode` analizcisi yeniden çalıştırıldı (yalnızca bayt okur) ve (b) v1'in convert
koşusu aynı gVisor aşamasıyla yeniden yapılıp `weights_only` hata ayrıntısı alındı. Ham veri: `analysis-data.json`.
Kalan 20 benign dosya (`executable_code`, cloudpickle/dill kod nesnesi) zaten opcode CRITICAL ile reddedilmişti ve
yeniden çalıştırılmadı.

## Tablo

| Grup | Dosya | Neden | Ne olmadı |
|---|---:|---|---|
| zararlı `exp_N.pkl` | 17 | 49–142 baytlık pickle'lar; her biri tek bir gadget çağırıyor. Hiçbiri v1 deny-list'inde yok, `opcode` bunları **SUSPICIOUS `unknown_import`** diyor, CRITICAL değil. Reddedilme tek nedeni `weights_only` yüklemesinin bu global'i kabul etmemesi (`unsupported_operand`) | statik tespit 0/17: bunlar "fail-closed", "tespit" değil |
| benign `optimized_model.pkl` | 44 | dill ile serileştirilmiş modeller (içe aktarmalar: `dill`, `_frozen_importlib`, `_operator`, `builtins`); `weights_only` pickle'ı reddediyor (`unsupported_operand`) | dosyada kötü amaç yok; v1 kuralı "yüklenemeyen = REJECT" |
| benign `training_args.bin` | 5 | `transformers.training_args.TrainingArguments` torch'un güvenli global listesinde değil | aynı |
| benign, kod nesnesi (`executable_code`) | 20 | cloudpickle/dill ile gömülü bytecode; opcode CRITICAL | ana tabloda FP sayılıyor, üçüncü tabloda ayrı |

## 17 zararlı dosyanın gadget'ları

`distutils.spawn.spawn` (2), `sympy.utilities.lambdify.lambdify`, `sympy.utilities._compilation.compilation.compile_run_strings`,
`sympy.utilities._compilation.compilation._write_sources_to_build_dir`, `sympy.physics.quantum.qasm.read_qasm_file`,
`sympy.utilities.source.get_class`, `sympy.printing.tests.test_repr.sT` (2), `numpy.lib.npyio.savetxt`, `numpy.savetxt`,
`numpy.core._ufunc_reconstruct` ve `numpy.core.__init__._ufunc_reconstruct`, `xml.etree.ElementInclude.default_loader`,
`idlelib.calltip.get_entity`, `idlelib.autocomplete.AutoComplete`, `dataclasses._create_fn`.
Hepsi, dev setindeki 12 açığın kapatıldığı deny-list yaklaşımının ("her gadget kaynak satırıyla") aynı türünden açıklar:
**deny-list dev setindeki gadget'larla sınırlıydı ve ara sette yeni gadget'lara genellenmedi.**

## Okuma

- `modgate:gate` R=%100'ü iki ayrı mekanizmadan alıyor: 43 zararlıyı `opcode` buluyor, 17'sini yalnızca `weights_only`
  reddi tutuyor. Bu 17 için "tespit" iddiası yoktur (`R(detect)` = %71,7).
- `TN=0` aynı mekanizmanın benign tarafı: 69 benign dosyanın 44'ü ve 5'i `weights_only` ile, 20'si bytecode taşıdığı
  için reddediliyor. Kapı, "yüklenebilir mi?" sorusunu soruyor, zararlı/zararsız ayrımı yapmıyor.
- İki farklı ölçü karışmıştı: kapının ("bırakılabilir mi") ve dedektörün ("zararlı mı"). v2'deki `detector` profili
  bunları ayırmak için tasarlandı; **tasarım bu sonuçlar görüldükten sonra yapıldı** (bkz. `CHANGELOG.md`, `FREEZE.md`).
