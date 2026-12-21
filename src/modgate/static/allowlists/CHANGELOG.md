# Allowlist değişiklik günlüğü

Her ekleme ve çıkarma buraya gerekçesi ve belgelenmiş kaynağıyla yazılır. Kural:
yalnızca genel girdiler (modül veya sınıf ailesi), tek bir dosyaya özel istisna yok.
Dev seti ölçümü sonrası eklemeler "geliştirme ölçümü" olarak etiketlenir.

## İlk sürüm

- `torch.json`: PyTorch v2.9.0 `torch/_weights_only_unpickler.py` (sha256 dosya içinde).
- `numpy.json`: ndarray, dtype ve skaler pickle'larının içe aktardığı adlar (numpy 2.5.5 kaynağı).
- `stdlib.json`: yan etkisiz standart kütüphane veri tipleri.

## v2-dev (2026-12-21), geliştirme ölçümü (dev ve ara set)

İsim alanı kuralı için eklendi; her girdi anlamsal gerekçeyle (gerekçeler JSON dosyalarının içinde).

- `stdlib.json`: yerleşik değer tipleri (dict, list, tuple, int, float, bool, bytes, str, object) ve `setattr`;
  `typing.*`; `argparse.Namespace`; `pathlib` yol sınıfları; `re._compile`, `re.RegexFlag`; `random.Random`;
  `inspect` imza veri sınıfları; `configparser` sınıfları ve tipli okuyucuları.
- `numpy.json`: `_frombuffer`, `numpy.random` pickle kurucuları ve bit üreteçleri, skaler tipler.

**Bilerek eklenmeyenler** (gerekçe yazılamadı, FP olarak kalır): `builtins.__dict__`, `_operator.getitem`,
importlib yükleyici sınıfları, `print`, `next`.
