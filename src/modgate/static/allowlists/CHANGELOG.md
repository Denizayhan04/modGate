# Allowlist değişiklik günlüğü

Her ekleme ve çıkarma buraya gerekçesi ve belgelenmiş kaynağıyla yazılır. Kural:
yalnızca genel girdiler (modül veya sınıf ailesi), tek bir dosyaya özel istisna yok.
Dev seti ölçümü sonrası eklemeler "geliştirme ölçümü" olarak etiketlenir.

## İlk sürüm

- `torch.json`: PyTorch v2.9.0 `torch/_weights_only_unpickler.py` (sha256 dosya içinde).
- `numpy.json`: ndarray, dtype ve skaler pickle'larının içe aktardığı adlar (numpy 2.5.5 kaynağı).
- `stdlib.json`: yan etkisiz standart kütüphane veri tipleri.
