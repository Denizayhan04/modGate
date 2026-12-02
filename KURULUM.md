# Bu paket nasıl kullanılır

Paketteki her şeyi modgate reposunun köküne kopyala:

```
modgate/
  CLAUDE.md                         → Claude Code her oturumda otomatik okur
  .claude/settings.json             → izinler: data/heldout'a erişim yasak, riskli komutlar onaylı
  .claude/skills/modgate-stage/     → yeni hat aşaması eklerken
  .claude/skills/scanner-wrapper/   → dış tarayıcı sararken
  .claude/skills/test-samples/      → test örneği üretirken / veri seti işlerinde
  prompts/01-…md                    → Deniz, hafta 1
  prompts/02-…md                    → Eren, Prompt 01 merge edildikten sonra
```

Sonra:

```bash
git add CLAUDE.md .claude prompts KURULUM.md
git commit -m "Claude Code proje kuralları, skill'ler ve hafta 1 prompt'ları"
claude            # repo kökünde başlat
```

Claude Code'a prompt dosyasının içeriğini yapıştır (veya "prompts/01-sinyaller-ve-tarayicilar.md
dosyasındaki görevi yap" de). Prompt'lar önce plan gösterip onay bekleyecek şekilde yazıldı.

Not: `settings.json`'daki yasak kuralları bir korkuluktur, garanti değildir; asıl koruma
PickleBall verisini masaüstüne indirene kadar repoda hiç bulundurmamak.
