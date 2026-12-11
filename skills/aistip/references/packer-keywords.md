# Packer / protector keywords

Exact-ish keywords for field **`packers`** (fuzzy search).  
Source: data-lake 2.0 packer survey (authoring `docs/query/packer-fields.md`).

## Query examples

```text
packers=UPX
packers=Themida
packers=VMProtect
packers=ASPack
```

## PE packers (common tokens to try)

Use the **short product name** in queries (UPX, ASPack, …). Survey labels may include “all versions merged”.

| Keyword | Approx. share (survey) |
|---------|------------------------|
| UPX | ~17.4% |
| ASPack | ~2.05% |
| PECompact | ~1.28% |
| tElock | ~0.80% |
| NsPack | ~0.73% |
| Armadillo | ~0.64% |
| PE-Crypt.CF | ~0.39% |
| EXECryptor | ~0.35% |
| FSG | ~0.33% |
| PEBundle | ~0.33% |
| MEW | ~0.32% |
| Petite | ~0.30% |
| RLPack | ~0.26% |
| Neolite | ~0.25% |
| Themida/WinLicense | ~0.18% |
| ACProtect | ~0.18% |
| PESpin | ~0.22% |
| MoleBox | ~0.21% |
| PE-Armor | ~0.20% |
| Obsidium | ~0.19% |
| PELock | ~0.17% |
| SVK-Protector | ~0.16% |
| VMProtect | ~0.12% |
| Enigma | ~0.11% |
| PEShield | ~0.11% |
| WWPack32 | ~0.11% |
| ExeStealth | ~0.12% |
| Morphine | ~0.13% |
| UPX-Scrambler | ~0.13% |
| Yoda’s Protector / YodaProt | ~0.14% |
| KByS | ~0.15% |
| eXPressor | ~0.09% |
| BeRoEXEPacker | ~0.08% |
| SafeDisc/SafeCast | ~0.02% |
| StarForce | ~0.01% |
| PEncrypt, SimplePack, PKLite32, Crunch/PE, DxPack, Krypton, SLVc0deProtector, PE-PACK, Ste@lth PE, Software Compress | long-tail |

## ELF packers

| Keyword | Notes |
|---------|--------|
| upx | Dominant among ELF packer hits (~97% in survey) |
| appended | rare |
| xzfile | rare |
| packed | rare |
| deflate | rare |
| XORCrypt | rare |
| Unicode | rare |

If user names a packer not listed, still try `packers=<name>` (fuzzy) and validate with `-hc`.
