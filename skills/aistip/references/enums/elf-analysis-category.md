# ELF analysis category tokens

Exact tokens from upstream field-enums manual. Do not invent spellings.

Use in query field `analysis.result_infos` (3.x string). Examples: `analysis.result_infos=malicious google_safebrowsing` or `analysis.result_infos=undetected BitDefender` (prefer compact product style).

```text
malicious
undetected
type-unsupported
timeout
failure
confirmed-timeout
```

Count: 6
