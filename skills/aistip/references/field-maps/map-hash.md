# Product language → fields ($type)

From CLI `help hash` description column (+ sample-search where extra).
When the user speaks Chinese product language, match **描述** then use **字段** in `-q`.

| 描述 (user language) | 字段 (query field) | 方式 | 示例 |
|------------------------|-------------------|------|------|
| 使用 DHash 感知哈希搜索 | `dhash` | 模糊搜索 | `dhash="004000736ce6cae4"` |
| 使用图标 DHash 感知哈希搜索 | `icon.dhash` | 模糊搜索 | `icon.dhash="0000001e1e170600"` |
| 使用 ssdeep ngram 相似片段搜索 | `ssdeep_ngram` | 模糊搜索 | `ssdeep_ngram="YAowyFgjTiUkEwt6OlvaeEpIaCtwUaSvcmGCCCCCHCChCHCCCdg1WCCCZhWtuQhyPJjGUkfUc"` |
| 设置 ssdeep ngram 最低匹配率 | `ssdeep_ngram.minimum_should_match` | 参数扩展 | `ssdeep_ngram.minimum_should_match="70%"` |
| 使用 TELFHash 相似哈希搜索 | `telfhash` | 模糊搜索 | `telfhash="t10511d5b279d52d94f1fff963a616f06859781eb501f035f2aab658b7e7207c008a4823"` |
| 使用 TLSH 相似哈希搜索 | `tlsh` | 模糊搜索 | `tlsh="T1B2741282EA88DB8CDF7E01B088C3CC43073224E54A9D674BB9DE16147FE6B99565F11D"` |
| 使用 VHash 同簇搜索 | `vhash` | 精确搜索 | `vhash="397d54c63083e25930f53124b80ac614"` |

Count: 7
