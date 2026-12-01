# CycloneDX JSON schemas

Official schemas from <https://github.com/CycloneDX/specification>, tag `1.6.2`,
directory `schema/`. Used offline by `src/cra_agent/cyclonedx.py` to normalise and validate SBOMs; do not edit.

| File | SHA-256 |
| --- | --- |
| `1.6/bom-1.6.schema.json` | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `1.6/spdx.schema.json` | `c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6` |
| `1.6/jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

To update: download the same three files from a newer `1.6.x` tag, replace them, update this
table, and run `make check`.
