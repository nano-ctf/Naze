---
type: generic
max_iterations: 3
---

# Generic Refinement Strategy

専用 refinement ファイルがない vuln type のフォールバック。

## Tier 1: Canonical payload
- 仮説 JSON の `test_plan.requests` をそのまま実行
- oracle を適用

## Tier 2: Encoding variation
- URL encoding (`%xx`)
- Double URL encoding
- Unicode homoglyph
- Base64 / hex encoding (if context allows)

## Tier 3: Context switch
- 別 HTTP method (POST ↔ PUT ↔ PATCH)
- 別 parameter location (query → body → header → cookie)
- 別 Content-Type (application/json → application/x-www-form-urlencoded → multipart)

## 推奨
vuln type 固有の戦略ファイル (`<type>_refinement.md`) を作成することで収束率が向上する。
generic は最終手段。
