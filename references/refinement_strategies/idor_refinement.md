---
type: idor
max_iterations: 3
---

# IDOR Refinement Strategy

## Tier 1: Canonical cross-account access

```
# 2 アカウント (A, B) のセットアップ
# B のトークンで A の資源を直接 ID 指定
GET /api/users/{A_id}          with B's token
GET /api/orders/{A_order_id}   with B's token
```

**成功条件**: oracle signal-a (victim data in cross response)。
**次 tier トリガー**: status 403/404 (proper auth) or empty response。

## Tier 2: ID representation variants

```
# Different path parameter styles
/api/users/{A_id}              (path)
/api/users?id={A_id}           (query)
/api/users                     (body: {"id": "{A_id}"})

# ID encoding variants
/api/users/{A_id}              (numeric)
/api/users/A_ID_AS_STRING       (string)
/api/users/{A_id}.json          (format extension)
/api/users/{A_id}/              (trailing slash)

# HTTP method variants (same endpoint)
GET  /api/users/{A_id}
POST /api/users/{A_id}
PUT  /api/users/{A_id}         (if write access: high severity)

# Accept header variations
Accept: application/json
Accept: application/xml
Accept: text/html
```

**成功条件**: variant で oracle confirmed。
**次 tier トリガー**: 全 variants で 403/404。

## Tier 3: Nested / Indirect / Mass-assignment / Side-channel

```
# Nested resource IDOR
GET /api/organizations/{B_org_id}/users/{A_id}   (outer org B, inner user A)

# /me endpoint with payload override
GET /api/users/me?user_id={A_id}
GET /api/users/me with body {"user_id": "{A_id}"}

# Mass assignment (write IDOR)
PUT /api/users/{B_id}
body: {"id": "{A_id}", "owner_id": "{A_id}"}

# Side channel via list endpoints
GET /api/users?filter[id]={A_id}
GET /api/search?q=user:{A_id}
GET /api/users?offset=0&limit=1000   (enumerate)

# Versioning
/api/v1/users/{A_id}
/api/v2/users/{A_id}  (different auth logic)

# Administrative endpoint
/api/admin/users/{A_id}   (B はもちろん権限なし、401 かもしれないが試す)
```

**成功条件**: oracle confirmed。
**尽きたら**: refuted_with_all_tiers。

## Tier Priority Rules

- **proper_authorization_check (r1)** → Tier 2 (他 representation)
- **empty_or_filtered_response (r2)** → Tier 3 (nested / mass-assignment)
- **victim_fields_missing (r3)** → Tier 3 (他 endpoint で private data)
- **status_conflict (i1)** → Tier 2 (id format 変更)
- **partial_victim_data (i2)** → Tier 3 (`/profile`, `/private` サブリソース)
- **indirect_id_reference (i3)** → Tier 3 (mass-assignment)
