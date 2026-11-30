# Host rotation and request signing

## Host rotation

Each embedded assembly stores 15 hosts and picks up to three for a given UTC time:

```text
i     = clamp(trunc((unix_seconds - epoch) / 172800) + 1, 0, 14)
hosts = table[i], table[i - 1], table[i - 2]    (negative indices skipped)
```

| Build | Epoch | First time the final window is selected |
|---|---:|---|
| WriterProxy | `1793551855` (2026-11-01 16:50:55 UTC) | 2026-11-27 16:50:55 UTC |
| DepartmentStore | `1793897547` (2026-11-05 16:52:27 UTC) | 2026-12-01 16:52:27 UTC |

Division truncates toward zero, so times before the epoch round up to index 0 rather than down. The selector keeps no state, and an earlier time selects earlier hosts.

`DepartmentStore`'s table is `WriterProxy`'s without its first two entries, plus two new hosts at the end. The final windows are `gremcako[.]blog`, `leersasulabs[.]blog`, `bestulsouv[.]blog` for `WriterProxy` and `linsaiblerk[.]blog`, `mespuziot[.]blog`, `gremcako[.]blog` for `DepartmentStore`.

## Request signing

Requests carry `X-Timestamp`, `X-Nonce` and `X-Signature`. The nonce is 16 random bytes in Base64. The signature is HMAC-SHA256 over `url|timestamp|base64(nonce)`, in Base64. The key is derived from the same three values. The timestamp is invariant decimal in the message and current-culture decimal in the key derivation. `X-Request-Context` is optional and not part of the MAC.
