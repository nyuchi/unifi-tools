# bundu-static-tokens

Static bearer tokens for services on a trusted LAN. The server never stores a
token, only its SHA-256 hash, one line per token:

```
# <sha256 hex>  <read|write|admin>  [label]
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 read laptop
```

* `generate()` makes a 256-bit token (hex). Show it once; store only `hash_token(&t)`.
* `TokenStore::parse(text)` reads the file; `authenticate(presented)` compares
  the hash of the presented token with every entry in constant time and returns
  its tier and label.
* Use it only over TLS or on a loopback or trusted-LAN listener.

Licence: Apache-2.0.
