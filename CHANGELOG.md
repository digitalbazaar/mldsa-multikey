# @digitalbazaar/mldsa-multikey ChangeLog

## 1.0.1 - 2026-xx-xx

### Changed
- Use WebCrypto to sign and verify when it supports ML-DSA (e.g., Node.js 24.7
  or later). Otherwise, continue to use `@noble/post-quantum`.

## 1.0.0 - 2026-05-26

### Added
- Initial version.
