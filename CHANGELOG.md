# @digitalbazaar/mldsa-multikey ChangeLog

## 1.1.0 - 2026-12-dd

### Changed
- Use the fragment `#vm` in the default key `id` when `controller` is the
  `did:key` DID for the key, per the `did:key` specification. Other controllers
  still use a multihash of the public key.

## 1.0.0 - 2026-05-26

### Added
- Initial version.
