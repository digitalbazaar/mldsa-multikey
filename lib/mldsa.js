/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import * as base64url from 'base64url-universal';
import {ml_dsa44, ml_dsa65, ml_dsa87} from '@noble/post-quantum/ml-dsa.js';
import {ALGORITHM} from './constants.js';

// Maps algorithm name to noble implementation
const ALGORITHM_MAP = new Map([
  [ALGORITHM.MLDSA44, {impl: ml_dsa44}],
  [ALGORITHM.MLDSA65, {impl: ml_dsa65}],
  [ALGORITHM.MLDSA87, {impl: ml_dsa87}]
]);

// Maps key object to a promise for its native `CryptoKey`, or for `null` when
// the native import failed
const NATIVE_KEYS = new WeakMap();

// Generates a new ML-DSA key pair from a random 32-byte seed.
export function generateKey({algorithm} = {}) {
  const {impl} = _getImpl(algorithm);
  const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const {publicKey: pubBytes, secretKey: secBytes} = impl.keygen(seed);
  return {
    publicKey: {
      type: 'public',
      algorithm,
      _keyBytes: pubBytes
    },
    secretKey: {
      type: 'private',
      algorithm,
      _keyBytes: secBytes,
      _seedBytes: seed
    }
  };
}

// Signs data using ML-DSA; uses WebCrypto if it supports ML-DSA.
export async function sign({secretKey, data} = {}) {
  if(!(data instanceof Uint8Array)) {
    throw new TypeError('"data" must be a Uint8Array.');
  }
  _assertKey(secretKey, 'private');
  const {impl} = _getImpl(secretKey.algorithm);
  // copy, as `data` could change while the native key is being imported
  data = new Uint8Array(data);
  const nativeKey = await _getNativeKey(secretKey);
  if(nativeKey) {
    return globalThis.crypto.subtle.sign(nativeKey.algorithm, nativeKey, data);
  }
  const sig = impl.sign(data, secretKey._keyBytes);
  return sig.buffer.slice(sig.byteOffset, sig.byteOffset + sig.byteLength);
}

// Verifies a signature over data using ML-DSA; uses WebCrypto if it supports
// ML-DSA.
export async function verify({publicKey, signature, data} = {}) {
  if(!(data instanceof Uint8Array)) {
    throw new TypeError('"data" must be a Uint8Array.');
  }
  if(!(signature instanceof Uint8Array)) {
    throw new TypeError('"signature" must be a Uint8Array.');
  }
  _assertKey(publicKey, 'public');
  const {impl} = _getImpl(publicKey.algorithm);
  // copy, as these could change while the native key is being imported
  data = new Uint8Array(data);
  signature = new Uint8Array(signature);
  const nativeKey = await _getNativeKey(publicKey);
  if(nativeKey) {
    return globalThis.crypto.subtle.verify(
      nativeKey.algorithm, nativeKey, signature, data);
  }
  try {
    return impl.verify(signature, data, publicKey._keyBytes);
  } catch {
    return false;
  }
}

// Imports raw key bytes as a key object.
export function importKey({format, keyData, algorithm} = {}) {
  const {impl} = _getImpl(algorithm);

  if(format === 'raw-public') {
    if(!(keyData instanceof Uint8Array)) {
      throw new TypeError('"keyData" must be a Uint8Array.');
    }
    return {
      type: 'public',
      algorithm,
      _keyBytes: keyData
    };
  }

  if(format === 'raw-seed') {
    if(!(keyData instanceof Uint8Array)) {
      throw new TypeError('"keyData" must be a Uint8Array.');
    }
    const {secretKey: secBytes} = impl.keygen(keyData);
    return {
      type: 'private',
      algorithm,
      _keyBytes: secBytes,
      _seedBytes: keyData
    };
  }

  if(format === 'jwk') {
    return _importJwk({jwk: keyData, algorithm, impl});
  }

  throw new TypeError(`Unsupported key format "${format}".`);
}

// Exports a key to JWK format.
export function exportKeyAsJwk({key} = {}) {
  const jwk = {
    kty: 'AKP',
    alg: key.algorithm,
    key_ops: key.type === 'public' ? ['verify'] : ['sign'],
    ext: true
  };
  if(key.type === 'public') {
    jwk.pub = base64url.encode(key._keyBytes);
  } else {
    jwk.priv = base64url.encode(key._seedBytes);
  }
  return jwk;
}

function _getImpl(algorithm) {
  const entry = ALGORITHM_MAP.get(algorithm);
  if(!entry) {
    throw new TypeError(`Unsupported algorithm "${algorithm}".`);
  }
  return entry;
}

// Gets the native key for a key object, importing it on first use. Resolves to
// `null` if the import fails, either because WebCrypto does not support ML-DSA
// here or because the key is malformed; the caller must then use the
// JavaScript implementation, so malformed keys behave the same everywhere.
function _getNativeKey(key) {
  let promise = NATIVE_KEYS.get(key);
  if(!promise) {
    promise = _importNativeKey(key).catch(() => null);
    NATIVE_KEYS.set(key, promise);
  }
  return promise;
}

async function _importNativeKey({type, algorithm, _keyBytes, _seedBytes}) {
  const {subtle} = globalThis.crypto;
  return type === 'public' ?
    subtle.importKey('raw-public', _keyBytes, algorithm, false, ['verify']) :
    subtle.importKey('raw-seed', _seedBytes, algorithm, false, ['sign']);
}

function _assertKey(key, expectedType) {
  if(!key || typeof key !== 'object') {
    throw new TypeError('Invalid key.');
  }
  if(key.type !== expectedType) {
    throw new TypeError(`Expected a ${expectedType} key.`);
  }
}

// Imports a JWK-formatted key per webcryptomldsa spec Section 7.4.4.
function _importJwk({jwk, algorithm, impl}) {
  if(jwk.kty !== 'AKP') {
    throw new TypeError(`JWK "kty" must be "AKP", got "${jwk.kty}".`);
  }
  if(jwk.alg && jwk.alg !== algorithm) {
    throw new TypeError(`JWK "alg" must be "${algorithm}", got "${jwk.alg}".`);
  }

  if(jwk.priv !== undefined) {
    const seedBytes = base64url.decode(jwk.priv);
    const {publicKey: derivedPub, secretKey: secBytes} = impl.keygen(seedBytes);
    if(jwk.pub) {
      const suppliedPub = base64url.decode(jwk.pub);
      if(suppliedPub.length !== derivedPub.length ||
        !suppliedPub.every((b, i) => b === derivedPub[i])) {
        throw new TypeError(
          'JWK "pub" does not match public key derived from "priv".');
      }
    }
    return {
      type: 'private',
      algorithm,
      _keyBytes: secBytes,
      _seedBytes: seedBytes
    };
  }

  if(!jwk.pub) {
    throw new TypeError('JWK missing "pub" field.');
  }
  return {
    type: 'public',
    algorithm,
    _keyBytes: base64url.decode(jwk.pub)
  };
}
