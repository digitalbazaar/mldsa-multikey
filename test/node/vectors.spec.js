/*!
 * Copyright (c) 2026 Digital Bazaar, Inc.
 */
// Known-answer tests against third-party test vectors. The vector files live
// in `test/vectors/`. This file reads them from disk, so it runs in Node.js
// only (it is outside of the karma `test/*.spec.js` pattern).
import * as base64url from 'base64url-universal';
import * as MldsaMultikey from '../../lib/index.js';
import chai from 'chai';
import {hexToBytes} from '@noble/hashes/utils.js';
import {readFileSync} from 'node:fs';

const {expect} = chai;

// the directory that holds the vector files
const VECTORS_URL = new URL('../vectors/', import.meta.url);

// the supported parameter sets, with the short number used in file names
const PARAMETER_SETS = [
  {algorithm: 'ML-DSA-44', set: '44'},
  {algorithm: 'ML-DSA-65', set: '65'},
  {algorithm: 'ML-DSA-87', set: '87'}
];

// the raw public key length of each parameter set, in bytes
const PUBLIC_KEY_LENGTHS = {
  'ML-DSA-44': 1312,
  'ML-DSA-65': 1952,
  'ML-DSA-87': 2592
};

// the length of the DER header that precedes the raw public key in an ML-DSA
// SubjectPublicKeyInfo structure, in bytes
const SPKI_HEADER_LENGTH = 22;

// reads a vector file (path relative to `test/vectors/`) as bytes
function readBytes(path) {
  return new Uint8Array(readFileSync(new URL(path, VECTORS_URL)));
}

// reads and parses a JSON vector file
function readJson(path) {
  return JSON.parse(readFileSync(new URL(path, VECTORS_URL), 'utf8'));
}

// reads a PEM-encoded SubjectPublicKeyInfo file and returns the raw ML-DSA
// public key it carries
function readSpkiPublicKey({path, algorithm}) {
  const pem = readFileSync(new URL(path, VECTORS_URL), 'utf8');
  const der = new Uint8Array(
    Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64'));
  const keyLength = PUBLIC_KEY_LENGTHS[algorithm];
  if(der.length !== SPKI_HEADER_LENGTH + keyLength) {
    throw new Error(`Unexpected SPKI length ${der.length} in "${path}".`);
  }
  return der.subarray(SPKI_HEADER_LENGTH);
}

// asserts that verifying through the public API gives the expected result; a
// public key that the API refuses to import counts as a failed verification
async function expectVerification({
  algorithm, publicKey, data, signature, expected
}) {
  let keyPair;
  try {
    keyPair = await MldsaMultikey.fromRaw({algorithm, publicKey});
  } catch {
    expect(expected).to.equal(false);
    return;
  }
  const verified = await keyPair.verifier().verify({data, signature});
  expect(verified).to.equal(expected);
}

// asserts that a seed yields the expected public key and that the resulting
// key pair signs and verifies
async function expectKeyGeneration({algorithm, seed, publicKey}) {
  // importing a JWK with both members checks `pub` against the seed
  const jwk = {
    kty: 'AKP',
    alg: algorithm,
    pub: base64url.encode(publicKey),
    priv: base64url.encode(seed)
  };
  const keyPair = await MldsaMultikey.fromJwk({jwk, secretKey: true});
  const exported = await keyPair.export({publicKey: true, raw: true});
  expect(exported.publicKey).to.deep.equal(publicKey);

  // the raw import must derive the same key pair from the seed
  const rawKeyPair = await MldsaMultikey.fromRaw({
    algorithm, secretKey: seed, publicKey
  });
  expect(rawKeyPair.secretKeyMultibase).to.equal(keyPair.secretKeyMultibase);
  expect(rawKeyPair.publicKeyMultibase).to.equal(keyPair.publicKeyMultibase);

  const data = new TextEncoder().encode('known-answer test');
  const signature = await keyPair.signer().sign({data});
  await expectVerification({
    algorithm, publicKey, data, signature, expected: true
  });
}

describe('test vectors', () => {
  // NIST ACVP key generation vectors for FIPS 204
  describe('NIST ACVP ML-DSA-keyGen-FIPS204', () => {
    const {testGroups} = readJson(
      'acvp/ML-DSA-keyGen-FIPS204/internalProjection.json');
    for(const group of testGroups) {
      const algorithm = group.parameterSet;
      describe(algorithm, () => {
        for(const {tcId, seed, pk} of group.tests) {
          it(`tcId ${tcId} derives the public key from the seed`, async () => {
            await expectKeyGeneration({
              algorithm,
              seed: hexToBytes(seed),
              publicKey: hexToBytes(pk)
            });
          });
        }
      });
    }
  });

  // RFC 9881 Appendix C: all example keys derive from the seed 000102...1e1f
  describe('RFC 9881 example keys', () => {
    const seed = Uint8Array.from({length: 32}, (_, index) => index);
    for(const {algorithm, set} of PARAMETER_SETS) {
      it(`${algorithm} derives the example public key`, async () => {
        const publicKey = readSpkiPublicKey({
          path: `rfc9881/mldsa${set}.pub.pem`,
          algorithm
        });
        await expectKeyGeneration({algorithm, seed, publicKey});
      });
    }
  });

  // RFC 9964 Appendix A: example "AKP" JWKs for an all-zero seed
  describe('RFC 9964 example JWKs', () => {
    const examples = readJson('rfc9964/akp-jwk-examples.json');

    it('covers every parameter set', () => {
      expect(examples.map(example => example.alg)).to.deep.equal(
        PARAMETER_SETS.map(({algorithm}) => algorithm));
    });

    for(const example of examples) {
      // the `kid` member is not part of the key material
      const jwk = {...example};
      delete jwk.kid;
      const algorithm = jwk.alg;

      it(`${algorithm} imports and re-exports the JWK`, async () => {
        const seed = base64url.decode(jwk.priv);
        expect(seed).to.deep.equal(new Uint8Array(32));
        await expectKeyGeneration({
          algorithm,
          seed,
          publicKey: base64url.decode(jwk.pub)
        });

        const keyPair = await MldsaMultikey.fromJwk({jwk, secretKey: true});
        const secretJwk = await MldsaMultikey.toJwk({
          keyPair, secretKey: true
        });
        expect(secretJwk).to.include(jwk);
        const publicJwk = await MldsaMultikey.toJwk({keyPair});
        expect(publicJwk.pub).to.equal(jwk.pub);
        expect(publicJwk.priv).to.equal(undefined);
      });

      it(`${algorithm} rejects a JWK whose "pub" does not match "priv"`,
        async () => {
          const publicKey = base64url.decode(jwk.pub);
          publicKey[0] ^= 0x01;
          const mismatched = {...jwk, pub: base64url.encode(publicKey)};
          let err;
          try {
            await MldsaMultikey.fromJwk({jwk: mismatched, secretKey: true});
          } catch(e) {
            err = e;
          }
          expect(err).to.be.an.instanceof(TypeError);
          expect(err.message).to.include('does not match');
        });
    }
  });

  // W3C Quantum-Resistant Cryptosuites test vectors. The key file holds the
  // ML-DSA-44 and ML-DSA-65 key pairs. The signed credentials are verified
  // against the published hash data, so no canonicalization is needed here.
  describe('W3C vc-di-quantum-resistant', () => {
    const directory = 'w3c-vc-di-quantum-resistant';
    const keys = readJson(`${directory}/KeysMLDSA.json`);
    const hashData = readJson(`${directory}/hashing-combined.json`);
    const keySets = [
      {algorithm: 'ML-DSA-44', name: 'mldsa44'},
      {algorithm: 'ML-DSA-65', name: 'mldsa65'}
    ];
    const suites = [
      {algorithm: 'ML-DSA-44', suite: 'mldsa44-jcs-2024'},
      {algorithm: 'ML-DSA-44', suite: 'mldsa44-rdfc-2024'},
      {algorithm: 'ML-DSA-65', suite: 'mldsa65-jcs-2024'},
      {algorithm: 'ML-DSA-65', suite: 'mldsa65-rdfc-2024'}
    ];

    for(const {algorithm, name} of keySets) {
      const {
        publicKeyHex, secretSeedHex, publicKeyMultibase, secretKeyMultibase,
        secretSeedMultibase
      } = keys[name];

      it(`${algorithm} derives the public key from the seed`, async () => {
        await expectKeyGeneration({
          algorithm,
          seed: hexToBytes(secretSeedHex),
          publicKey: hexToBytes(publicKeyHex)
        });
      });

      // this library carries the seed in `secretKeyMultibase`; the vector
      // file names that value `secretSeedMultibase`
      it(`${algorithm} imports and re-exports the Multikey`, async () => {
        const keyPair = await MldsaMultikey.from({
          key: {
            type: 'Multikey',
            publicKeyMultibase,
            secretKeyMultibase: secretSeedMultibase
          }
        });
        expect(keyPair.publicKey.algorithm).to.equal(algorithm);
        expect(keyPair.publicKeyMultibase).to.equal(publicKeyMultibase);
        expect(keyPair.secretKeyMultibase).to.equal(secretSeedMultibase);

        const exported = await keyPair.export({
          publicKey: true, secretKey: true
        });
        expect(exported.publicKeyMultibase).to.equal(publicKeyMultibase);
        expect(exported.secretKeyMultibase).to.equal(secretSeedMultibase);

        const raw = await keyPair.export({publicKey: true, raw: true});
        expect(raw.publicKey).to.deep.equal(hexToBytes(publicKeyHex));
      });

      // the vector file's `secretKeyMultibase` is the expanded secret key
      it(`${algorithm} rejects the expanded secret key`, async () => {
        let err;
        try {
          await MldsaMultikey.from({
            key: {type: 'Multikey', publicKeyMultibase, secretKeyMultibase}
          });
        } catch(e) {
          err = e;
        }
        expect(err).to.be.an.instanceof(TypeError);
        expect(err.message).to.equal('Unsupported secret multikey header.');
      });
    }

    for(const {algorithm, suite} of suites) {
      it(`verifies the ${suite} proof over the published hash data`,
        async () => {
          const {proof: {verificationMethod, proofValue}} =
            readJson(`${directory}/signed-${suite}.json`);
          const publicKeyMultibase =
            verificationMethod.slice('did:key:'.length);
          const keyPair = await MldsaMultikey.from({
            key: {type: 'Multikey', publicKeyMultibase}
          });
          const {publicKey} = await keyPair.export({
            publicKey: true, raw: true
          });
          expect(proofValue[0]).to.equal('u');
          const signature = base64url.decode(proofValue.slice(1));
          const data = hexToBytes(hashData[suite]);
          await expectVerification({
            algorithm, publicKey, data, signature, expected: true
          });

          const tampered = new Uint8Array(data);
          tampered[0] ^= 0x01;
          await expectVerification({
            algorithm, publicKey, data: tampered, signature, expected: false
          });
        });
    }
  });

  // Project Wycheproof verification vectors. This library signs and verifies
  // with an empty context only. A case with a non-empty context is run when
  // the vector marks it valid, and it must then fail here. Invalid cases with
  // a context are skipped.
  describe('Wycheproof mldsa_*_verify_test', () => {
    for(const {algorithm, set} of PARAMETER_SETS) {
      const {testGroups} = readJson(
        `wycheproof/mldsa_${set}_verify_test.json`);
      describe(algorithm, () => {
        for(const group of testGroups) {
          const publicKey = hexToBytes(group.publicKey);
          for(const test of group.tests) {
            const hasContext = !!test.ctx;
            if(hasContext && test.result !== 'valid') {
              continue;
            }
            const expected = test.result === 'valid' && !hasContext;
            const outcome = expected ? 'verifies' : 'is rejected';
            it(`tcId ${test.tcId} ${outcome}: ${test.comment}`, async () => {
              await expectVerification({
                algorithm,
                publicKey,
                data: hexToBytes(test.msg),
                signature: hexToBytes(test.sig),
                expected
              });
            });
          }
        }
      });
    }
  });

  // the pq-sign-vectors corpus, produced with OpenSSL
  describe('pq-sign-vectors (OpenSSL)', () => {
    describe('signed artifacts', () => {
      const artifacts = [
        {
          name: 'cbom',
          input: 'cbom.canonical.json',
          tampered: 'cbom.tampered.json'
        },
        {
          name: 'intoto',
          input: 'intoto.pae.bin',
          tampered: 'intoto.pae.tampered.bin'
        },
        {
          name: 'model',
          input: 'model.canonical.json',
          tampered: 'model.tampered.json'
        }
      ];
      const directory = 'pq-sign-vectors/vectors';
      for(const {algorithm, set} of PARAMETER_SETS) {
        const publicKey = readSpkiPublicKey({
          path: `${directory}/mldsa${set}.pub.pem`,
          algorithm
        });
        const otherSet = set === '44' ? '65' : '44';
        const otherAlgorithm = `ML-DSA-${otherSet}`;
        for(const artifact of artifacts) {
          describe(`${algorithm} ${artifact.name}`, () => {
            const signature = readBytes(
              `${directory}/${artifact.name}.mldsa${set}.sig`);
            const data = readBytes(`${directory}/${artifact.input}`);

            it('verifies the genuine signature', async () => {
              await expectVerification({
                algorithm, publicKey, data, signature, expected: true
              });
            });

            it('rejects the signature over the tampered input', async () => {
              await expectVerification({
                algorithm,
                publicKey,
                data: readBytes(`${directory}/${artifact.tampered}`),
                signature,
                expected: false
              });
            });

            it(`rejects the signature under the ${otherAlgorithm} key`,
              async () => {
                await expectVerification({
                  algorithm: otherAlgorithm,
                  publicKey: readSpkiPublicKey({
                    path: `${directory}/mldsa${otherSet}.pub.pem`,
                    algorithm: otherAlgorithm
                  }),
                  data,
                  signature,
                  expected: false
                });
              });
          });
        }
      }
    });

    describe('ML-DSA-65 reject vectors', () => {
      const algorithm = 'ML-DSA-65';
      const directory = 'pq-sign-vectors/reject-vectors';
      const publicKey = readSpkiPublicKey({
        path: `${directory}/pk.pem`,
        algorithm
      });
      const data = readBytes(`${directory}/message.bin`);

      it('verifies valid.sig', async () => {
        await expectVerification({
          algorithm,
          publicKey,
          data,
          signature: readBytes(`${directory}/valid.sig`),
          expected: true
        });
      });

      const rejects = [
        'reject_flip_ctilde',
        'reject_truncated',
        'reject_extended',
        'reject_hint_over_omega',
        'reject_hint_noncanonical',
        'reject_z_extreme'
      ];
      for(const name of rejects) {
        it(`rejects ${name}.sig`, async () => {
          await expectVerification({
            algorithm,
            publicKey,
            data,
            signature: readBytes(`${directory}/${name}.sig`),
            expected: false
          });
        });
      }
    });

    // Records with an empty context are checked as stated. A signature made
    // with a non-empty context must fail here, since this library verifies
    // with an empty context. The context mismatch records need a context
    // parameter to mean anything, so they are skipped.
    describe('context vectors', () => {
      const records = readJson('pq-sign-vectors/ml-dsa-context/vectors.json');

      for(const record of records) {
        const hasContext = record.context !== '';
        if(hasContext && record.expected !== 'valid') {
          continue;
        }
        const expected = record.expected === 'valid' && !hasContext;
        const outcome = expected ? 'verifies' : 'rejects';
        it(`${record.scheme} ${outcome}: ${record.name}`, async () => {
          await expectVerification({
            algorithm: record.scheme,
            publicKey: hexToBytes(record.public_key),
            data: hexToBytes(record.message),
            signature: hexToBytes(record.signature),
            expected
          });
        });
      }
    });
  });
});
