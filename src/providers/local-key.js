'use strict';
// A private key in a local file. This exists so the action can be tested end to end without a KMS;
// it defeats the purpose of the action and must not be used for real signing.

const crypto = require('node:crypto');
const fs = require('node:fs');

// DER prefix of a PKCS#1 DigestInfo for SHA-256 (RFC 8017, section 9.2).
const SHA256_DIGEST_INFO = Buffer.from('3031300d060960864801650304020105000420', 'hex');

function configure({ input }) {
  const file = input('local-key-file');
  if (!file) throw new Error('local-key-file is required for the local-key provider.');
  return { privateKeyPem: fs.readFileSync(file, 'utf8') };
}

async function create(config) {
  const key = crypto.createPrivateKey(config.privateKeyPem);
  if (key.asymmetricKeyType !== 'rsa') throw new Error('The local-key provider supports RSA keys only.');
  return {
    async publicKey() {
      return crypto.createPublicKey(key);
    },
    async sign(digest) {
      return crypto.privateEncrypt(
        { key, padding: crypto.constants.RSA_PKCS1_PADDING },
        Buffer.concat([SHA256_DIGEST_INFO, digest]));
    },
  };
}

module.exports = { configure, create, SHA256_DIGEST_INFO };
