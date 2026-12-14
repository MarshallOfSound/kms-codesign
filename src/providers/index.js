'use strict';
// KMS providers. A provider is a module with:
//
//   configure({ input, env }) -> config
//       Runs in the action. Reads and validates the provider's inputs and returns a plain JSON
//       object. It may contain short-lived credentials; it is passed to the signing helper over a
//       pipe and never written to disk or to the log.
//
//   async create(config) -> { publicKey(): Promise<KeyObject>, sign(digest: Buffer): Promise<Buffer> }
//       Runs in the signing helper. `publicKey` returns the key's public half, used to confirm it
//       matches the certificate. `sign` returns an RSA PKCS#1 v1.5 signature over a 32-byte SHA-256
//       digest. The provider owns its credentials, including refreshing them.
//
// To support another KMS, add a module here and inputs prefixed with its name to action.yml.

module.exports = {
  gcp: require('./gcp'),
  'local-key': require('./local-key'),
};
