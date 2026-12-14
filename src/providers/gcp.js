'use strict';
// Google Cloud KMS, authenticated with GitHub's OIDC token through Workload Identity Federation.
// No service account key and no stored secret: the job's identity token is exchanged for a
// short-lived access token, which stays in the helper's memory and is refreshed as needed.

const crypto = require('node:crypto');

const KEY_VERSION = /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+\/cryptoKeyVersions\/\d+$/;
const WIF_PROVIDER = /^projects\/[^/]+\/locations\/global\/workloadIdentityPools\/[^/]+\/providers\/[^/]+$/;
const SUPPORTED_ALGORITHMS = new Set([
  'RSA_SIGN_PKCS1_2048_SHA256',
  'RSA_SIGN_PKCS1_3072_SHA256',
  'RSA_SIGN_PKCS1_4096_SHA256',
]);

function configure({ input, env }) {
  const keyVersion = input('gcp-kms-key-version');
  if (!KEY_VERSION.test(keyVersion)) {
    throw new Error('gcp-kms-key-version must be a full key version resource name (projects/…/cryptoKeyVersions/N).');
  }

  // Local development only: use an access token you already hold instead of GitHub OIDC.
  if (env.KMS_CODESIGN_GCP_ACCESS_TOKEN) {
    return { keyVersion, accessToken: env.KMS_CODESIGN_GCP_ACCESS_TOKEN };
  }

  const workloadIdentityProvider = input('gcp-workload-identity-provider');
  if (!WIF_PROVIDER.test(workloadIdentityProvider)) {
    throw new Error('gcp-workload-identity-provider must be a full provider resource name (projects/…/providers/…).');
  }
  const { ACTIONS_ID_TOKEN_REQUEST_URL: requestUrl, ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken } = env;
  if (!requestUrl || !requestToken) {
    throw new Error('GitHub did not offer an OIDC token. Add "permissions: id-token: write" to the job.');
  }
  return { keyVersion, workloadIdentityProvider, oidc: { requestUrl, requestToken } };
}

async function json(response, what) {
  const text = await response.text();
  if (!response.ok) throw new Error(`${what} failed (HTTP ${response.status}): ${text.slice(0, 500)}`);
  return JSON.parse(text);
}

async function create(config) {
  const audience = `//iam.googleapis.com/${config.workloadIdentityProvider}`;
  let token = config.accessToken ? { value: config.accessToken, expires: Infinity } : null;

  async function accessToken() {
    if (token && token.expires - Date.now() > 5 * 60 * 1000) return token.value;

    const idUrl = new URL(config.oidc.requestUrl);
    idUrl.searchParams.set('audience', audience);
    const id = await json(
      await fetch(idUrl, { headers: { Authorization: `Bearer ${config.oidc.requestToken}` } }),
      'Requesting the GitHub OIDC token');

    const exchanged = await json(await fetch('https://sts.googleapis.com/v1/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        audience,
        grantType: 'urn:ietf:params:oauth:grant-type:token-exchange',
        requestedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
        scope: 'https://www.googleapis.com/auth/cloud-platform',
        subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
        subjectToken: id.value,
      }),
    }), 'Exchanging the OIDC token with Google');

    token = { value: exchanged.access_token, expires: Date.now() + (exchanged.expires_in || 600) * 1000 };
    return token.value;
  }

  const api = `https://cloudkms.googleapis.com/v1/${config.keyVersion}`;
  const authorized = async () => ({ Authorization: `Bearer ${await accessToken()}`, 'Content-Type': 'application/json' });

  return {
    async publicKey() {
      const key = await json(await fetch(`${api}/publicKey`, { headers: await authorized() }), 'Reading the KMS public key');
      if (!SUPPORTED_ALGORITHMS.has(key.algorithm)) {
        throw new Error(`KMS key algorithm ${key.algorithm} is not supported. Use an RSA_SIGN_PKCS1_*_SHA256 key.`);
      }
      return crypto.createPublicKey(key.pem);
    },

    async sign(digest) {
      const result = await json(await fetch(`${api}:asymmetricSign`, {
        method: 'POST',
        headers: await authorized(),
        body: JSON.stringify({ digest: { sha256: digest.toString('base64') } }),
      }), 'Signing with Cloud KMS');
      return Buffer.from(result.signature, 'base64');
    },
  };
}

module.exports = { configure, create };
