# kms-codesign

Sign macOS software with `codesign` using a private key that never leaves your cloud KMS.

This is a GitHub Action. It makes a signing key held in a key management service appear in the
macOS keychain as an ordinary signing identity, so the tools you already use (`codesign`,
`productsign`, Xcode and so on) work unchanged. The key itself stays in the KMS:
there is no `.p12` to export, no secret to store in GitHub, and nothing on the runner to steal.

```yaml
jobs:
  release:
    runs-on: macos-latest
    environment: release
    permissions:
      contents: read
      id-token: write          # lets the job prove its identity to your cloud
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - id: kms
        uses: OWNER/kms-codesign@<commit-sha>
        with:
          certificate-file: signing/developer-id.cer
          gcp-kms-key-version: ${{ vars.KMS_KEY_VERSION }}
          gcp-workload-identity-provider: ${{ vars.WORKLOAD_IDENTITY_PROVIDER }}

      - run: codesign --force --options runtime --timestamp --sign "${{ steps.kms.outputs.identity }}" MyApp.app
```

## How it works

1. The action builds a small [CryptoTokenKit](https://developer.apple.com/documentation/cryptotokenkit)
   token extension from the source in this repository and registers it with macOS.
2. It starts a **signing helper** in the background. The helper authenticates to your KMS with the
   job's short-lived OIDC identity and keeps those credentials in memory only.
3. It publishes your certificate, plus a *reference* to the remote key, as a keychain identity.
4. When `codesign` signs, macOS hands the token a SHA-256 digest. The token passes it to the helper
   over localhost, the helper asks the KMS to sign it, and the signature travels back.
5. When the job ends, the token, the helper and all working files are removed.

Only digests go to the KMS, never your code.

## Inputs

| Input | Description |
| --- | --- |
| `provider` | Which KMS holds the key. Default `gcp`. |
| `certificate` | The signing certificate as PEM or base64-encoded DER. |
| `certificate-file` | Path to the certificate (PEM or DER). Use this or `certificate`. |
| `gcp-kms-key-version` | `projects/…/locations/…/keyRings/…/cryptoKeys/…/cryptoKeyVersions/N` |
| `gcp-workload-identity-provider` | `projects/…/locations/global/workloadIdentityPools/…/providers/…` |
| `gcp-access-token` | An access token you already hold, instead of `gcp-workload-identity-provider`. |

A certificate is public information and does not need to be a secret. Resource names are
identifiers rather than secrets too, but there is no reason to publish them: repository or
environment **variables** are a good home.

## Outputs

| Output | Description |
| --- | --- |
| `identity` | SHA-1 fingerprint of the certificate. Pass it to `codesign --sign`. |
| `common-name` | The certificate's common name. |

## Requirements

- A macOS runner with a Swift compiler (every GitHub-hosted macOS image has one).
- An **RSA** key whose KMS algorithm is PKCS#1 v1.5 with SHA-256. On Google Cloud that is
  `RSA_SIGN_PKCS1_2048_SHA256` (or the 3072/4096 variants). Apple Developer ID certificates use RSA 2048.
- A certificate issued for that key. Create the certificate signing request from the KMS key, not
  from Keychain Access, so that the private key is born in the KMS and never exists anywhere else.

## Google Cloud setup

Use [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)
so that no service account key exists. Grant the federated principal exactly one role, on exactly
one key:

```hcl
resource "google_kms_crypto_key" "signing" {
  name     = "developer-id-application"
  key_ring = google_kms_key_ring.signing.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "RSA_SIGN_PKCS1_2048_SHA256"
    protection_level = "HSM"
  }
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }

  attribute_mapping = {
    "google.subject"          = "assertion.repository_id + ':' + assertion.environment"
    "attribute.repository_id" = "assertion.repository_id"
  }

  # Trust numeric IDs, not names: a renamed or re-created repository must not inherit access.
  attribute_condition = "assertion.repository_owner_id == \"<OWNER_ID>\" && assertion.repository_id == \"<REPO_ID>\" && assertion.environment == \"release\""
}

resource "google_kms_crypto_key_iam_member" "sign" {
  crypto_key_id = google_kms_crypto_key.signing.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository_id/<REPO_ID>"
}
```

Pair this with a protected GitHub Environment (required reviewers, restricted to release tags) so
that a pull request or an ordinary branch build cannot sign.

## Security model

**What this protects.** The private key cannot be copied, by anyone, at any point. A compromised
runner, a malicious dependency or a leaked log cannot exfiltrate it, because it is never there.
Access can be revoked centrally and instantly, and every signature is recorded in your KMS audit log.

**What it does not protect.** While the job is running after this step, code running on the runner
can ask for signatures, exactly as it could with a certificate imported into the keychain. Treat
the signing job as trusted: keep it small, pin your actions, and run it only from a protected
environment. The helper's log, printed at the end of the job, lists the digest of everything signed.

**Design choices worth knowing about:**

- **No dependencies.** The action is plain JavaScript using Node's standard library, and Swift
  using system frameworks. There is no `node_modules`, no bundler and no prebuilt binary; what runs
  is what you can read here.
- **Built on the runner.** The token extension is compiled from source at run time and signed ad
  hoc, so there is no opaque binary to trust.
- **Credentials stay in one process.** The helper receives its configuration over a pipe. Nothing
  secret is passed in arguments, environment variables or files.
- **The token extension holds no credentials.** It is sandboxed, knows only a localhost port and a
  per-run nonce, and can do one thing: ask the helper to sign a 32-byte digest.
- **The key is checked against the certificate** before the token is published, and every signature
  is verified against the certificate before it is returned.
- **Intermediate certificates** are fetched from the address named in your certificate, verified
  to have issued it, and placed in a temporary keychain that holds nothing else.

Pin this action, and every other action in the signing job, to a full commit SHA. An action that
brokers signing requests deserves the same care as the key itself.

## Adding a KMS provider

Providers live in [`src/providers`](src/providers). A provider is a module with two functions:

```js
// Runs in the action: read and validate inputs, return plain JSON for the helper.
configure({ input, env }) -> config

// Runs in the signing helper: own the credentials and talk to the KMS.
async create(config) -> {
  publicKey(): Promise<KeyObject>,          // must match the certificate
  sign(digest: Buffer): Promise<Buffer>,    // RSA PKCS#1 v1.5 over a 32-byte SHA-256 digest
}
```

Register it in [`src/providers/index.js`](src/providers/index.js) and add its inputs, prefixed with
the provider's name, to [`action.yml`](action.yml). AWS KMS (`RSASSA_PKCS1_V1_5_SHA_256` with
`MessageType: DIGEST`) and Azure Key Vault (`RS256`) both offer the same operation.

## Testing

```bash
./scripts/self-test.sh
```

Runs the whole flow on your Mac with a throwaway key and self-signed certificate, using the
`local-key` provider. That provider exists only for testing; it reads a private key from disk,
which is the very thing this action is for avoiding.

## Limitations

- RSA with SHA-256 only. ECDSA keys are not supported.
- Notarization is a separate step and is not handled here.
- Signatures cost one KMS round trip each. A large app bundle with many nested binaries makes many.
- Tokens are per-user on macOS. This is designed for ephemeral runners; on a self-hosted runner,
  jobs for the same user share the keychain.

## License

[MIT](LICENSE)
