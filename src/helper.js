'use strict';
// The signing helper. Runs in the background for the rest of the job, holds the KMS credentials in
// memory, and turns "sign this digest" requests from the token extension into KMS calls.
//
// It listens on 127.0.0.1 only, accepts one kind of request (POST /sign with a 32-byte SHA-256
// digest) and requires a nonce generated for this run. Its configuration arrives on stdin so that
// no credential is ever placed in an argument list, an environment variable or a file.

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const providers = require('./providers');
const { SHA256_DIGEST_INFO } = require('./providers/local-key');

const MAX_LIFETIME_MS = 6 * 60 * 60 * 1000;

function log(message) {
  process.stdout.write(`${new Date().toISOString()} ${message}\n`);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function sameBytes(a, b) {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function main() {
  const config = await readStdin();
  const ready = (state) => fs.writeFileSync(config.readyFile, JSON.stringify(state));

  try {
    const certificate = new crypto.X509Certificate(Buffer.from(config.certificateDer, 'base64'));
    const expectedSpki = certificate.publicKey.export({ type: 'spki', format: 'der' });
    const nonce = Buffer.from(config.nonce, 'utf8');

    const provider = await providers[config.provider].create(config.providerConfig);

    // Refuse to start unless the KMS key is the one the certificate was issued for.
    const actualSpki = (await provider.publicKey()).export({ type: 'spki', format: 'der' });
    if (!sameBytes(expectedSpki, actualSpki)) {
      throw new Error('The certificate was not issued for this KMS key: their public keys differ.');
    }

    let count = 0;
    const server = http.createServer((request, response) => {
      const chunks = [];
      let size = 0;
      request.on('data', (chunk) => {
        size += chunk.length;
        if (size > 64) request.destroy(); else chunks.push(chunk);
      });
      request.on('end', async () => {
        const reply = (status, body) => {
          response.writeHead(status, { 'Content-Length': body.length });
          response.end(body);
        };
        const offered = Buffer.from(String(request.headers['x-nonce'] || ''), 'utf8');
        if (!sameBytes(offered, nonce)) return reply(403, Buffer.alloc(0));
        const digest = Buffer.concat(chunks);
        if (request.method !== 'POST' || request.url !== '/sign' || digest.length !== 32) {
          return reply(400, Buffer.alloc(0));
        }
        try {
          const signature = await provider.sign(digest);
          // Check the signature against the certificate before handing it back.
          const recovered = crypto.publicDecrypt(
            { key: certificate.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signature);
          if (!sameBytes(recovered, Buffer.concat([SHA256_DIGEST_INFO, digest]))) {
            throw new Error('the KMS returned a signature that does not verify');
          }
          count += 1;
          log(`signature ${count}: sha256 digest ${digest.toString('hex')}`);
          reply(200, signature);
        } catch (error) {
          log(`signing failed: ${error.message}`);
          reply(502, Buffer.alloc(0));
        }
      });
    });

    server.listen(0, '127.0.0.1', () => {
      log(`ready (provider: ${config.provider})`);
      ready({ port: server.address().port });
    });

    const stop = () => { log(`stopping after ${count} signature(s)`); process.exit(0); };
    process.on('SIGTERM', stop);
    process.on('SIGINT', stop);
    setTimeout(stop, MAX_LIFETIME_MS).unref();
  } catch (error) {
    log(`failed to start: ${error.message}`);
    ready({ error: error.message });
    process.exit(1);
  }
}

main();
