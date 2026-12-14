'use strict';
// Action entry point: build the token extension, start the signing helper, and publish the
// certificate plus a reference to the remote key as a keychain identity that codesign can use.

const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const actions = require('./actions');
const providers = require('./providers');

const CLASS_ID = 'dev.kmscodesign.host.token';
const LSREGISTER = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister';
const CODE_SIGNING_EKU = '1.3.6.1.5.5.7.3.3';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function run(command, args, options = {}) {
  return childProcess.execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options });
}

function loadCertificate() {
  const inline = actions.input('certificate');
  const file = actions.input('certificate-file');
  if (!inline === !file) throw new Error('Provide exactly one of "certificate" or "certificate-file".');

  let data = file ? fs.readFileSync(file) : Buffer.from(inline, 'utf8');
  // Inline input may be PEM, or DER that has been base64-encoded to survive being a string.
  if (!file && !inline.includes('-----BEGIN')) data = Buffer.from(inline, 'base64');
  const certificate = new crypto.X509Certificate(data);

  const now = Date.now();
  if (now < Date.parse(certificate.validFrom) || now > Date.parse(certificate.validTo)) {
    throw new Error(`The certificate is not valid today (valid ${certificate.validFrom} to ${certificate.validTo}).`);
  }
  if (!(certificate.keyUsage || []).includes(CODE_SIGNING_EKU)) {
    throw new Error('The certificate is not a code signing certificate (extended key usage lacks Code Signing).');
  }
  if (certificate.publicKey.asymmetricKeyType !== 'rsa') {
    throw new Error('Only RSA certificates are supported.');
  }
  return certificate;
}

/**
 * Collects the intermediate certificates between the signing certificate and its root, so that
 * codesign can embed a complete chain. Each one is fetched from the "CA Issuers" address named in
 * the certificate below it, and is accepted only if it really did issue that certificate.
 */
async function loadIntermediates(leaf) {
  const chain = [];
  let current = leaf;
  for (let depth = 0; depth < 4; depth += 1) {
    if (current.checkIssued(current)) break;   // reached a self-signed root; macOS has its own copy
    const url = ((current.infoAccess || '').match(/CA Issuers - URI:(\S+)/) || [])[1];
    if (!url) break;
    if (!/^https?:\/\//i.test(url)) throw new Error(`Refusing to fetch an issuer certificate from ${url}.`);
    // Plain HTTP is normal for these addresses. What comes back is untrusted until the signature
    // check below; the timeout and size limit only stop a bad server from stalling the job.
    const response = await fetch(url, { signal: AbortSignal.timeout(15_000), redirect: 'error' });
    if (!response.ok) throw new Error(`Could not fetch the issuer certificate from ${url} (HTTP ${response.status}).`);
    const body = Buffer.from(await response.arrayBuffer());
    if (body.length > 64 * 1024) throw new Error(`The response from ${url} is too large to be a certificate.`);
    const issuer = new crypto.X509Certificate(body);
    if (!current.checkIssued(issuer) || !current.verify(issuer.publicKey)) {
      throw new Error(`The certificate at ${url} did not issue "${current.subject.replace(/\n/g, ', ')}".`);
    }
    if (issuer.checkIssued(issuer)) break;     // the root itself
    chain.push(issuer);
    current = issuer;
  }
  return chain;
}

/** The user's keychain search list, as paths. */
function keychainSearchList() {
  return run('/usr/bin/security', ['list-keychains', '-d', 'user'])
    .split('\n').map((line) => line.trim().replace(/^"|"$/g, '')).filter(Boolean);
}

/**
 * codesign only builds a chain from certificates it finds in a keychain on the search list, so the
 * intermediates go into a temporary keychain of their own. It holds public certificates and nothing
 * else; the post step takes it off the search list and deletes it.
 */
function installIntermediates(workDir, intermediates) {
  if (intermediates.length === 0) return;
  const keychain = path.join(workDir, 'intermediates.keychain-db');
  run('/usr/bin/security', ['create-keychain', '-p', crypto.randomBytes(24).toString('hex'), keychain]);
  intermediates.forEach((intermediate, index) => {
    const file = path.join(workDir, `intermediate-${index}.der`);
    fs.writeFileSync(file, intermediate.raw);
    run('/usr/bin/security', ['add-certificates', '-k', keychain, file]);
  });
  actions.saveState('keychain', keychain);
  run('/usr/bin/security', ['list-keychains', '-d', 'user', '-s', ...keychainSearchList(), keychain]);
}

async function startHelper(workDir, config) {
  const readyFile = path.join(workDir, 'helper-ready.json');
  const logFile = path.join(workDir, 'helper.log');
  const log = fs.openSync(logFile, 'a');
  const helper = childProcess.spawn(process.execPath, [path.join(__dirname, 'helper.js')], {
    detached: true,
    stdio: ['pipe', log, log],
    env: { PATH: process.env.PATH },   // nothing from the job's environment is inherited
  });
  helper.stdin.end(JSON.stringify({ ...config, readyFile }));
  helper.unref();
  actions.saveState('helper_pid', String(helper.pid));

  for (let waited = 0; waited < 60_000; waited += 250) {
    if (fs.existsSync(readyFile)) {
      const state = JSON.parse(fs.readFileSync(readyFile, 'utf8'));
      fs.rmSync(readyFile);
      if (state.error) throw new Error(state.error);
      return state.port;
    }
    await sleep(250);
  }
  throw new Error(`The signing helper did not start. Log:\n${fs.readFileSync(logFile, 'utf8')}`);
}

async function main() {
  if (process.platform !== 'darwin') throw new Error('kms-codesign only runs on macOS runners.');

  const providerName = actions.input('provider') || 'gcp';
  const provider = Object.hasOwn(providers, providerName) ? providers[providerName] : null;
  if (!provider) throw new Error(`Unknown provider "${providerName}". Available: ${Object.keys(providers).join(', ')}.`);

  const certificate = loadCertificate();
  const intermediates = await loadIntermediates(certificate);
  const identity = certificate.fingerprint.replace(/:/g, '');
  const commonName = (certificate.subject.match(/^CN=(.*)$/m) || [])[1] || '';
  const providerConfig = provider.configure({ input: actions.input, env: process.env });
  actions.mask(actions.input('gcp-access-token'));

  const workDir = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'kms-codesign-'));
  actions.saveState('work_dir', workDir);

  actions.info('Building the token extension from source…');
  const app = run(path.join(__dirname, '..', 'token', 'build.sh'), [workDir]).trim().split('\n').pop();
  const extension = path.join(app, 'Contents', 'PlugIns', 'KMSCodesignToken.appex');
  const host = path.join(app, 'Contents', 'MacOS', 'kms-codesign-host');
  actions.saveState('app', app);

  actions.info(`Starting the signing helper (provider: ${providerName})…`);
  const nonce = crypto.randomBytes(32).toString('hex');
  actions.mask(nonce);
  const port = await startHelper(workDir, {
    provider: providerName,
    providerConfig,
    nonce,
    certificateDer: certificate.raw.toString('base64'),
  });

  actions.info('Registering the token with macOS…');
  const certificateFile = path.join(workDir, 'certificate.der');
  fs.writeFileSync(certificateFile, certificate.raw);
  run(LSREGISTER, ['-f', app]);
  run('/usr/bin/pluginkit', ['-a', extension]);
  installIntermediates(workDir, intermediates);
  actions.saveState('instance_id', identity.toLowerCase());
  run(host, ['install', String(port), identity.toLowerCase(), certificateFile], {
    env: { KMS_CODESIGN_NONCE: nonce },
  });

  // The identity is usable once the system lists the token.
  let listed = false;
  for (let attempt = 0; attempt < 40 && !listed; attempt += 1) {
    listed = run('/usr/bin/security', ['list-smartcards']).includes(`${CLASS_ID}:${identity.toLowerCase()}`);
    if (!listed) await sleep(250);
  }
  if (!listed) throw new Error('macOS did not load the token. The token extension may have been refused.');

  actions.setOutput('identity', identity);
  actions.setOutput('common-name', commonName);
  actions.info(`Ready. Sign with: codesign --sign ${identity} …   (${commonName})`);
}

main().catch((error) => actions.fail(error.message));
