'use strict';
// Cleanup: remove the token, unregister the extension, stop the helper and delete working files.
// Every step is best-effort so that one failure does not leave the rest behind.

const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const actions = require('./actions');

const LSREGISTER = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister';

function attempt(what, action) {
  try { action(); } catch (error) { actions.info(`Could not ${what}: ${error.message}`); }
}

const app = actions.getState('app');
const workDir = actions.getState('work_dir');
const helperPid = Number(actions.getState('helper_pid'));
const instanceId = actions.getState('instance_id');

if (app && fs.existsSync(app)) {
  const run = (command, args) => childProcess.execFileSync(command, args, { stdio: 'ignore', timeout: 60_000 });
  // Remove only the token this run installed, so that another job on the same machine keeps its own.
  if (instanceId) attempt('remove the token', () => run(path.join(app, 'Contents', 'MacOS', 'kms-codesign-host'), ['remove', instanceId]));
  attempt('unregister the extension', () => run('/usr/bin/pluginkit', ['-r', path.join(app, 'Contents', 'PlugIns', 'KMSCodesignToken.appex')]));
  attempt('unregister the app', () => run(LSREGISTER, ['-u', app]));
}
const keychain = actions.getState('keychain');
if (keychain) {
  const security = (args) => childProcess.execFileSync('/usr/bin/security', args, { encoding: 'utf8', timeout: 60_000 });
  attempt('take the intermediates keychain off the search list', () => {
    const remaining = security(['list-keychains', '-d', 'user'])
      .split('\n').map((line) => line.trim().replace(/^"|"$/g, '')).filter((entry) => entry && entry !== keychain);
    security(['list-keychains', '-d', 'user', '-s', ...remaining]);
  });
  attempt('delete the intermediates keychain', () => security(['delete-keychain', keychain]));
}
if (helperPid > 0) attempt('stop the signing helper', () => process.kill(helperPid, 'SIGTERM'));
if (workDir && fs.existsSync(workDir)) {
  const log = path.join(workDir, 'helper.log');
  if (fs.existsSync(log)) actions.info(`Signing helper log:\n${fs.readFileSync(log, 'utf8')}`);
  attempt('delete working files', () => fs.rmSync(workDir, { recursive: true, force: true }));
}
