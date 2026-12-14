'use strict';
// The few pieces of the GitHub Actions toolkit this action needs, written out so that it has no
// dependencies at all: everything that runs is in this repository and can be read in one sitting.

const fs = require('node:fs');
const crypto = require('node:crypto');

function input(name) {
  return (process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] || '').trim();
}

function appendCommandFile(variable, name, value) {
  const file = process.env[variable];
  if (!file) return;
  const delimiter = `kmscodesign_${crypto.randomUUID()}`;
  fs.appendFileSync(file, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
}

const setOutput = (name, value) => appendCommandFile('GITHUB_OUTPUT', name, value);
const saveState = (name, value) => appendCommandFile('GITHUB_STATE', name, value);
const getState = (name) => process.env[`STATE_${name}`] || '';

/** Tells the runner to redact a value from all later log output. */
function mask(value) {
  if (value) process.stdout.write(`::add-mask::${value}\n`);
}

const info = (message) => process.stdout.write(`${message}\n`);

function fail(message) {
  process.stdout.write(`::error::${String(message).replace(/\r?\n/g, '%0A')}\n`);
  process.exitCode = 1;
}

module.exports = { input, setOutput, saveState, getState, mask, info, fail };
