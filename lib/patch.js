'use strict';

/**
 * Compatibility entry point for surgical Wasm rule-package patching.
 * The implementation lives in ./inject; this module re-exports it.
 */
module.exports = require('./inject');
