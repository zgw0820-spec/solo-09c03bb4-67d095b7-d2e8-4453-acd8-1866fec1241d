'use strict';

/**
 * Compatibility entry point for the rule-package injection subsystem.
 * The implementation lives in ./inject; this module re-exports it under the
 * `rules` naming used by integrations and tests.
 */
module.exports = require('./inject');
