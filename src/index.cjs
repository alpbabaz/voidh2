'use strict';

// Synchronous CommonJS bridge for Node.js >=18 and Node 22+ `require(esm)`.
// For Node versions without synchronous require(esm), loadAsync() is also provided.
let loaded;
try {
  loaded = require('./index.js');
} catch {
  loaded = null;
}

if (loaded) {
  module.exports = loaded;
} else {
  module.exports = {
    loadAsync: () => import('./index.js')
  };
}
