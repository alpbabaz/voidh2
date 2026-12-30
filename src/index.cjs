'use strict';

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
