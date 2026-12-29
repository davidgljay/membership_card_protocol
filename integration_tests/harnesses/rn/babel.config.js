import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
// The copy @react-native/babel-preset itself uses (a dependency of the
// preset, not of this package).
const flowStripTypes = require.resolve('@babel/plugin-transform-flow-strip-types', {
  paths: [require.resolve('@react-native/babel-preset')],
});

export default {
  presets: [
    [
      'module:@react-native/babel-preset',
      {
        enableBabelRuntime: false,
      },
    ],
  ],
  // The preset runs flow-strip-types over every file, .ts included, and it
  // rejects TypeScript `declare` class fields (wallet-sdk's
  // DeviceTransferError uses them so absent fields stay absent) unless told
  // to allow them. Plugins run before presets, so this instance strips them
  // first.
  plugins: [[flowStripTypes, { allowDeclareFields: true }]],
};
