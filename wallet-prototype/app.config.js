// Lets the UX harness build the prototype under /prototype (EXPO_BASE_URL=/prototype). Normal builds are unchanged.
module.exports = ({ config }) => ({
  ...config,
  experiments: { ...(config.experiments || {}), ...(process.env.EXPO_BASE_URL ? { baseUrl: process.env.EXPO_BASE_URL } : {}) },
});
