// Defanged sample for tests. Never run.
const https = require("https");
https.get("https://example.invalid/stage2", (res) => {
  res.resume();
});
