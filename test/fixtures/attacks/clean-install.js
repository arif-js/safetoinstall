// A normal install script: reads its own config and prints a message.
const fs = require("fs");
const path = require("path");
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "package.json"), "utf8"));
console.log(`Thanks for installing ${pkg.name}. Platform: ${process.platform}, CI: ${process.env.CI ? "yes" : "no"}`);
