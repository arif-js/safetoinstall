// Defanged sample for tests. Never run. The string decodes to console.log('defanged').
const payload = Buffer.from("Y29uc29sZS5sb2coJ2RlZmFuZ2VkJyk=", "base64").toString("utf8");
eval(payload);
