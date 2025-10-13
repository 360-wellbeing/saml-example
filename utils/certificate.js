const fs = require("fs");
const path = require("path");

const root = process.cwd();

const fetchPublicKey = () => {
  var publicKeyPath = path.join(root, "certs", "public.crt");
  var publicKey = fs.readFileSync(publicKeyPath);
  return publicKey.toString();
};

const fetchPrivateKey = () => {
  var privateKeyPath = path.join(root, "certs", "key.pem");
  var privateKey = fs.readFileSync(privateKeyPath);
  return privateKey.toString();
};

module.exports = { fetchPublicKey, fetchPrivateKey };
