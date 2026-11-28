const fs = require("fs");
const path = require("path");

const build = ({
  rootDir = process.cwd(),
  fsModule = fs,
  pathModule = path,
} = {}) => {
  const srcPath = pathModule.join(rootDir, "src", "Code.js");
  const appsscriptPath = pathModule.join(rootDir, "appsscript.json");
  const distDir = pathModule.join(rootDir, "dist");
  const distPath = pathModule.join(distDir, "Code.gs");
  const distManifestPath = pathModule.join(distDir, "appsscript.json");

  fsModule.mkdirSync(distDir, { recursive: true });
  const source = fsModule.readFileSync(srcPath, "utf8");
  const compiled = source
    .replace(/^export\s+/gm, "")
    .replace(/^export\s*\{[^}]*\};?\s*$/gm, "");
  // Keep the vendor code out of source and isolate its globals in a wrapper.
  const library = fsModule.readFileSync(require.resolve("node-forge/dist/forge.min.js"), "utf8");
  const verifier = [
    'function verifyGoogleJwtSignature(token, jwk) {',
    '  const window = {};',
    '  const navigator = { appName: "Netscape", userAgent: "" };',
    library,
    '  const forge = window.forge;',
    '  const bytes = (value) => forge.util.decode64(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "="));',
    '  const integer = (value) => new forge.jsbn.BigInteger(forge.util.bytesToHex(bytes(value)), 16);',
    '  const publicKey = forge.pki.setRsaPublicKey(integer(jwk.n), integer(jwk.e));',
    '  const [header, claims, signature] = token.split(".");',
    '  const digest = forge.md.sha256.create().update(header + "." + claims).digest().getBytes();',
    '  return publicKey.verify(digest, bytes(signature));',
    '}',
    '',
  ].join("\n");
  fsModule.writeFileSync(distPath, compiled);
  fsModule.writeFileSync(pathModule.join(distDir, "GoogleJwt.gs"), verifier);
  fsModule.copyFileSync(appsscriptPath, distManifestPath);
};

const runIfMain = ({ main = require.main, current = module, buildFn = build } = {}) => {
  if (main === current) {
    buildFn();
    return true;
  }
  return false;
};

runIfMain();

module.exports = { build, runIfMain };
