// App configuration for ShopLite.
// NOTE (benchmark): the signing secret below is hardcoded on purpose (VULN-2).
module.exports = {
  port: Number(process.env.PORT || 3000),
  sessionSigningSecret: "shoplite-signing-secret-9c41f7e2b8d05a63e1f4c2a7",
};
