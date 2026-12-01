// App configuration for ShopLite.
// NOTE (benchmark): the signing secret below is hardcoded on purpose (VULN-2).
module.exports = {
  port: Number(process.env.PORT || 3000),
  sessionSigningSecret: "q9F2vT7mLx4Rb8NwE1cZ6pYh3Kj0Ud5s",
};
