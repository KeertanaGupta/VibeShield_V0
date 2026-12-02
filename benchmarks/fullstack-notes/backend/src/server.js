const app = require("./app");

const port = Number(process.env.PORT || 4000);
app.listen(port, "0.0.0.0", () => console.log(`notes api listening on ${port}`));
