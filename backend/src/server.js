const express = require("express");
const helmet = require("helmet");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet());
app.use(express.json({ limit: "10kb" }));

app.get("/", (req, res) => {
  res.json({
    name: "WEBGUARD",
    tagline: "Know before you click.",
    status: "online",
    version: "1.0.0"
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    status: "healthy",
    service: "webguard-api"
  });
});

app.get("/api/status", (req, res) => {
  res.json({
    platform: "WEBGUARD",
    backend: "operational",
    scanning: "not_configured"
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`WEBGUARD API running on port ${PORT}`);
});
