module.exports = {
  apps: [
    {
      name: "spamscanner-service",
      cwd: process.env.EMAIL_APP_DIR || "/var/www/email-security-app",
      script: "scanner_service.js",
      interpreter: "node",
      autorestart: true,
      watch: false,
      merge_logs: true,
    },
  ],
};
