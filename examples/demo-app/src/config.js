// Fictional demo config — deliberately bad practice for privcheck to catch.
const apiKey = "fake-demo-value-123"; // hardcoded credential (fake)

const httpsAgentOptions = {
  rejectUnauthorized: false, // disables TLS certificate verification
};

module.exports = { apiKey, httpsAgentOptions };
