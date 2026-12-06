// Railway infrastructure for the DPDP Gate demo. Apply with `railway config apply`.
// Variables are unmanaged: secrets live only in Railway (never in this repo).
import { defineRailway, project, service } from "railway/iac";

export default defineRailway(() => {
  const gateway = service("gateway", {
    rootDirectory: "gateway",
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    deploy: {
      healthcheckPath: "/healthz",
      healthcheckTimeout: 30,
      restartPolicyType: "ON_FAILURE",
      restartPolicyMaxRetries: 5,
    },
    // Nearest Railway region to India (no India region yet).
    replicas: { "asia-southeast1-eqsg3a": 1 },
  });

  return project("dpdpgate", {
    variables: { managed: false },
    resources: [gateway],
  });
});
