import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    root: fileURLToPath(new URL(".", import.meta.url)),
    include: ["__tests__/**/*.test.ts"],
    // Each encodes real video.
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
