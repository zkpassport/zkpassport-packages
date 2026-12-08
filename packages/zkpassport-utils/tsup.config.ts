import { defineConfig } from "tsup"

const isDev = process.env.DEV_BUILD === "true"

export default defineConfig(
  (["esm", "cjs"] as const).map((format) => ({
    entry: {
      "index": "src/index.ts",
      "barrett-reduction": "src/barrett-reduction.ts",
      "circuit-matcher": "src/circuit-matcher.ts",
      "recursion": "src/recursion.ts",
      "rsa": "src/rsa.ts",
      "utils": "src/utils.ts",
      "binary/index": "src/binary/index.ts",
      "cms/index": "src/cms/index.ts",
      "cms/asn": "src/cms/asn.ts",
      "country/country": "src/country/country.ts",
      "circuits/index": "src/circuits/index.ts",
      "constants/index": "src/constants/index.ts",
      "merkle-tree/index": "src/merkle-tree/index.ts",
      "mock-attestations/index": "src/mock-attestations/index.ts",
      "mock-passports/index": "src/mock-passports/index.ts",
      "passport/index": "src/passport/index.ts",
      "passport-generator/index": "src/passport-generator/index.ts",
      "registry/index": "src/registry/index.ts",
      "sanctions/index": "src/sanctions/index.ts",
      "types/index": "src/types/index.ts",
      "oprf/index": "src/oprf/index.ts",
      "document-coverage/index": "src/document-coverage/index.ts",
      "proof-of-address/index": "src/proof-of-address/index.ts",
    },
    dts: {
      compilerOptions: {
        composite: false,
      },
    },
    clean: true,
    format,
    outDir: `dist/${format}`,
    outExtension: () => ({ js: format === "cjs" ? ".cjs" : ".js" }),
    splitting: false,
    // src/mock-passports imports the package entry by name
    external: ["@zkpassport/utils"],
    sourcemap: true,
    treeshake: !isDev,
    minify: !isDev,
  })),
)
