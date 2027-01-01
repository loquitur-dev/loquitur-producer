// Runs the TypeScript reference verifier's library over one bundle and prints {report, exit_code}.
// argv: <dist dir of a loquitur-verify-ts copy> <bundle> <entry|""> <trust registry|""> <trust roots|""> <evaluation time>
import { pathToFileURL } from "node:url";
import { join } from "node:path";

const [, , dist, bundle, entry, registry, roots, evaluationTime] = process.argv;
const api = await import(pathToFileURL(join(dist, "src", "index.js")).href);
const options = {};
if (entry) options.registryEntry = api.readDocumentPath(entry);
if (registry) {
  options.trustRegistry = api.readDocumentPath(registry);
  options.evaluationTime = evaluationTime;
}
if (roots) options.trustRoots = api.readDocumentPath(roots);
const report = api.verifyBundle(bundle, options);
process.stdout.write(JSON.stringify({ report, exit_code: report.exit_code }));
