import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const srcRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

export async function resolve(specifier, context, nextResolve) {
  if (specifier.startsWith("@/")) {
    const rel = specifier.slice(2);
    const target = pathToFileURL(path.join(srcRoot, `${rel}.ts`)).href;
    return nextResolve(target, context);
  }
  return nextResolve(specifier, context);
}
