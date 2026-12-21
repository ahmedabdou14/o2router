// Build-time access to the tested deployment profiles in the repository's profiles/ directory, so
// marketing chambers show real configuration instead of hand-typed snippets.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import YAML from 'yaml';

// Docker builds copy profiles/ in through a named context and point here with O2ROUTER_PROFILES_DIR.
const PROFILES_DIR = process.env.O2ROUTER_PROFILES_DIR ?? resolve(process.cwd(), '../profiles');

// D-03: names of internal components that must never reach a marketing page.
export const D03_TERMS = ['bifrost', 'vllm', 'sglang', 'valkey', 'keycloak', 'lago', 'presidio', 'openobserve', 'fasthttp', 'sqlite'];

const d03Pattern = new RegExp(`(?<![a-z0-9])(?:${D03_TERMS.join('|')})(?![a-z0-9])`, 'i');

// Returns the subtrees at the given dot paths (for example "plugins.pii") of a profile file,
// re-serialized under their parent keys with comments dropped. Throws during the build when a path
// is missing or the slice names an internal component.
export function profileSlice(profile: string, ...dotPaths: string[]): string {
  const file = resolve(PROFILES_DIR, profile);
  const doc: unknown = YAML.parse(readFileSync(file, 'utf8'));
  const out: Record<string, unknown> = {};
  for (const dotPath of dotPaths) {
    const keys = dotPath.split('.');
    let node: unknown = doc;
    let target = out;
    keys.forEach((key, i) => {
      if (node === null || typeof node !== 'object' || !(key in node)) {
        throw new Error(`profileSlice: ${profile} has no ${dotPath}`);
      }
      node = (node as Record<string, unknown>)[key];
      if (i === keys.length - 1) {
        target[key] = node;
      } else {
        target[key] ??= {};
        target = target[key] as Record<string, unknown>;
      }
    });
  }
  const text = YAML.stringify(out, { lineWidth: 0 }).trimEnd();
  const hit = text.match(d03Pattern);
  if (hit) {
    throw new Error(`profileSlice: ${profile} ${dotPaths.join(', ')} contains the internal name "${hit[0]}"`);
  }
  return text;
}
