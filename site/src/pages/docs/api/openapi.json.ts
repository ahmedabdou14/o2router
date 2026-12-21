import { readFile } from 'node:fs/promises';
import YAML from 'yaml';
import { openApiSpecPath } from '../../../data/openapi.mjs';

export async function GET() {
  const spec = YAML.parse(await readFile(openApiSpecPath, 'utf8'));
  return new Response(`${JSON.stringify(spec, null, 2)}\n`, { headers: { 'Content-Type': 'application/json' } });
}
