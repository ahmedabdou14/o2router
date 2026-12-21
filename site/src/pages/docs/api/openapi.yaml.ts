import { readFile } from 'node:fs/promises';
import { openApiSpecPath } from '../../../data/openapi.mjs';

export async function GET() {
  return new Response(await readFile(openApiSpecPath), { headers: { 'Content-Type': 'application/yaml' } });
}
