import { readFile } from 'node:fs/promises';
import YAML from 'yaml';

function text(value, field) {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`Missing ${field}`);
  return value.trim();
}

function cap(value, field) {
  if (value == null) return null;
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`Invalid ${field}`);
  return value;
}

// Only explicitly approved aliases and fields can enter the site build context.
export function publicCatalog(sheet, selection, paths) {
  const install = text(selection.install, 'public install label');
  const release = text(selection.release, 'release');
  if (!Array.isArray(selection.models)) throw new Error('Expected models array');
  const aliases = new Set();
  const models = selection.models.map((row) => {
    const alias = text(row.alias, 'public alias');
    if (aliases.has(alias)) throw new Error(`Duplicate alias: ${alias}`);
    aliases.add(alias);
    const key = text(row.entry, 'datasheet entry');
    if (!Object.hasOwn(sheet, key)) throw new Error(`No datasheet row for ${alias}`);
    const entry = sheet[key];
    if (!Array.isArray(row.paths) || !row.paths.length || row.paths.some((p) => typeof p !== 'string' || !Object.hasOwn(paths, p) || !paths[p].post)) {
      throw new Error(`Expected documented POST paths for ${alias}`);
    }
    if (entry.is_deprecated != null && typeof entry.is_deprecated !== 'boolean') throw new Error(`Invalid deprecation flag for ${alias}`);
    return {
      alias, paths: row.paths, mode: text(entry.mode, 'mode'),
      context: cap(entry.context_length, 'context_length'),
      input: cap(entry.max_input_tokens, 'max_input_tokens'),
      output: cap(entry.max_output_tokens, 'max_output_tokens'),
      features: [
        ['supports_function_calling', 'Tool calls'],
        ['supports_response_schema', 'JSON schema output'],
        ['supports_reasoning', 'Reasoning'],
      ].filter(([flag]) => entry[flag] === true).map(([, label]) => label),
      deprecated: entry.is_deprecated === true,
      lifecycle: text(row.lifecycle, 'public lifecycle'),
    };
  });
  return { install, release, models };
}

if (import.meta.main) {
  const [datasheet, selection] = process.argv.slice(2);
  if (process.argv.length !== 4) throw new Error('Usage: node model-catalog.mjs DATASHEET.json SELECTION.json');
  const readJSON = async (file) => JSON.parse(await readFile(file, 'utf8'));
  const spec = YAML.parse(await readFile(new URL('../../openapi/o2router-public.yaml', import.meta.url), 'utf8'));
  const catalog = publicCatalog(await readJSON(datasheet), await readJSON(selection), spec.paths);
  console.log(JSON.stringify(catalog, null, 2));
}
