import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { test } from 'node:test';
import YAML from 'yaml';

const source = new URL('../src/', import.meta.url);
const read = (file) => readFile(new URL(file, source), 'utf8');

test('every stock plugin has a documented, enabled recipe in file and Go form', async () => {
  const schema = JSON.parse(await read('../public/o2router.schema.json'));
  const plugins = Object.keys(schema.properties.plugins.properties).sort();
  const fixtures = await readdir(new URL('examples/plugins/', source));
  assert.deepEqual(fixtures.filter(n => n.endsWith('.yaml')).map(n => n.slice(0, -5)).sort(), plugins);
  for (const name of plugins) {
    const config = YAML.parse(await read(`examples/plugins/${name}.yaml`));
    assert.deepEqual(Object.keys(config.plugins), [name]);
    assert.equal(config.plugins[name].enabled, true);
    assert.ok(fixtures.includes(`${name}.go`), `${name}: missing Go example`);
    const page = await read(`content/docs/docs/plugins/${name}.mdx`);
    assert.ok(page.includes(`id="plugins/${name}"`), `${name}: recipe page does not display its examples`);
  }
});
