// Runs the hot path Go micro-benchmarks and writes their medians to
// src/data/bench.json, which the marketing pages render. Run from anywhere:
//   node site/scripts/run-bench.mjs
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const siteRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(siteRoot, '..');
const outFile = resolve(siteRoot, 'src/data/bench.json');

const COUNT = 10;
const PACKAGES = ['./edge/...', './plugins/limits/...', './plugins/routing/...', './plugins/pii/...'];
const args = ['test', '-json', '-run=^$', '-bench=.', '-benchmem', `-count=${COUNT}`, ...PACKAGES];

const run = spawnSync('go', args, { cwd: repoRoot, encoding: 'utf8', maxBuffer: 1 << 28 });
if (run.status !== 0) {
  process.stderr.write(run.stdout + run.stderr);
  process.exit(run.status ?? 1);
}

// go test -json can split one benchmark line across several output events, so
// join each package's output in order before parsing lines.
const outputs = new Map();
for (const line of run.stdout.split('\n')) {
  if (!line.startsWith('{')) continue;
  const ev = JSON.parse(line);
  if (ev.Action !== 'output' || !ev.Package) continue;
  outputs.set(ev.Package, (outputs.get(ev.Package) ?? '') + ev.Output);
}

const resultLine = /^(Benchmark\S+?)(?:-\d+)?\s+(\d+)\s+([\d.]+) ns\/op\s+([\d.]+) B\/op\s+([\d.]+) allocs\/op/;
const samples = new Map();
let cpu = '';
for (const [pkg, text] of outputs) {
  for (const raw of text.split('\n')) {
    const l = raw.trim();
    if (l.startsWith('cpu: ')) cpu = l.slice(5).trim();
    const m = resultLine.exec(l);
    if (!m) continue;
    const key = `${pkg} ${m[1]}`;
    if (!samples.has(key)) samples.set(key, { pkg, name: m[1], ns: [], bytes: [], allocs: [] });
    const s = samples.get(key);
    s.ns.push(Number(m[3]));
    s.bytes.push(Number(m[4]));
    s.allocs.push(Number(m[5]));
  }
}

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
};

const cases = [...samples.values()]
  .map((s) => {
    if (s.ns.length !== COUNT) throw new Error(`${s.name}: expected ${COUNT} samples, got ${s.ns.length}`);
    const [bench, ...sub] = s.name.split('/');
    return {
      id: sub.length ? sub.join('/') : bench.replace(/^Benchmark/, ''),
      benchmark: s.name,
      package: s.pkg.replace(/^github\.com\/[^/]+\/[^/]+\//, ''),
      ns_per_op: median(s.ns),
      ns_min: Math.min(...s.ns),
      ns_max: Math.max(...s.ns),
      bytes_per_op: median(s.bytes),
      allocs_per_op: median(s.allocs),
      allocs_min: Math.min(...s.allocs),
      allocs_max: Math.max(...s.allocs),
    };
  })
  .sort((a, b) => a.benchmark.localeCompare(b.benchmark));

const goVersion = spawnSync('go', ['env', 'GOVERSION'], { encoding: 'utf8' }).stdout.trim();
const goos = spawnSync('go', ['env', 'GOOS'], { encoding: 'utf8' }).stdout.trim();
const goarch = spawnSync('go', ['env', 'GOARCH'], { encoding: 'utf8' }).stdout.trim();

const out = {
  cpu,
  go: goVersion,
  os: `${goos}/${goarch}`,
  date: new Date().toISOString().slice(0, 10),
  count: COUNT,
  statistic: 'median',
  command: `go ${args.filter((a) => a !== '-json').join(' ')}`,
  cases,
};
writeFileSync(outFile, JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${cases.length} cases to ${outFile}`);
