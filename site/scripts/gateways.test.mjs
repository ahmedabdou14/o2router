// Unit tests for the pricing math in src/data/gateways.ts. Run with: node --test scripts/
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  BILLING_UNITS,
  CLAIMS,
  DECISIONS,
  EDITIONS,
  EDITION_COLUMNS,
  HOSTED_DEPLOYMENT,
  HOSTED_TERMS,
  MIN_BAR_UNITS,
  PEERS,
  PRESETS,
  RECHECKED,
  TRACK_UNITS,
  VENDORS,
  barUnits,
  computeTco,
  costChart,
  drawnBarUnits,
  o2routerAnnual,
  o2routerTier,
  presetInputs,
} from '../src/data/gateways.ts';

const fee = (result, id) => result.fees.find((f) => f.id === id);
const PRESET_KEYS = Object.keys(PRESETS);
// Every input state either render path can reach: SSR renders the default preset with ops counted,
// and the client recalculates on each preset, ops toggle and credits plan.
const STATES = PRESET_KEYS.flatMap((key) =>
  [true, false].flatMap((includeOps) => ['standard', 'business'].map((openrouter) => ({ ...presetInputs(key, includeOps), openrouter }))),
);

test('only one production node is the $0 tier', () => {
  assert.equal(o2routerTier(1, 1), 'node');
  assert.equal(o2routerAnnual('node', 1), 0);
  assert.equal(o2routerTier(2, 1), 'starter');
  assert.equal(o2routerTier(1, 2), 'starter', 'a second production cluster is always paid');
  assert.equal(o2routerAnnual(o2routerTier(1, 2), 2), 1980);
  assert.equal(o2routerTier(8, 1), 'scale');
  assert.equal(o2routerTier(9, 1), 'enterprise');
  assert.equal(o2routerAnnual('enterprise', 2), 9990 + 4990);
});

test('bars start at zero and leave out anything under the minimum', () => {
  assert.equal(barUnits(0, 100), 0);
  assert.equal(barUnits(5, 0), 0);
  assert.equal(barUnits(100, 100), TRACK_UNITS);
  assert.equal(drawnBarUnits(0, 100), null);
  const tiny = ((MIN_BAR_UNITS - 0.01) / TRACK_UNITS) * 1000;
  assert.equal(drawnBarUnits(tiny, 1000), null, 'under 2 units draws no rect');
  assert.equal(drawnBarUnits((MIN_BAR_UNITS / TRACK_UNITS) * 1000, 1000), MIN_BAR_UNITS);
  assert.equal(drawnBarUnits(3990, 38400), 58.2);
});

test('the cost chart draws only O2 Router, on every preset and ops state', () => {
  for (const key of PRESET_KEYS) {
    const chart = costChart(presetInputs(key));
    assert.deepEqual(chart.bars.map((b) => b.id), ['software', 'ops'], key);
    for (const note of [chart.noteFee, chart.noteOps]) {
      assert.match(note, /^O2 Router /, key);
      assert.doesNotMatch(note, /cheaper|less than|higher|Same|Vercel|Cloudflare|OpenRouter|Requesty/i, key);
    }
  }
  const node = costChart(presetInputs('node'));
  assert.equal(node.bars[0].units, null, 'the $0 single node draws no fee bar');
  assert.equal(node.bars[0].value, '$0');
  assert.ok(node.bars[1].units > 0, 'ops still has a length');
});

test('governed rows never price a hosted gateway or rank anyone against O2 Router', () => {
  for (const state of STATES) {
    const { governed, o2router } = computeTco(state);
    assert.equal(governed[0].id, 'o2router');
    assert.equal(governed[0].annual, o2router.total);
    for (const row of governed.slice(1)) {
      assert.equal(row.annual, null, `${row.id} must not carry a dollar figure beside O2 Router`);
      assert.doesNotMatch(row.label, /\$/, row.id);
    }
    const hosted = governed.find((r) => r.status === 'hosted');
    assert.equal(hosted.label, HOSTED_DEPLOYMENT);
    assert.match(hosted.name, /Vercel/);
    assert.match(hosted.name, /Cloudflare/);
    assert.deepEqual(
      governed.filter((r) => r.status === 'quote').map((r) => r.label),
      Array(governed.filter((r) => r.status === 'quote').length).fill('Quote required'),
    );
  }
});

test('fee arithmetic stays separate, unranked and never shows a free Vercel or Cloudflare row', () => {
  const order = computeTco(presetInputs('node')).fees.map((f) => f.id);
  for (const state of STATES) {
    const { fees } = computeTco(state);
    assert.deepEqual(fees.map((f) => f.id), order, 'fixed order, never sorted by price');
    assert.ok(!fees.some((f) => /o2router/i.test(f.id + f.name)), 'no O2 Router row among hosted fees');
    for (const f of fees.filter((x) => /Vercel|Cloudflare/.test(x.name))) {
      assert.ok(f.annual > 0, `${f.id} drew a $0 figure`);
    }
    for (const f of fees) assert.doesNotMatch(f.label, /^\$0$/, f.id);
  }
});

test('published fee mechanisms keep their raw arithmetic', () => {
  const ha = computeTco(presetInputs('ha'));
  assert.equal(fee(ha, 'vercel-byok-strict').annual, 4800, '2M requests a month at $0.20 per 1,000');
  assert.equal(fee(ha, 'vercel-team-control').annual, 2400, '$0.10 per 1,000 per control');
  assert.equal(fee(ha, 'vercel-regional').annual, 12 * 15000 * 0.05);
  assert.equal(fee(ha, 'cloudflare-unified').annual, 12 * 15000 * 0.05);
  assert.equal(fee(ha, 'requesty').annual, 9000);
  assert.equal(fee(ha, 'openrouter-credits').annual, 9900);
  assert.equal(fee(computeTco({ ...presetInputs('ha'), openrouter: 'business' }), 'openrouter-credits').annual, 14400);
  assert.equal(fee(ha, 'openrouter-byok').label, 'No fee from this mechanism');
  assert.equal(fee(ha, 'truefoundry').annual, 12 * (5 * 25 + 19 * 20));
  assert.equal(fee(ha, 'kong').annual, 12 * (200 + 8 * 100 + 200));
  const big = computeTco(presetInputs('enterprise'));
  assert.equal(fee(big, 'kong').annual, null);
  assert.equal(fee(big, 'kong').label, 'Quote required');
});

test('both render paths read the separated result, not a combined ranking', async () => {
  const { readFile } = await import('node:fs/promises');
  const calc = await readFile(new URL('../src/components/TcoCalculator.astro', import.meta.url), 'utf8');
  const [frontmatter, rest] = calc.split(/^---$/m).slice(1);
  const client = rest.slice(rest.indexOf('<script>'));
  const ssr = rest.slice(0, rest.indexOf('<script>'));
  for (const [name, code] of [['ssr', ssr], ['client', client]]) {
    assert.match(code, /\.governed\.map/, name);
    assert.match(code, /\.fees\.map/, name);
    assert.doesNotMatch(code, /\.rows\b|tcoDelta|tcoNote|cheaper|\.tied/, name);
  }
  assert.match(frontmatter, /computeTco\(/);
  assert.match(client, /computeTco\(state\)/);
  assert.match(ssr, /<details[^>]*id="fee-arithmetic"/, 'hosted fee arithmetic is collapsed by default');
  assert.doesNotMatch(ssr, /<details[^>]*\bopen\b/);
  const bars = await readFile(new URL('../src/scripts/cost-bars.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(bars, /bar-ratio|bar-quote/, 'the client chart has no competitor rows to draw');
});

test('ops assumptions are replaceable and shared services default to nothing', () => {
  const base = computeTco(presetInputs('ha', true));
  assert.equal(base.o2router.ops, 12 * (2 * 70 + 4 * 100));
  assert.equal(base.o2router.total, 7470);
  const custom = computeTco({ ...presetInputs('ha', true), ops: { replicaMonthly: 200, hoursMonthly: 10, hourlyRate: 150, sharedMonthly: 600 } });
  assert.equal(custom.o2router.ops, 12 * (2 * 200 + 10 * 150 + 600));
  assert.equal(computeTco({ ...presetInputs('ha', true), ops: { hourlyRate: -5 } }).o2router.ops, base.o2router.ops, 'a bad value falls back');
});

test('OpenRouter BYOK is free up to the list-price allowance, then 5% of the excess', () => {
  const byok = (spend) => fee(computeTco({ ...presetInputs('ha'), spend }), 'openrouter-byok').annual;
  assert.equal(byok(25000), 0);
  assert.equal(byok(35000), 12 * 10000 * 0.05);
});

test('every vendor row and priced cost row names a source and a check date', () => {
  const dated = /^\d{4}-\d{2}-\d{2}$/;
  for (const v of VENDORS) {
    assert.match(v.source, /^https:\/\//, v.slug);
    assert.match(v.checked, dated, v.slug);
  }
  const result = computeTco(presetInputs('scaleup'));
  for (const r of [...result.fees, ...result.governed.filter((g) => g.status === 'quote' && g.id !== 'sales')]) {
    assert.match(r.source ?? '', /^https:\/\//, r.id);
    assert.match(r.checked ?? '', dated, r.id);
  }
  for (const t of HOSTED_TERMS) assert.match(t.source, /^https:\/\//, t.name);
  for (const u of BILLING_UNITS.filter((b) => !b.o2router)) assert.match(u.source ?? '', /^https:\/\//, u.id);
  for (const slug of ['bifrost-oss', 'bifrost-enterprise', 'litellm-oss', 'litellm-enterprise', 'openrouter', 'cloudflare', 'vercel', 'prisma-airs']) {
    assert.equal(VENDORS.find((v) => v.slug === slug).checked, RECHECKED, slug);
  }
});

test('peer comparisons keep their anchors and say when the peer wins', () => {
  assert.deepEqual(PEERS.map((p) => p.id), ['vs-bifrost', 'vs-litellm', 'vs-openrouter']);
  for (const p of PEERS) {
    assert.ok(p.pickPeer.length > 0 && p.pickO2Router.length > 0, p.id);
    assert.ok(p.sources.length > 0 && p.sources.every((s) => s.url.startsWith('https://')), p.id);
  }
  assert.equal(DECISIONS[0].pick, 'O2 Router', 'the decision table leads with what O2 Router is for');
  assert.ok(DECISIONS.some((d) => /Vercel|Cloudflare/.test(d.pick)), 'hosted gateways keep a row where they fit');
  for (const row of EDITIONS) assert.equal(row.cells.length, EDITION_COLUMNS.length, row.label);
});

test('public claims avoid wording the product cannot back', () => {
  const text = JSON.stringify({ CLAIMS, PEERS, EDITIONS, DECISIONS, BILLING_UNITS, VENDORS, HOSTED_TERMS });
  for (const banned of [/cluster-exact/i, /cheapest/i, /cheaper/i, /never leave/i, /no vendor telemetry/i, /hard (stops?|budgets?)/i, /stop requests at the cap/i, /Core gateway \$0/, /every (model call|configuration write)/i]) {
    assert.doesNotMatch(text, banned);
  }
  assert.doesNotMatch(text, /(May 29|Mar(ch)? 3), 2026/, 'no unsourced acquisition dates');
  assert.match(VENDORS.find((v) => v.slug === 'litellm-oss').strengths, /SSO for up to 5 users/);
  assert.match(VENDORS.find((v) => v.slug === 'prisma-airs').source, /paloaltonetworks\.com\/blog\/2026\/07\//);
  const budgets = CLAIMS.find((c) => /USD budgets/.test(c.claim));
  assert.equal(budgets.verdict, 'partial');
  assert.match(budgets.o2router, /overshoot/);
});
