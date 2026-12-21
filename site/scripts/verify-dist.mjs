import { deepStrictEqual } from 'node:assert';
import { createHash } from 'node:crypto';
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { notices } from './notices.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..');
const distDir = path.join(siteDir, 'dist');
const nginxConfPath = path.join(siteDir, 'nginx.conf');
const defaultSpecPath = path.resolve(siteDir, '../openapi/o2router-public.yaml');
// Docker builds copy dashboard/branding/assets in through a named context.
const brandingDir = process.env.O2ROUTER_BRANDING_DIR
  ? path.resolve(process.env.O2ROUTER_BRANDING_DIR)
  : path.resolve(siteDir, '../dashboard/branding/assets');
const benchPath = path.join(siteDir, 'src/data/bench.json');
const specPath = process.env.OPENAPI_SPEC_PATH
  ? path.resolve(process.env.OPENAPI_SPEC_PATH)
  : defaultSpecPath;

const REQUIRED_OUTPUTS = [
  'index.html',
  'pricing/index.html',
  'compare/index.html',
  'security/index.html',
  'contact/index.html',
  'privacy/index.html',
  'docs/index.html',
  'docs/quickstart/index.html',
  'docs/configuration/index.html',
  'docs/architecture/index.html',
  'docs/guides/using-the-api/index.html',
  'docs/guides/model-catalog/index.html',
  'docs/operations/release-notice/index.html',
  'docs/guides/configure-with-go/index.html',
  'docs/plugins/index.html',
  'docs/guides/streaming/index.html',
  'docs/guides/tools-and-structured-output/index.html',
  'docs/guides/embeddings-and-rerank/index.html',
  'docs/guides/coding-agents/index.html',
  'docs/guides/extend-with-go/index.html',
  'docs/guides/kubernetes/index.html',
  'docs/operations/zero-data-retention/index.html',
  'docs/api/index.html',
  'docs/api/operations/tags/inference/index.html',
  'docs/api/operations/createchatcompletion/index.html',
  // Redirects from the pre-starlight-openapi URLs.
  'docs/api/openai-compatible/index.html',
  'docs/api/anthropic-compatible/index.html',
  'docs/api/audio-and-images/index.html',
  'docs/api/mcp-and-health/index.html',
  'docs/api/schemas/index.html',
  'docs/api/openapi.yaml',
  'docs/api/openapi.json',
  'pagefind/pagefind.js',
];

const FORBIDDEN_MARKETING_TERMS = [
  'bifrost',
  'vllm',
  'sglang',
  'valkey',
  'keycloak',
  'lago',
  'presidio',
  'openobserve',
  'fasthttp',
  'sqlite',
];

const FORBIDDEN_LICENSE_CLAIMS = [
  'open-source',
  'open source',
  'open-core',
  'apache-2.0',
  'apache 2.0',
  'mit license',
  'terms at ga',
  'free software',
  'license-free',
  'licence-free',
  'foss',
  'gpl',
  'agpl',
  'bsl',
  'business source',
];

// License words that must never sit near "O2 Router" on /compare/ once third-party labels are removed.
const O2ROUTER_PROXIMITY_TERMS = [...FORBIDDEN_LICENSE_CLAIMS, 'apache', 'mit', 'bsd', 'mpl', 'permissive', 'copyleft'];
const O2ROUTER_PROXIMITY_CHARS = 80;

// Marketing pages that must load every script from /_astro/ (no inline scripts, no new CSP hashes).
const NO_INLINE_SCRIPT_PAGES = new Set([
  'index.html',
  'pricing/index.html',
  'compare/index.html',
  'security/index.html',
  'contact/index.html',
  'privacy/index.html',
]);

// Words that mark generated filler copy. Matched on whole words in rendered marketing prose.
const BANNED_VOCABULARY = [
  'seamless', 'seamlessly', 'robust', 'cutting-edge', 'leverage', 'leverages', 'leveraging', 'unlock', 'unlocks',
  'empower', 'empowers', 'supercharge', 'blazing', 'lightning-fast', 'game-changer', 'game-changing', 'next-gen',
  'revolutionize', 'revolutionary', 'effortless', 'effortlessly', 'elevate', 'delve', 'journey', 'world-class',
  'best-in-class', 'state-of-the-art', 'unparalleled', 'comprehensive', 'streamline', 'streamlined', 'holistic',
  'synergy', 'magic', 'magical', 'ai-powered', 'on steroids', 'enterprise-grade', "in today's", 'introducing',
  'meet o2 router',
];

const MARKETING_FONT_FAMILIES = new Set(['Archivo Variable', 'Fragment Mono']);
const HEAVY_WEIGHT_RE = /\bfont-weight\s*:\s*(?:bold|bolder|[7-9]00)\b/i;
const HEAVY_FONT_SHORTHAND_RE = /\bfont\s*:\s*[^;}]*?\b(?:bold|bolder|[7-9]00)\b/i;

const PRICING_URLS = [
  'openrouter.ai/pricing',
  'requesty.ai/pricing',
  'truefoundry.com/pricing',
  'konghq.com/pricing',
  'developers.cloudflare.com/ai-gateway/pricing/',
];

const THRESHOLD_FAVICON_PATH = 'M2 2H30V6H6V20H2ZM30 30H2V26H26V12H30ZM14 12H18V20H14Z';

const THIRD_PARTY_LICENSE_ATTR_RE = /\bdata-third-party-license\s*=/gi;
const THIRD_PARTY_LICENSE_ELEMENT_RE =
  /<([a-z][a-z0-9]*)\b[^>]*\bdata-third-party-license\s*=\s*"([^"]*)"[^>]*>([\s\S]*?)<\/\1\s*>/gi;

const EXTERNAL_URL_RE = /^(?:https?:|\/\/)/i;

async function walk(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await walk(full)));
    } else if (entry.isFile()) {
      files.push(full);
    }
  }
  return files;
}

function stripCodeBlocks(html) {
  return html
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, '')
    .replace(/<code\b[^>]*>[\s\S]*?<\/code>/gi, '');
}

// D-38: no placeholder links. lychee checks that every other link and fragment resolves.
function checkPlaceholderLinks(relPath, html, errors) {
  const anchorRe = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  for (const m of stripCodeBlocks(html).matchAll(anchorRe)) {
    const href = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (!href || href === '#' || href.endsWith('/#')) {
      errors.push(`${relPath}: dead placeholder link href="${href}"`);
    }
  }
}

// The policy nginx.conf sends, as directive name to source list.
function parseCsp(nginxConf) {
  const policy = nginxConf.match(/\bset \$csp "([^"]+)"/)?.[1] ?? '';
  return new Map(
    policy
      .split(';')
      .map((directive) => directive.trim().split(/\s+/))
      .filter(([name]) => name)
      .map(([name, ...sources]) => [name, sources]),
  );
}

// style-src-attr and style-src-elem fall back to style-src, then default-src.
function cspSources(csp, directive) {
  const fallbacks = [directive, directive.replace(/-(?:attr|elem)$/, ''), 'default-src'];
  return csp.get(fallbacks.find((name) => csp.has(name))) ?? [];
}

// Browsers drop inline styles the policy does not allow, which strips Expressive Code colors and
// Starlight sidebar indents without any build error.
function checkInlineStylesAllowed(relPath, html, csp, errors) {
  if (/<[a-z][^>]*\sstyle\s*=/i.test(html) && !cspSources(csp, 'style-src-attr').includes("'unsafe-inline'")) {
    errors.push(`${relPath}: style attributes are blocked by the nginx.conf CSP (style-src-attr)`);
  }
  if (/<style\b/i.test(html) && !cspSources(csp, 'style-src-elem').includes("'unsafe-inline'")) {
    errors.push(`${relPath}: <style> elements are blocked by the nginx.conf CSP (style-src-elem)`);
  }
}

function checkHtmlAssets(relPath, html, errors) {
  const cleaned = stripCodeBlocks(html);

  const scriptSrcRe = /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  for (const m of cleaned.matchAll(scriptSrcRe)) {
    const src = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (EXTERNAL_URL_RE.test(src)) {
      errors.push(`${relPath}: forbidden external <script src="${src}">`);
    }
  }

  const linkTagRe = /<link\b[^>]*>/gi;
  for (const m of cleaned.matchAll(linkTagRe)) {
    const tag = m[0];
    const relMatch = tag.match(/\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    const hrefMatch = tag.match(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    const rel = (relMatch?.[1] ?? relMatch?.[2] ?? relMatch?.[3] ?? '').toLowerCase();
    const href = (hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '').trim();
    if (!href || !EXTERNAL_URL_RE.test(href)) continue;
    if (
      /\b(stylesheet|preload|modulepreload|preconnect|dns-prefetch|icon|shortcut|apple-touch-icon|manifest)\b/.test(
        rel,
      )
    ) {
      errors.push(`${relPath}: forbidden external <link rel="${rel}" href="${href}">`);
    }
  }

  const imgSrcRe = /<img\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  for (const m of cleaned.matchAll(imgSrcRe)) {
    const src = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (EXTERNAL_URL_RE.test(src)) {
      errors.push(`${relPath}: forbidden external <img src="${src}">`);
    }
  }

  const styleBlockRe = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;
  for (const m of cleaned.matchAll(styleBlockRe)) {
    checkCssAssets(relPath, m[1], errors);
  }
}

function checkCssAssets(relPath, css, errors) {
  const importRe = /@import\s+(?:url\(\s*)?(?:"([^"]*)"|'([^']*)'|([^)\s;]+))/gi;
  for (const m of css.matchAll(importRe)) {
    const target = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (EXTERNAL_URL_RE.test(target)) {
      errors.push(`${relPath}: forbidden external CSS @import "${target}"`);
    }
  }

  const urlRe = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]+))\s*\)/gi;
  for (const m of css.matchAll(urlRe)) {
    const target = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (EXTERNAL_URL_RE.test(target)) {
      errors.push(`${relPath}: forbidden external CSS url(${target})`);
    }
  }
}

function checkForbiddenTerms(relPath, text, terms, label, errors) {
  for (const term of terms) {
    if (termRegex(term).test(text)) {
      errors.push(`${relPath}: forbidden ${label} "${term}"`);
    }
  }
}

function termRegex(term) {
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, 'gi');
}

// Visible prose only: drops scripts, styles, code, comments and tags but keeps entities so dash
// entities are still caught.
function proseText(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, ' ')
    .replace(/<code\b[^>]*>[\s\S]*?<\/code>/gi, ' ')
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ');
}

function checkProseDashes(relPath, html, errors) {
  const text = proseText(html);
  if (/[\u2014\u2013]|&(?:mdash|ndash);|&#(?:8212|8211|x2014|x2013);/i.test(text)) {
    errors.push(`${relPath}: forbidden em or en dash in prose`);
  }
  const spaced = text.match(/(?:^|\s)--(?:\s|$)/);
  if (spaced) {
    errors.push(`${relPath}: forbidden "--" used as punctuation in prose`);
  }
}

// A JSX line break next to an inline tag or expression renders words joined together ("or/v1",
// "4engineer"). Tag joins are found in markup; number joins in the visible text.
const TAG_JOIN_RE = /[A-Za-z0-9](?:<(?:a|code|b|strong)\b|<\/(?:a|code|b|strong)>[A-Za-z0-9])/g;
const NUMBER_JOIN_RE = /(?<![\w.$/-])\d+(?:,\d{3})*[a-z]{3,}\b/gi;

function checkProseSpacing(relPath, html, errors) {
  const markup = html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|pre|svg|title)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<code\b[^>]*>[\s\S]*?<\/code>/gi, (m) => m.replace(/>[\s\S]*<\//, '>x</'));
  for (const m of markup.matchAll(TAG_JOIN_RE)) {
    errors.push(`${relPath}: missing space around an inline tag near "${markup.slice(Math.max(0, m.index - 24), m.index + 24)}"`);
  }
  for (const m of proseText(html).matchAll(NUMBER_JOIN_RE)) {
    errors.push(`${relPath}: number joined to a word "${m[0]}"`);
  }
}

function checkBannedVocabulary(relPath, html, errors) {
  const text = proseText(html).replace(/&#x27;|&#39;|&apos;|\u2019/g, "'").toLowerCase();
  for (const word of BANNED_VOCABULARY) {
    if (termRegex(word).test(text)) {
      errors.push(`${relPath}: banned filler word "${word}" in prose`);
    }
  }
}

// Marketing CSS: weights stop at 600 and only the two brand families load. @font-face blocks are
// removed before the weight scan because variable fonts declare their full 100 900 range there.
function checkMarketingCss(cssPath, css, errors) {
  for (const m of css.matchAll(/@font-face\s*\{([^}]*)\}/gi)) {
    const family = m[1].match(/font-family\s*:\s*(?:"([^"]+)"|'([^']+)'|([^;]+))/i);
    const name = (family?.[1] ?? family?.[2] ?? family?.[3] ?? '').trim();
    if (!MARKETING_FONT_FAMILIES.has(name)) {
      errors.push(`${cssPath}: marketing @font-face loads "${name}"; only Archivo Variable and Fragment Mono are allowed`);
    }
  }
  const body = css.replace(/@font-face\s*\{[^}]*\}/gi, '');
  const weight = body.match(HEAVY_WEIGHT_RE) ?? body.match(HEAVY_FONT_SHORTHAND_RE);
  if (weight) {
    errors.push(`${cssPath}: marketing CSS uses a font weight above 600 ("${weight[0].trim()}")`);
  }
  if (/--sl-|sl-markdown-content|starlight/i.test(body)) {
    errors.push(`${cssPath}: marketing pages must not load Starlight CSS`);
  }
}

function linkedStylesheets(html) {
  const hrefs = [];
  for (const m of html.matchAll(/<link\b[^>]*>/gi)) {
    if (!/\brel\s*=\s*"?stylesheet/i.test(m[0])) continue;
    const href = m[0].match(/\bhref\s*=\s*"([^"]+)"/i)?.[1];
    if (href && href.startsWith('/')) hrefs.push(href.slice(1));
  }
  return hrefs;
}

async function verifyAssetParity(errors) {
  const pairs = [
    ['public/favicon.svg', 'favicon.svg'],
    ['src/assets/logo-light.svg', 'logo-light.svg'],
    ['src/assets/logo-dark.svg', 'logo-dark.svg'],
  ];
  for (const [siteRel, brandRel] of pairs) {
    let a;
    let b;
    try {
      a = await readFile(path.join(siteDir, siteRel));
      b = await readFile(path.join(brandingDir, brandRel));
    } catch (err) {
      errors.push(`asset parity: ${err.message}`);
      continue;
    }
    if (!a.equals(b)) {
      errors.push(`asset parity: site/${siteRel} differs from dashboard/branding/assets/${brandRel}`);
    }
    if (brandRel === 'favicon.svg' && !a.toString('utf8').includes(THRESHOLD_FAVICON_PATH)) {
      errors.push('asset parity: favicon.svg lacks the Threshold favicon path');
    }
  }
}

async function verifyBench(errors) {
  let bench;
  try {
    bench = JSON.parse(await readFile(benchPath, 'utf8'));
  } catch (err) {
    errors.push(`bench.json: ${err.message}`);
    return;
  }
  for (const key of ['cpu', 'go', 'date', 'count']) {
    if (!bench[key]) errors.push(`bench.json: missing "${key}"`);
  }
  if (!Array.isArray(bench.cases) || !bench.cases.some((c) => c.id === 'large_100kb_multipart_prompt')) {
    errors.push('bench.json: missing the large_100kb_multipart_prompt case');
  }
}

function stripTags(html) {
  return html.replace(/<[^>]*>/g, ' ').replace(/&[a-z#0-9]+;/gi, ' ').replace(/\s+/g, ' ');
}

// D-43: third-party license labels live only in leaf data-third-party-license elements on /compare/.
function checkThirdPartyLicenses(relPath, html, isCompare, errors) {
  const attrCount = (html.match(THIRD_PARTY_LICENSE_ATTR_RE) ?? []).length;
  if (!isCompare) {
    if (attrCount > 0) {
      errors.push(`${relPath}: data-third-party-license is only allowed on compare/index.html`);
    }
    return html;
  }
  let leafCount = 0;
  for (const m of html.matchAll(THIRD_PARTY_LICENSE_ELEMENT_RE)) {
    leafCount += 1;
    const slug = m[2].trim().toLowerCase();
    if (!slug || /^o2\s*router$/.test(slug)) {
      errors.push(`${relPath}: data-third-party-license must name a third party (got "${m[2]}")`);
    }
    if (m[3].includes('<')) {
      errors.push(`${relPath}: data-third-party-license="${m[2]}" element must not contain nested tags`);
    }
  }
  if (leafCount !== attrCount) {
    errors.push(`${relPath}: ${attrCount - leafCount} data-third-party-license element(s) are not closed leaf elements`);
  }
  return html.replace(THIRD_PARTY_LICENSE_ELEMENT_RE, ' ');
}

function checkO2RouterRow(relPath, html, errors) {
  const rows = [...html.matchAll(/<tr\b[^>]*\bdata-o2router-row\b[^>]*>([\s\S]*?)<\/tr>/gi)];
  if (rows.length !== 1) {
    errors.push(`${relPath}: expected exactly one <tr data-o2router-row>, found ${rows.length}`);
    return;
  }
  const row = rows[0][0];
  if (!row.includes('License: Source-available<')) {
    errors.push(`${relPath}: O2 Router row must state "License: Source-available"`);
  }
  if (/data-third-party-license/i.test(row)) {
    errors.push(`${relPath}: O2 Router row must not carry a third-party license label`);
  }
  checkForbiddenTerms(relPath, row, FORBIDDEN_LICENSE_CLAIMS, 'license claim in the O2 Router row', errors);
}

function checkO2RouterProximity(relPath, strippedHtml, errors) {
  const text = stripTags(strippedHtml).toLowerCase();
  const pattern = new RegExp(`(?:${O2ROUTER_PROXIMITY_TERMS.map((t) => termRegex(t).source).join('|')})`, 'i');
  for (const m of text.matchAll(/(?<![a-z0-9])o2\s*router(?![a-z0-9])/g)) {
    const start = Math.max(0, m.index - O2ROUTER_PROXIMITY_CHARS);
    const window = text.slice(start, m.index + m[0].length + O2ROUTER_PROXIMITY_CHARS);
    const hit = window.match(pattern);
    if (hit) {
      errors.push(`${relPath}: license term "${hit[0]}" within ${O2ROUTER_PROXIMITY_CHARS} characters of "O2 Router"`);
    }
  }
}

// D-44: every competitor row on /compare/ links its public source and the date it was checked.
function checkVendorProvenance(relPath, html, errors) {
  const rows = [...html.matchAll(/<tr\b[^>]*\bdata-vendor\b[^>]*>/gi)];
  if (rows.length === 0) {
    errors.push(`${relPath}: no <tr data-vendor> rows found`);
  }
  for (const [tag] of rows) {
    const vendor = tag.match(/\bdata-vendor\s*=\s*"([^"]*)"/i)?.[1] ?? '(unnamed)';
    if (!/\bdata-source\s*=\s*"https:\/\/[^"\s]+"/i.test(tag)) {
      errors.push(`${relPath}: vendor row "${vendor}" lacks data-source="https://..."`);
    }
    if (!/\bdata-checked\s*=\s*"\d{4}-\d{2}-\d{2}"/i.test(tag)) {
      errors.push(`${relPath}: vendor row "${vendor}" lacks data-checked="YYYY-MM-DD"`);
    }
  }
}

// D-15: no style attributes and, on marketing pages, no inline scripts.
function checkCspHygiene(relPath, html, errors) {
  if (/\sstyle\s*=/i.test(stripCodeBlocks(html))) {
    errors.push(`${relPath}: forbidden style="..." attribute`);
  }
  if (NO_INLINE_SCRIPT_PAGES.has(relPath)) {
    for (const m of html.matchAll(/<script\b([^>]*)>/gi)) {
      if (!/\bsrc\s*=/i.test(m[1])) {
        errors.push(`${relPath}: forbidden inline <script>`);
      }
    }
  }
}

function collectInlineScriptHashes(html, seen) {
  const inlineScriptRe = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;
  for (const m of html.matchAll(inlineScriptRe)) {
    const digest = createHash('sha256').update(m[1]).digest('base64');
    seen.add(`'sha256-${digest}'`);
  }
}

async function assertExists(relPath, errors) {
  try {
    await stat(path.join(distDir, relPath));
  } catch {
    errors.push(`missing required build output: ${relPath}`);
  }
}

async function verifyOpenApiParity(errors) {
  let sourceBytes;
  try {
    sourceBytes = await readFile(specPath);
  } catch (err) {
    errors.push(`unable to read canonical OpenAPI spec at ${specPath}: ${err.message}`);
    return null;
  }

  const distYamlPath = path.join(distDir, 'docs/api/openapi.yaml');
  const distJsonPath = path.join(distDir, 'docs/api/openapi.json');

  const distYamlBytes = await readFile(distYamlPath);
  const sourceSha = createHash('sha256').update(sourceBytes).digest('hex');
  const distSha = createHash('sha256').update(distYamlBytes).digest('hex');
  if (sourceSha !== distSha) {
    errors.push(
      `docs/api/openapi.yaml: SHA-256 mismatch with canonical spec (expected ${sourceSha}, got ${distSha})`,
    );
  }

  let parsedYaml;
  try {
    parsedYaml = YAML.parse(sourceBytes.toString('utf8'));
  } catch (err) {
    errors.push(`canonical OpenAPI YAML failed to parse: ${err.message}`);
    return null;
  }

  let parsedJson;
  try {
    const rawJson = await readFile(distJsonPath, 'utf8');
    parsedJson = JSON.parse(rawJson);
  } catch (err) {
    errors.push(`docs/api/openapi.json: failed to parse JSON: ${err.message}`);
    return null;
  }

  try {
    deepStrictEqual(parsedJson, parsedYaml);
  } catch (err) {
    errors.push(`docs/api/openapi.json: does not match canonical YAML spec (${err.message})`);
  }

  return sourceSha;
}

async function main() {
  const errors = [];
  const inlineScriptHashes = new Set();
  const marketingCss = new Set();
  let openApiSha = null;

  for (const required of [...REQUIRED_OUTPUTS, ...Object.keys(notices)]) {
    await assertExists(required, errors);
  }

  if (errors.length === 0) {
    for (const [file, source] of Object.entries(notices)) {
      const expected = await readFile(source);
      if (!expected.length || !expected.equals(await readFile(path.join(distDir, file)))) {
        errors.push(`${file}: empty or altered license text`);
      }
    }
    openApiSha = await verifyOpenApiParity(errors);
    const csp = parseCsp(await readFile(nginxConfPath, 'utf8'));

    const allRelPaths = new Set();
    for (const fullPath of await walk(distDir)) {
      const relPath = path.relative(distDir, fullPath).split(path.sep).join('/');
      allRelPaths.add(relPath);
      if (relPath.endsWith('.html')) {
        const html = await readFile(fullPath, 'utf8');
        checkHtmlAssets(relPath, html, errors);
        checkPlaceholderLinks(relPath, html, errors);
        checkInlineStylesAllowed(relPath, html, csp, errors);
        collectInlineScriptHashes(html, inlineScriptHashes);

        const isDocsRoute = relPath === 'docs.html' || relPath.startsWith('docs/');
        const isApiRoute = relPath === 'docs/api.html' || relPath.startsWith('docs/api/');
        const isCompareRoute = relPath === 'compare/index.html' || relPath === 'compare.html';

        const licenseScanned = stripCodeBlocks(checkThirdPartyLicenses(relPath, html, isCompareRoute, errors));
        checkForbiddenTerms(relPath, isCompareRoute ? licenseScanned : html, FORBIDDEN_LICENSE_CLAIMS, 'unapproved license claim', errors);
        if (isCompareRoute) {
          checkO2RouterRow(relPath, html, errors);
          checkO2RouterProximity(relPath, licenseScanned, errors);
          checkVendorProvenance(relPath, html, errors);
        }

        // Starlight renders 404.html, so it shares the docs exemption for Starlight's own style attributes.
        if (!isDocsRoute && relPath !== '404.html') {
          checkCspHygiene(relPath, html, errors);
        }

        if ((!isDocsRoute && !isCompareRoute) || isApiRoute) {
          checkForbiddenTerms(
            relPath,
            html,
            FORBIDDEN_MARKETING_TERMS,
            'D-03 internal component name',
            errors,
          );
        }
        if (!isDocsRoute || isApiRoute) {
          checkProseDashes(relPath, html, errors);
        }
        if (!isDocsRoute && relPath !== '404.html') {
          checkProseSpacing(relPath, html, errors);
        }
        if (NO_INLINE_SCRIPT_PAGES.has(relPath)) {
          checkBannedVocabulary(relPath, html, errors);
          if (/\sdata-theme\s*=/i.test(html)) {
            errors.push(`${relPath}: marketing pages are light only and must not set data-theme`);
          }
          for (const href of linkedStylesheets(html)) {
            marketingCss.add(href);
          }
        }
        if (relPath === 'index.html' && !html.includes('large_100kb_multipart_prompt')) {
          errors.push('index.html: the benchmark chamber must show large_100kb_multipart_prompt');
        }
        if (relPath === 'index.html') {
          for (const n of [1, 2, 4]) {
            if (!html.includes(`data-topology="${n}"`)) errors.push(`index.html: missing ${n}-node deployment preview`);
          }
          if (html.includes('data-cost-bars') || html.includes('id="home-cost"')) {
            errors.push('index.html: hosted transport fees must not be ranked beside the governed deployment');
          }
        }
        if (relPath === 'pricing/index.html') {
          for (const url of PRICING_URLS) {
            if (!html.includes(url)) errors.push(`${relPath}: missing competitor pricing source ${url}`);
          }
        }

        if (/\b(?:algolia|docsearch)\b/i.test(html)) {
          errors.push(`${relPath}: forbidden Algolia/DocSearch reference`);
        }
        if (/(?:@scalar|scalar-api-reference|cdn\.jsdelivr\.net\/npm\/@scalar)/i.test(html)) {
          errors.push(`${relPath}: forbidden Scalar reference`);
        }
      } else if (relPath.endsWith('.css')) {
        const css = await readFile(fullPath, 'utf8');
        checkCssAssets(relPath, css, errors);
      }
    }

    for (const href of marketingCss) {
      if (!allRelPaths.has(href)) {
        errors.push(`marketing stylesheet ${href} is missing from dist`);
        continue;
      }
      checkMarketingCss(href, await readFile(path.join(distDir, href), 'utf8'), errors);
    }
    await verifyAssetParity(errors);
    await verifyBench(errors);

    const nginxHashes = new Set(cspSources(csp, 'script-src').filter((source) => source.startsWith("'sha256-")));
    for (const hash of inlineScriptHashes) {
      if (!nginxHashes.has(hash)) {
        errors.push(`nginx.conf: missing CSP script-src hash ${hash}`);
      }
    }
    for (const hash of nginxHashes) {
      if (!inlineScriptHashes.has(hash)) {
        errors.push(`nginx.conf: stale unused CSP script-src hash ${hash}`);
      }
    }
  }

  if (errors.length > 0) {
    console.error('verify-dist failed:');
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log(
    `verify-dist passed: all marketing, docs & API pages present, OpenAPI YAML SHA-256 (${openApiSha?.slice(0, 12)}) & JSON parity verified, no placeholder links, zero external assets, zero D-03 leaks, approved license wording, sourced compare rows, zero style attributes or inline marketing scripts, inline styles allowed by the CSP, no prose dashes, filler words or joined words, marketing CSS within weight and font limits, light-only marketing pages, brand asset parity, benchmark data and pricing sources present, Pagefind present, ${inlineScriptHashes.size} CSP script hashes in exact parity.`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
