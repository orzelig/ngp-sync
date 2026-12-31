// The download page's inline script, run for real against a stubbed fetch and
// a minimal DOM (ADR 0003); and, for every site/*.html, the design-token rules
// (ADR 0004). Node built-ins only: `node --test site/index.test.js`.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const MANIFEST_PATH = '/update/macos-arm64.json';
const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');

function scripts() {
  return [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)];
}

function pageScript() {
  const found = scripts();
  assert.equal(found.length, 1, 'site/index.html has exactly one <script> element');
  assert.equal(found[0][1].trim(), '', 'the <script> element has no attributes (no src)');
  return found[0][2];
}

function fallback() {
  const a = html.match(/<a\b[^>]*\bid="dl"[^>]*>/);
  assert.ok(a, 'the page has an element with id="dl"');
  const href = a[0].match(/\bhref="([^"]*)"/);
  assert.ok(href, 'the dl element has an href');
  const ver = html.match(/<span\b[^>]*\bid="ver"[^>]*>([^<]*)<\/span>/);
  assert.ok(ver, 'the page has a span with id="ver"');
  return { href: href[1], version: ver[1] };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

// Runs the page's script with `fetchImpl` and returns what it left in the DOM.
async function run(fetchImpl) {
  const code = pageScript();
  const fb = fallback();
  const dl = { href: fb.href };
  const ver = { textContent: fb.version };
  const calls = [];
  const rejections = [];
  const onRejection = (reason) => rejections.push(reason);
  process.on('unhandledRejection', onRejection);
  try {
    const context = {
      fetch: (...args) => {
        calls.push(args);
        return fetchImpl(...args);
      },
      document: {
        getElementById: (id) => (id === 'dl' ? dl : id === 'ver' ? ver : null),
      },
    };
    vm.runInNewContext(code, context);
    await settle();
    await settle();
  } finally {
    process.off('unhandledRejection', onRejection);
  }
  assert.deepEqual(rejections, [], 'the script leaves no unhandled rejection');
  return { href: dl.href, version: ver.textContent, calls, fb };
}

const okJson = (body) => () =>
  Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });

const NEW_VERSION = '156.0.8078.79-ngp.30';
const NEW_URL =
  'https://github.com/orzelig/ngp-releases/releases/download/v156.0.8078.79-ngp.30/NGP.dmg';

function assertFallback(r) {
  assert.equal(r.href, r.fb.href);
  assert.equal(r.version, r.fb.version);
}

test('markup: one inline script, and a well-formed fallback link and version', () => {
  pageScript();
  const fb = fallback();
  assert.ok(
    fb.href.startsWith('https://github.com/orzelig/ngp-releases/releases/download/'),
    `fallback href ${fb.href}`,
  );
  assert.match(fb.version, /^\d+\.\d+\.\d+\.\d+-ngp\.\d+$/);
});

test('whole manifest: the link and version are the manifest\'s', async () => {
  const r = await run(
    okJson({ version: NEW_VERSION, url: NEW_URL, sha256: 'ab'.repeat(32), sig: 'c2ln' }),
  );
  assert.equal(r.href, NEW_URL);
  assert.equal(r.version, NEW_VERSION);
  assert.equal(r.calls.length, 1);
  assert.equal(r.calls[0][0], MANIFEST_PATH);
  assert.equal(r.calls[0][1].cache, 'no-store');
});

test('non-OK response keeps the fallback', async () => {
  let read = false;
  const r = await run(() =>
    Promise.resolve({
      ok: false,
      status: 404,
      json: () => {
        read = true;
        return Promise.resolve({ version: NEW_VERSION, url: NEW_URL });
      },
    }),
  );
  assertFallback(r);
  assert.equal(read, false, 'the body of a non-OK response is not used');
});

test('network failure keeps the fallback', async () => {
  assertFallback(await run(() => Promise.reject(new TypeError('network down'))));
});

test('a body that is not JSON keeps the fallback', async () => {
  assertFallback(
    await run(() =>
      Promise.resolve({ ok: true, status: 200, json: () => Promise.reject(new SyntaxError('bad')) }),
    ),
  );
});

for (const [name, body] of [
  ['null', null],
  ['an array', []],
  ['a string', 'manifest'],
]) {
  test(`JSON ${name} keeps the fallback`, async () => {
    assertFallback(await run(okJson(body)));
  });
}

for (const [name, body] of [
  ['url only', { url: NEW_URL }],
  ['version only', { version: NEW_VERSION }],
  ['empty url', { url: '', version: NEW_VERSION }],
  ['empty version', { url: NEW_URL, version: '' }],
  ['non-string version', { url: NEW_URL, version: 30 }],
  ['non-string url', { url: {}, version: NEW_VERSION }],
]) {
  test(`incomplete manifest (${name}) keeps the fallback and applies neither field`, async () => {
    assertFallback(await run(okJson(body)));
  });
}

// ---------------------------------------------------------------------------
// The design tokens (ADR 0004): site/tokens.css is the one source of every
// colour, font size and font family on ngp.one, and every page uses it.

const SITE = __dirname;
const TOKENS = {
  '--ngp-bg': '#000000',
  '--ngp-text': '#FFFFFF',
  '--ngp-text-2': '#C3C9D4',
  '--ngp-text-3': '#A1A1A6',
  '--ngp-text-4': '#8A8A90',
  '--ngp-hairline': 'rgba(255, 255, 255, 0.14)',
  '--ngp-glass-1': 'rgba(16, 16, 18, 0.92)',
  '--ngp-glass-2': 'rgba(22, 22, 24, 0.92)',
  '--ngp-glass-3': 'rgba(34, 34, 38, 0.92)',
  '--ngp-urgent': '#FFB4A0',
  '--ngp-urgent-soft': '#E3BFB4',
  '--ngp-ok': '#7DDB9C',
  '--ngp-accent': '#9CC8FF',
  '--ngp-brand-hi': '#FF8A2A',
  '--ngp-brand-lo': '#EE5A05',
  '--ngp-brand-ring': '#FFFFFF',
  '--ngp-brand-core': '#13B45A',
  '--ngp-size-40': '40px',
  '--ngp-size-28': '28px',
  '--ngp-size-20': '20px',
  '--ngp-size-17': '17px',
  '--ngp-size-15': '15px',
  '--ngp-size-14': '14px',
  '--ngp-size-12': '12px',
  '--ngp-size-11': '11px',
  '--ngp-font': '-apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif',
};

// CSS named colours, less the keywords a page may use.
const NAMED_COLOURS = new Set(
  `aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue
  blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk
  crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki
  darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen
  darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue
  dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite
  gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki
  lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan
  lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen
  lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen
  magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen
  mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream
  mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid
  palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum
  powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown
  seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen
  steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow
  yellowgreen canvas canvastext linktext visitedtext activetext buttonface buttontext
  buttonborder field fieldtext highlight highlighttext mark marktext graytext`.split(/\s+/),
);
const COLOUR_LITERAL = /#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/i;

function hasColour(value) {
  if (COLOUR_LITERAL.test(value)) return true;
  const words = value.replace(/var\([^)]*\)/g, ' ').replace(/url\([^)]*\)/g, ' ').toLowerCase();
  return words.split(/[^a-z-]+/).some((w) => NAMED_COLOURS.has(w));
}

const stripComments = (css) => css.replace(/\/\*[\s\S]*?\*\//g, '');

function readTokens() {
  const css = stripComments(fs.readFileSync(path.join(SITE, 'tokens.css'), 'utf8'));
  const m = css.match(/^\s*:root\s*\{([^{}]*)\}\s*$/);
  assert.ok(m, 'tokens.css is exactly one :root rule and nothing else');
  const decls = {};
  for (const d of m[1].split(';')) {
    if (!d.trim()) continue;
    const i = d.indexOf(':');
    const name = d.slice(0, i).trim();
    assert.ok(name.startsWith('--ngp-'), `tokens.css declares only --ngp-* properties, not ${name}`);
    assert.ok(!(name in decls), `${name} is declared once`);
    decls[name] = d.slice(i + 1).trim();
  }
  return decls;
}

// Every page under site/, by its path from site/: the top-level pages, and
// the pages in folders (the redirect pages, `terms/index.html`). `update/` is
// the manifest puller's and holds no page.
// It walks the folders itself: `readdirSync`'s `recursive` option
// needs Node 18.17, and Node 18.0 would list the top level only.
function htmlUnder(dir, prefix) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix + e.name;
    if (e.isDirectory()) {
      if (rel !== 'update') out.push(...htmlUnder(path.join(dir, e.name), `${rel}/`));
    } else if (e.name.endsWith('.html')) out.push(rel);
  }
  return out;
}

function pages() {
  const names = htmlUnder(SITE, '').sort();
  assert.ok(names.includes('terms/index.html'), 'the page list has the pages in folders');
  assert.ok(names.includes('index.html'), 'the page list is read from site/');
  return names.map((name) => ({ name, src: fs.readFileSync(path.join(SITE, name), 'utf8') }));
}

function styleBlocks(src) {
  return [...src.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)].map((m) => stripComments(m[1]));
}

// Every declaration in a stylesheet, from the innermost rule bodies (so those
// inside @media too).
function declarations(css) {
  const out = [];
  for (const body of css.matchAll(/\{([^{}]*)\}/g)) {
    for (const d of body[1].split(';')) {
      const i = d.indexOf(':');
      if (i < 0) continue;
      out.push({ prop: d.slice(0, i).trim().toLowerCase(), value: d.slice(i + 1).trim() });
    }
  }
  return out;
}

test('tokens.css: one :root rule holding exactly the design3 tokens', () => {
  assert.deepEqual(readTokens(), TOKENS);
});

test('tokens.css: no animation, transition or colour-scheme media query', () => {
  const css = fs.readFileSync(path.join(SITE, 'tokens.css'), 'utf8');
  assert.doesNotMatch(css, /transition|animation|@keyframes|prefers-color-scheme/i);
});

for (const { name, src } of pages()) {
  test(`${name}: links /tokens.css once, before its <style>`, () => {
    const links = [...src.matchAll(/<link\b[^>]*\bhref="\/tokens\.css"[^>]*>/gi)];
    assert.equal(links.length, 1, 'exactly one link to /tokens.css');
    assert.match(links[0][0], /\brel="stylesheet"/);
    const style = src.search(/<style\b/i);
    assert.ok(style < 0 || links[0].index < style, 'the tokens link comes before <style>');
  });

  test(`${name}: uses only tokens that tokens.css defines`, () => {
    const defined = readTokens();
    const used = [...src.matchAll(/var\(\s*(--[\w-]+)/g)].map((m) => m[1]);
    assert.ok(used.length > 0, 'the page uses the tokens');
    for (const v of used) assert.ok(v in defined, `${v} is defined in tokens.css`);
  });

  test(`${name}: hard-codes no colour`, () => {
    for (const css of styleBlocks(src)) {
      for (const { prop, value } of declarations(css)) {
        assert.ok(!hasColour(value), `${prop}: ${value} has a colour literal`);
      }
    }
    for (const m of src.matchAll(/\s(style|fill|stroke|stop-color|color|bgcolor)="([^"]*)"/gi)) {
      assert.ok(!hasColour(m[2]), `${m[1]}="${m[2]}" has a colour literal`);
    }
  });

  test(`${name}: every font size and family is a token`, () => {
    for (const css of styleBlocks(src)) {
      for (const { prop, value } of declarations(css)) {
        assert.notEqual(prop, 'font', 'no font shorthand');
        if (prop === 'font-size' || prop === 'font-family') {
          assert.match(value, /^var\(--ngp-[\w-]+\)$/, `${prop}: ${value}`);
        }
      }
    }
  });

  test(`${name}: always dark, on --ngp-bg, with no animation`, () => {
    assert.doesNotMatch(src, /transition|animation|@keyframes|prefers-color-scheme/i);
    const meta = src.match(/<meta\b[^>]*\bname="theme-color"[^>]*\bcontent="([^"]*)"/i);
    assert.ok(meta, 'the page has a theme-color meta');
    assert.equal(meta[1].toLowerCase(), readTokens()['--ngp-bg'].toLowerCase());
    const css = styleBlocks(src).join('\n');
    assert.match(
      css,
      /(?:^|[\s,}])(?:html|body)\s*\{[^}]*\bbackground(?:-color)?\s*:\s*var\(--ngp-bg\)/,
      'html or body has background: var(--ngp-bg)',
    );
  });
}

// WCAG 2 contrast from the token values, glass layers composited over --ngp-bg.
function rgba(value) {
  let m = value.match(/^#([0-9a-f]{6})$/i);
  if (m) {
    const n = parseInt(m[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1];
  }
  m = value.match(/^rgba\(\s*(\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\s*\)$/);
  assert.ok(m, `colour ${value} parses`);
  return [+m[1], +m[2], +m[3], +m[4]];
}
const over = ([r, g, b, a], [R, G, B]) => [r * a + R * (1 - a), g * a + G * (1 - a), b * a + B * (1 - a), 1];
function luminance([r, g, b]) {
  const lin = (c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test('contrast: every text token is at least 4.5:1 on the background and on each glass layer', () => {
  const t = readTokens();
  const bg = rgba(t['--ngp-bg']);
  const surfaces = {
    '--ngp-bg': bg,
    '--ngp-glass-1': over(rgba(t['--ngp-glass-1']), bg),
    '--ngp-glass-2': over(rgba(t['--ngp-glass-2']), bg),
    '--ngp-glass-3': over(rgba(t['--ngp-glass-3']), bg),
  };
  for (const text of ['--ngp-text', '--ngp-text-2', '--ngp-text-3', '--ngp-text-4', '--ngp-accent']) {
    for (const [surface, colour] of Object.entries(surfaces)) {
      const ratio = contrast(rgba(t[text]), colour);
      assert.ok(ratio >= 4.5, `${text} on ${surface} is ${ratio.toFixed(2)}:1`);
    }
  }
  const onAccent = contrast(bg, rgba(t['--ngp-accent']));
  assert.ok(onAccent >= 4.5, `--ngp-bg on --ngp-accent is ${onAccent.toFixed(2)}:1`);
});

// ---------------------------------------------------------------------------
// The legal pages (ngp-sync#21, ADR 0007): Or-approved text, pinned by its key
// sentences and section order. A wording change updates these tests with it.

const read = (name) => fs.readFileSync(path.join(SITE, name), 'utf8');
const LEGAL = ['privacy.html', 'terms.html', 'terms-previous.html'];

const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'" };
const textOf = (fragment) =>
  fragment.replace(/<[^>]*>/g, ' ').replace(/&(?:amp|lt|gt|quot|#39);/g, (e) => ENTITIES[e])
    .replace(/\s+/g, ' ').trim();

// The visible text of a page's <main>, tags stripped and whitespace collapsed.
function mainText(src) {
  const m = src.match(/<main>([\s\S]*?)<\/main>/);
  assert.ok(m, 'the page has a <main>');
  return textOf(m[1]);
}

// The page's <h2> sections: [{ heading, body }], body being the text up to the
// next <h2> or the end of <main>.
function sections(src) {
  const main = src.match(/<main>([\s\S]*?)<\/main>/)[1];
  return [...main.matchAll(/<h2>([\s\S]*?)<\/h2>([\s\S]*?)(?=<h2>|$)/g)].map((m) => ({
    heading: textOf(m[1]),
    body: textOf(m[2]),
  }));
}

const foldQuotes = (s) => s.replace(/[‘’]/g, "'").replace(/[“”]/g, '"');

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
  'September', 'October', 'November', 'December'];
function parseDate(s) {
  const m = s.match(/^(\w+) (\d{1,2}), (\d{4})$/);
  assert.ok(m, `"${s}" is a Month D, YYYY date`);
  const month = MONTHS.indexOf(m[1]);
  assert.ok(month >= 0, `"${m[1]}" is a month`);
  const time = Date.UTC(+m[3], month, +m[2]);
  const d = new Date(time);
  assert.ok(
    d.getUTCFullYear() === +m[3] && d.getUTCMonth() === month && d.getUTCDate() === +m[2],
    `"${s}" is a real calendar day`,
  );
  return time;
}
function effective(src) {
  const m = src.match(/<p class="date">Effective: ([^<]+)<\/p>/);
  assert.ok(m, 'the page has an Effective date');
  return parseDate(m[1]);
}

// SHA-256 of `git show 7c24d64:site/terms.html`, the Terms before ngp-sync#21.
const PREVIOUS_TERMS_SHA256 = '377b6fedc17e2cf90fd61e2f085fc1b69868b0f867f9b6c3e702c962189833cf';
const PREVIOUS_NOTICE = /<p id="previous-notice">[\s\S]*?<\/p>\n/;

test('legal pages: one shared style block', () => {
  const [first, ...rest] = LEGAL.map((name) => {
    const blocks = [...read(name).matchAll(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi)];
    assert.equal(blocks.length, 1, `${name} has one <style>`);
    return blocks[0][0];
  });
  for (const block of rest) assert.equal(block, first);
});

test('privacy.html: sync is not end-to-end encrypted, and says so once', () => {
  assert.ok(
    mainText(read('privacy.html')).includes(
      'It is encrypted in transit (TLS), but it is not end-to-end encrypted: our server holds the keys and can read it.',
    ),
  );
  let endToEnd = 0;
  for (const { name, src } of pages()) {
    endToEnd += (src.match(/end-to-end/gi) || []).length;
    assert.doesNotMatch(src, /passphrase/i, `${name} mentions no passphrase`);
  }
  assert.equal(endToEnd, 1, '"end-to-end" appears once across site/*.html');
});

test('privacy.html: the approved sections, in order', () => {
  const src = read('privacy.html');
  assert.deepEqual(sections(src).map((s) => s.heading), [
    'What we collect', 'What we don’t collect', 'NGP Browser', 'NGP Phone', 'Outside services',
    'Retention and deletion', 'Security', 'Your choices', 'Children', 'Changes', 'Contact',
  ]);
  const text = mainText(src);
  assert.ok(text.includes('(for example “Pixel 9 · NGP Phone”)'));
  assert.ok(text.includes('sends only its own device info, such as its name, model and app version.'));
});

test('privacy.html: GitHub line, 18+, 14 days’ notice, private-channel contact', () => {
  const src = read('privacy.html');
  const items = [...src.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  assert.ok(items.includes('GitHub: downloads of NGP’s apps.'));
  const text = mainText(src);
  assert.ok(text.includes('NGP is not for anyone under 18'));
  assert.ok(text.includes('at least 14 days before it takes effect'));
  assert.ok(text.includes(
    'Privacy requests: open an issue at github.com/orzelig/ngp-releases asking for a private channel',
  ));
});

test('terms.html: sections 1 to 14, then Contact', () => {
  const headings = sections(read('terms.html')).map((s) => s.heading);
  assert.equal(headings.length, 15);
  headings.slice(0, 14).forEach((h, i) => assert.match(h, new RegExp(`^${i + 1}\\. `)));
  assert.equal(headings[4], '5. NGP Phone and its assistant');
  assert.equal(headings[13], '14. Governing law');
  assert.equal(headings[14], 'Contact');
  const text = mainText(read('terms.html'));
  assert.ok(text.includes('You must be at least 18 to use the Service.'));
  assert.ok(text.includes('governed by the laws of the State of Texas'));
  assert.ok(text.includes('at least 14 days before it takes effect'));
  assert.ok(sections(read('terms.html'))[11].body.includes('Sections 2 and 9–14 survive termination.'));
});

test('terms.html: unchanged sections match the previous Terms word for word', () => {
  const now = sections(read('terms.html'));
  const before = sections(read('terms-previous.html'));
  for (const [n, p] of [[3, 3], [4, 4], [6, 5], [9, 8], [10, 9], [11, 10], [14, 13]]) {
    assert.equal(
      now[n - 1].heading.replace(/^\d+\. /, ''),
      before[p - 1].heading.replace(/^\d+\. /, ''),
      `§${n} has today's §${p} heading`,
    );
    assert.equal(foldQuotes(now[n - 1].body), foldQuotes(before[p - 1].body), `§${n} is today's §${p}`);
  }
});

// The December 16 Terms are in effect, and the DuckDuckGo revision is not
// material (Or, December 29, 2026), so the Terms carry no What changed note.
// The archive stays as it is (ADR 0007).
test('terms.html: no What changed note, and the archive keeps its notice', () => {
  const src = read('terms.html');
  assert.doesNotMatch(src, /what-changed/);
  const notice = read('terms-previous.html').match(PREVIOUS_NOTICE);
  assert.ok(notice, 'terms-previous.html has #previous-notice');
  assert.match(notice[0], /<a href="\/terms\.html">current Terms<\/a>/);
});

test('terms-previous.html: the baseline Terms plus one notice', () => {
  const src = read('terms-previous.html');
  assert.equal((src.match(/id="previous-notice"/g) || []).length, 1);
  const without = src.replace(PREVIOUS_NOTICE, '');
  const sha = require('node:crypto').createHash('sha256').update(without, 'utf8').digest('hex');
  assert.equal(sha, PREVIOUS_TERMS_SHA256);
});

// A revision that is not material takes the merge day, with no What changed
// note (ADR 0009). The archive's notice names December 16, 2026, the day the
// Terms that replaced it took effect; the Terms date is never before it.
test('legal pages: the Terms date is valid, and the archive names December 16, 2026', () => {
  const terms = effective(read('terms.html'));
  assert.ok(terms >= parseDate('December 16, 2026'));
  const m = read('terms-previous.html').match(PREVIOUS_NOTICE)[0].match(/take effect on ([^.]+)\./);
  assert.ok(m, 'the notice names a date');
  assert.equal(parseDate(m[1]), parseDate('December 16, 2026'));
});

test('privacy.html: a valid Effective date no earlier than December 2, 2026, and no What changed note', () => {
  const src = read('privacy.html');
  assert.ok(effective(src) >= parseDate('December 2, 2026'));
  assert.doesNotMatch(src, /what-changed/);
});

// Delete my account (ngp-sync#24, ADR 0008): the approved sentences, word for
// word, in Retention and deletion and in Your choices.
const DELETE_RETENTION = [
  'To delete your account and synced data, use Delete my account on your account page, or contact us (below) and we’ll delete both.',
  'When you delete your account, we delete your account record, your linked devices and sign-ins, and your synced data from our servers at once.',
  'For up to 90 days we keep a deletion marker that holds only a one-way hash of your account ID and the time of deletion, so that old sign-ins can’t upload your data again; then it is removed.',
  'If we keep backups of our servers, deleted data can stay in them until they expire, at most 14 days later.',
];

test('privacy.html: Delete my account in Retention and deletion, in order', () => {
  const retention = sections(read('privacy.html')).find((s) => s.heading === 'Retention and deletion');
  assert.ok(retention, 'the page has Retention and deletion');
  let at = -1;
  for (const sentence of DELETE_RETENTION) {
    const i = retention.body.indexOf(sentence);
    assert.ok(i > at, `"${sentence.slice(0, 50)}…" follows the sentence before it`);
    at = i;
  }
  assert.ok(retention.body.indexOf('Turning off NGP sync') > at, 'the backups sentence comes before Turning off NGP sync');
  assert.ok(!retention.body.includes('To delete your account and synced data, contact us'), 'the old sentence is gone');
});

test('privacy.html: Delete my account in Your choices', () => {
  const src = read('privacy.html');
  const choices = sections(src).find((s) => s.heading === 'Your choices');
  assert.ok(choices.body.includes(
    'You can delete your account and synced data at any time on your account page, or ask us to.',
  ));
  assert.ok(!mainText(src).includes('You can ask us to delete your account and synced data at any time.'));
});

// The phone's own Delete everything row (ngp-sync#26): the whole bullet, word
// for word, so the sentence cannot land elsewhere and the rest cannot drift.
test('privacy.html: the On the phone bullet, word for word', () => {
  const items = [...read('privacy.html').matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  const phone = items.filter((t) => t.startsWith('On the phone.'));
  assert.equal(phone.length, 1, 'one On the phone bullet');
  assert.equal(
    phone[0],
    'On the phone. NGP keeps what it needs on the phone, such as recent notifications and conversations, your memories, and photos you kept (for 14 days). It stays out of Android’s cloud backup. Uninstalling NGP Phone, or clearing its storage in Android’s Settings, deletes everything it keeps. Settings > Delete everything NGP keeps does the same.',
  );
});

// Home in NGP Browser (ngp-sync#50): the whole bullet, word for word, second
// in NGP Browser. The page's ’ stands for the issue's straight apostrophe.
const HOME_BULLET =
  'Home (only if you sign in to Grok). If you sign in to Grok (xAI) in NGP, the browser sends Grok the site and title of every open tab, and what the pages it picks show, every 5 minutes while NGP is open. It goes straight from your Mac to xAI, under xAI’s privacy policy; our servers never receive it. NGP asks before reading banks, health sites and password managers it knows, and never reads private windows. A switch in Settings turns this off.';

// Address bar suggestions: Apple on the Mac, and DuckDuckGo only by choice.
// The whole bullet, word for word, third in NGP Browser.
const SUGGESTIONS_BULLET =
  'Suggestions. As you type in the address bar, NGP can suggest searches. They are made on your Mac with Apple’s on-device model; nothing you type is sent for them. In Settings you can turn suggestions off, or choose DuckDuckGo instead. DuckDuckGo is never used unless you choose it, and that choice is yours. If you choose it, what you type in the address bar goes straight from your Mac to DuckDuckGo at least half a second after you stop typing, before you press Return, under DuckDuckGo’s privacy policy. DuckDuckGo also receives your IP address, your browser and system type, and your preferred languages, like any website you visit. NGP sends no cookies and not the address of the page you have open. Nothing is sent from a private window, when you type a web address, or when the text looks like it may be private. Our servers never receive what you type.';

test('privacy.html: the Suggestions bullet, word for word, and DuckDuckGo in Outside services', () => {
  const src = read('privacy.html');
  const body = src.match(/<h2>NGP Browser<\/h2>([\s\S]*?)<h2>/)[1];
  const items = [...body.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  assert.equal(items[2], SUGGESTIONS_BULLET);
  const outside = src.match(/<h2>Outside services<\/h2>([\s\S]*?)<h2>/)[1];
  const services = [...outside.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  const at = services.indexOf('DuckDuckGo: address bar suggestions in NGP Browser, only if you choose it in Settings.');
  assert.ok(at > 0, 'Outside services lists DuckDuckGo');
  assert.ok(services[at - 1].startsWith('Cursor:'), 'DuckDuckGo follows Cursor');
});

test('terms.html: section 8 names DuckDuckGo and the choice to turn a service on', () => {
  const body = sections(read('terms.html'))[7].body;
  assert.ok(body.includes('Cursor (if you connect Grok Bot), DuckDuckGo (address bar suggestions, if you choose it in Settings), Google ('));
  assert.ok(body.endsWith('we are not responsible for them. Some of these services are off until you turn them on. Turning one on is your choice, and you are responsible for it.'));
});

test('privacy.html: the Home bullet, word for word, right after Search in NGP Browser', () => {
  const src = read('privacy.html');
  const body = src.match(/<h2>NGP Browser<\/h2>([\s\S]*?)<h2>/)[1];
  const raw = [...body.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => m[1]);
  const items = raw.map(textOf);
  assert.equal(items.length, 6, 'NGP Browser has 6 bullets');
  assert.ok(items[0].startsWith('Search.'), 'Search comes first');
  assert.equal(items[1], HOME_BULLET);
  assert.ok(items[2].startsWith('Suggestions.'), 'Suggestions follows Home');
  assert.ok(items[3].startsWith('Extensions.'), 'Extensions follows Suggestions');
  assert.ok(
    raw[1].startsWith('<strong>Home (only if you sign in to Grok).</strong> '),
    'the lead-in is the bold part, like its siblings',
  );
  const all = [...src.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  assert.equal(all.filter((t) => t.startsWith('Home (only if you sign in to Grok).')).length, 1, 'one Home bullet');
});

test('site pages: no email address', () => {
  for (const { name, src } of pages()) {
    // CSS at-rules (@media) are not addresses; everything outside <style> is checked.
    const markup = src.replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, '');
    assert.doesNotMatch(markup, /@|mailto:/i, `${name} has no @ or mailto: outside its CSS`);
  }
  for (const name of ['privacy.html', 'terms.html']) {
    assert.match(read(name), /<a href="https:\/\/github\.com\/orzelig\/ngp-releases\/issues">github\.com\/orzelig\/ngp-releases<\/a>/);
  }
});

// Web sign-ins (ngp-sync#25, ADR 0014): the approved wording, word for word,
// and the cookie sentence unchanged.
const WEB_SIGN_INS =
  'Web sign-ins. For each browser where you sign in to NGP on the web, we keep when you signed in, the day you last used it, and a short browser label (for example “Chrome on macOS”). It doesn’t include your IP address. A sign-in is kept until you log out, remove it on your account page, delete your account, or don’t use it for 400 days.';
const COOKIE_SENTENCE =
  'NGP’s websites use one sign-in cookie to keep you signed in, and logging out removes it. They set no other cookies and run no analytics.';

test('privacy.html: Web sign-ins is the bullet after Devices, word for word', () => {
  const collect = sections(read('privacy.html')).find((s) => s.heading === 'What we collect');
  assert.ok(collect, 'the page has What we collect');
  const src = read('privacy.html');
  const body = src.match(/<h2>What we collect<\/h2>\s*<ul>([\s\S]*?)<\/ul>/)[1];
  const items = [...body.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  const devices = items.findIndex((i) => i.startsWith('Devices.'));
  assert.ok(devices >= 0, 'there is a Devices bullet');
  assert.equal(items[devices + 1], WEB_SIGN_INS);
});

// The web viewer (ngp-sync#31, ADR 0013): the account page's line names the
// four kinds readable on the web, and nothing more. Or approved it on
// 2026-12-07, with the cleared-history bullet right after it (ADR 0013).
const ACCOUNT_PAGE_SENTENCE =
  'Your account page shows what’s synced, lets you read your synced bookmarks, history, open tabs and reading list in any web browser, and lets you remove devices and web sign-ins, sign out everywhere, and log out.';
const CLEARED_HISTORY_SENTENCE =
  'History you clear in NGP stays on our servers for up to 14 days, and can show on your account page until then.';

test('privacy.html: the cleared-history bullet is word for word, right after the account-page bullet', () => {
  const src = read('privacy.html');
  const body = src.match(/<h2>Your choices<\/h2>\s*<ul>([\s\S]*?)<\/ul>/)[1];
  const items = [...body.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  const account = items.indexOf(ACCOUNT_PAGE_SENTENCE);
  assert.ok(account >= 0, 'Your choices has the account-page bullet');
  assert.equal(items[account + 1], CLEARED_HISTORY_SENTENCE);
  assert.ok(mainText(src).includes(CLEARED_HISTORY_SENTENCE), 'the sentence is in <main>');
});

test('privacy.html: Your choices names the web viewer, web sign-ins and Sign out everywhere; the cookie sentence is unchanged', () => {
  const src = read('privacy.html');
  const items = [...src.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1]));
  assert.ok(mainText(src).includes(ACCOUNT_PAGE_SENTENCE), 'the sentence is in <main>');
  assert.ok(items.includes(ACCOUNT_PAGE_SENTENCE));
  assert.ok(!items.includes(
    'Your account page shows what’s synced and lets you remove devices and web sign-ins, sign out everywhere, and log out.',
  ), 'the line before the web viewer is gone');
  assert.ok(!items.includes('Your account page shows what’s synced and lets you remove devices and log out.'));
  assert.ok(items.includes(COOKIE_SENTENCE), 'the cookie sentence is word for word');
});

// The addresses without `.html`. The browser's first-run page links to
// ngp.one/terms and ngp.one/privacy, and shipped versions keep those links.
// Caddy's file_server serves a folder's index.html (and sends /terms to
// /terms/ first), so each address is a folder whose page sends the reader to
// the one copy of the text. It holds none of the legal text itself.
for (const [name, title] of [['terms', 'Terms of Service'], ['privacy', 'Privacy Policy']]) {
  test(`/${name}: a redirect page that sends the reader to /${name}.html`, () => {
    const src = read(`${name}/index.html`);
    assert.ok(fs.statSync(path.join(SITE, `${name}.html`)).isFile(), `site/${name}.html is still there`);
    const refresh = [...src.matchAll(/<meta\b[^>]*\bhttp-equiv="refresh"[^>]*>/gi)];
    assert.equal(refresh.length, 1, 'exactly one refresh meta');
    assert.match(refresh[0][0], new RegExp(`\\bcontent="0; url=/${name}\\.html"`));
    assert.ok(refresh[0].index < src.search(/<\/head>/i), 'the refresh meta is in <head>');
    assert.doesNotMatch(src, /<script\b/i, 'no script');
    const body = src.match(/<body>([\s\S]*?)<\/body>/);
    assert.ok(body, 'the page has a <body>');
    assert.equal(
      body[1].replace(/<!--[\s\S]*?-->/g, '').trim(),
      `<p><a href="/${name}.html">${title}</a></p>`,
      'the body is one link to the page, for a browser that does not follow the refresh',
    );
  });
}

// One cookie, no analytics: no page sets a cookie or loads anything from
// another host, and Caddy sets none.
test('site pages: no cookies, no outside scripts, frames, images or links', () => {
  for (const { name, src } of pages()) {
    assert.doesNotMatch(src, /document\.cookie/i, `${name} touches document.cookie`);
    assert.doesNotMatch(src, /<script\b[^>]*\bsrc\s*=/i, `${name} loads a script`);
    assert.doesNotMatch(src, /<iframe\b/i, `${name} has an iframe`);
    for (const m of src.matchAll(/<(img|link)\b[^>]*>/gi)) {
      const url = m[0].match(/\b(?:src|href)\s*=\s*"([^"]*)"/i);
      if (!url) continue;
      assert.ok(!/^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(url[1]), `${name}: ${m[0]} is on another host`);
    }
  }
  const caddy = fs.readFileSync(path.join(SITE, '..', 'caddy', 'Caddyfile'), 'utf8');
  assert.doesNotMatch(caddy, /cookie/i, 'the Caddyfile names a cookie');
});
