/**
 * GPSR store check - a free, public read of four things a store selling into the EU
 * has to show. No login, no storage of visitor URLs, no paid bindings.
 *
 * GET /?url=<store or product URL>   returns JSON
 * GET /robots.txt                    returns this worker's own robots.txt
 *
 * Limits, on purpose: in-memory counters per isolate, 5 scans per IP per hour,
 * robots.txt read first and obeyed, one page fetch plus at most one product page
 * fetch, 8s timeout each, no retries, and the scanned URL is never logged or stored.
 *
 * It does not decide whether a store is compliant, and it does not count the German
 * section 18 RStV "Verantwortlich" line as a GPSR EU responsible person.
 */

const UA = 'GPSRStoreCheck/1.0 (+https://dontmisimi.com/free/gpsr-store-check/)';
const TIMEOUT_MS = 8000;
const LIMIT = 5;
const WINDOW_MS = 60 * 60 * 1000;

const hits = new Map();

function limited(ip) {
  const now = Date.now();
  const row = hits.get(ip);
  if (!row || now - row.start > WINDOW_MS) {
    hits.set(ip, { start: now, count: 1 });
    return false;
  }
  if (row.count >= LIMIT) return true;
  row.count += 1;
  return false;
}

async function fetchText(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: ctrl.signal,
      headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml' },
    });
    const type = res.headers.get('content-type') || '';
    if (!res.ok || !type.includes('html')) return { ok: false, status: res.status, text: '' };
    const text = (await res.text()).slice(0, 400000);
    return { ok: true, status: res.status, text };
  } catch (e) {
    return { ok: false, status: 0, text: '', error: String(e && e.message ? e.message : e) };
  } finally {
    clearTimeout(timer);
  }
}

function textOf(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

const EU_COUNTRIES = ['austria','belgium','bulgaria','croatia','cyprus','czech','denmark','estonia','finland','france','germany','greece','hungary','ireland','italy','latvia','lithuania','luxembourg','malta','netherlands','poland','portugal','romania','slovakia','slovenia','spain','sweden','european union','europe'];

const POSTCODE = /\b(\d{4,5}\s?[A-Z]{0,2}|\d{5}-\d{3}|[A-Z]{1,2}\d{1,2}[A-Z]?\s?\d[A-Z]{2})\b/;
const STREET_SUFFIX = '(street|st\\.?|road|rd\\.?|avenue|ave\\.?|lane|ln\\.?|drive|dr\\.?|boulevard|blvd\\.?|weg|strasse|straat|rue|via|calle|gasse|platz|damm|ufer|ring|allee|steig)';
const STREET = new RegExp(
  '(\\b\\d{1,4}[a-zA-Z]?\\s+[A-Z][\\w.\'-]+(\\s+[A-Z][\\w.\'-]+){0,3}\\s+' + STREET_SUFFIX + '\\b)' +
    '|(\\b[A-Z][\\w.\'-]*' + STREET_SUFFIX + '\\s+\\d{1,4}[a-zA-Z]?\\b)',
  'i'
);

function hasAddress(text) {
  return (POSTCODE.test(text) && STREET.test(text)) || /\b(P\.?\s?O\.?\s?Box|Postfach)\b/i.test(text);
}

function hasEuDelivery(text) {
  const t = text.toLowerCase();
  if (!/\b(ship|shipping|deliver|delivery|dispatch)\b/.test(t)) return false;
  if (/\b(do not|don't|does not|not able to|no longer)\s+(ship|deliver)/.test(t)) return false;
  return EU_COUNTRIES.some((c) => t.includes(c));
}

function hasResponsiblePerson(text) {
  return /(eu )?responsible person|verantwortliche person|personne responsable|persona responsable|responsabile/i.test(text);
}

function hasRstv(text) {
  return /(section|par|paragraph)?\s*18\s*(abs\.?\s*\d\s*)?(mstv|rstv)|verantwortlich\s*(gem|i\.\s?s\.\s?d)/i.test(text);
}

function hasSafety(text) {
  return /\b(safety|safety information|safety warnings?|warnings?|ce marking|conformity|gpsr|product safety|age restriction|choking)\b/i.test(text);
}

function firstProductLink(html, base) {
  const links = [...html.matchAll(/<a[^>]+href=["']([^"']+)["'][^>]*>/gi)].map((m) => m[1]);
  const candidate = links.find((href) => /\/products?\//i.test(href));
  if (!candidate) return null;
  try { return new URL(candidate, base).toString(); } catch { return null; }
}

function robotsAllows(robots, path, ua) {
  if (!robots) return true;
  let applies = false;
  let best = null;
  for (const line of robots.split(/\r?\n/).map((l) => l.trim())) {
    const [rawKey, ...rest] = line.split(':');
    if (!rawKey || !rest.length) continue;
    const key = rawKey.trim().toLowerCase();
    const value = rest.join(':').trim();
    if (key === 'user-agent') applies = value === '*' || ua.toLowerCase().includes(value.toLowerCase());
    else if (applies && (key === 'disallow' || key === 'allow') && value !== '' && path.startsWith(value)) {
      if (!best || value.length > best.path.length) best = { allow: key === 'allow', path: value };
    }
  }
  return best ? best.allow : true;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
      'x-content-type-options': 'nosniff',
    },
  });
}

function normalise(input) {
  let raw = (input || '').trim();
  if (!raw) return null;
  if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
  try {
    const u = new URL(raw);
    if (!u.hostname.includes('.')) return null;
    return u;
  } catch { return null; }
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === '/robots.txt') {
      return new Response('User-agent: *\nDisallow: /\n', { headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, OPTIONS', 'access-control-allow-headers': 'content-type' } });
    }

    const target = normalise(url.searchParams.get('url'));
    if (!target) return json({ error: 'Give a store URL, for example ?url=example.com' }, 400);

    const ip = request.headers.get('cf-connecting-ip') || 'unknown';
    if (limited(ip)) return json({ error: 'That is five scans this hour from this connection. Try again later.' }, 429);

    const origin = target.origin;
    const robotsRes = await fetchText(origin + '/robots.txt').catch(() => ({ ok: false, text: '' }));
    const robots = robotsRes.ok ? robotsRes.text : '';
    if (!robotsAllows(robots, target.pathname || '/', UA)) {
      return json({ error: 'That page asks not to be read by automated checks, so this tool will not read it.' }, 403);
    }

    const page = await fetchText(target.toString());
    if (!page.ok) {
      return json({ error: page.status === 0 ? 'That page did not answer in time.' : 'That page did not return readable HTML (' + page.status + ').' }, 502);
    }

    const text = textOf(page.text);
    const result = {
      scanned: target.toString(),
      read_at: new Date().toISOString(),
      public_pages_only: true,
      checks: {
        eu_responsible_person: { found: hasResponsiblePerson(text), what_it_means: 'A named EU responsible person for a manufacturer outside the EU. The German section 18 RStV "Verantwortlich" line is not this.' },
        manufacturer_postal_address: { found: hasAddress(text), what_it_means: 'A postal address a customer could write to, on the page read.' },
        safety_information: { found: hasSafety(text), what_it_means: 'Safety and warning information for the product.' },
        eu_delivery: { found: hasEuDelivery(text), what_it_means: 'A statement that the store delivers to EU countries.' },
      },
      notes: [],
    };

    if (hasRstv(text)) {
      result.notes.push('This page carries a German section 18 RStV/MStV "Verantwortlich" line. That is a press-law statement, not a GPSR EU responsible person, and this tool does not count it as one.');
    }

    const productLink = firstProductLink(page.text, target.toString());
    if (productLink && productLink !== target.toString()) {
      if (!robotsAllows(robots, new URL(productLink).pathname, UA)) {
        result.notes.push('The product page this store links to asks not to be read by automated checks, so safety information was not read there.');
      } else {
        const product = await fetchText(productLink);
        if (product.ok) {
          const ptext = textOf(product.text);
          result.checks.safety_information.found = hasSafety(ptext);
          result.checks.safety_information.read_on = productLink;
          if (hasResponsiblePerson(ptext)) result.checks.eu_responsible_person.found = true;
        } else {
          result.notes.push('A product page was linked but did not answer, so safety information is unread rather than missing.');
        }
      }
    } else {
      result.notes.push('No product page was linked from the page read, so safety information was not checked on a product page.');
    }

    result.found = Object.entries(result.checks).filter(([, v]) => v.found).map(([k]) => k);
    return json(result);
  },
};
