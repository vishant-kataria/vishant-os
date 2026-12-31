import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { api } from './database.mjs';
import { readPublicPortfolio } from './portfolio.mjs';

// Only templates are shared between requests. Never reuse a publication or a preview.
const template = path => readFileSync(join(process.cwd(), path), 'utf8');
const desktop = template('index.html');
const portfolio = template('portfolio/index.html');
const defaults = JSON.parse(template('portfolio/defaults.json'));
const explorer = desktop
  .replace(/<title>.*?<\/title>/, '<title>Projects by Vishant — Vishant OS</title>')
  .replace(/<meta name="description"[^>]*>/, '<meta name="description" content="Explore Vishant’s projects, source code and live demos in the Vishant OS project explorer.">')
  .replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>/, '')
  .replace('href="https://vishant.me/"','href="https://vishant.me/projects/"');

function escapeHTML(value) {
  return String(value ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;')
    .replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
}
function state(payload) {
  // JSON is inert, but the HTML parser still recognizes a literal closing script tag.
  return '<script type="application/json" id="page-state">' +
    JSON.stringify(payload).replaceAll('<','\\u003c') + '</script>';
}
function contact(url) {
  return /^(https:\/\/|mailto:)[^\s\\]+$/i.test(url) ? 'href="' + escapeHTML(url) + '"' : 'hidden';
}

export function portfolioHTML(result) {
  // A null result is the editor preview. Its private content stays in sessionStorage.
  const data = result ? result.data ?? defaults : null;
  const intro = data?.intro ?? {};
  const social = data?.social ?? {};
  const lines = [intro.line1, intro.line2].filter(Boolean);
  const tree = intro.image === '/portfolio/tree.svg';
  const image = tree || /^\/api\/portfolio-image\?id=[\da-f-]+$/i.test(intro.image)
    ? escapeHTML(intro.image) : '';
  const fields = {
    name: escapeHTML(intro.name || 'Vishant'),
    greeting: escapeHTML(intro.greeting),
    headline: escapeHTML(intro.title),
    intro: escapeHTML(lines.join('\n')),
    description: escapeHTML([intro.name, ...lines].filter(Boolean).join(' ')),
    email: contact(social.email && 'mailto:' + social.email),
    linkedin: contact(social.linkedin), github: contact(social.github),
    preload: image ? '<link rel="preload" as="image" href="' + image + '">' : '',
    image: image ? 'src="' + image + '"' : (result ? 'hidden' : ''),
    alt: escapeHTML(tree ? 'Reading under a tree with headphones on' : intro.name),
    state: result ? state({...result,data}) : ''
  };
  return portfolio.replace(/\{\{(\w+)\}\}/g, (_, key) => fields[key]);
}

export async function renderPage(req, res, page, {demo, read = api} = {}) {
  res.setHeader('Cache-Control','private, no-store');
  res.setHeader('Content-Type','text/html; charset=utf-8');
  if (!['GET','HEAD'].includes(req.method)) {
    res.setHeader('Allow','GET, HEAD');
    res.statusCode = 405;
    return res.end();
  }
  const send = html => res.end(req.method === 'HEAD' ? undefined : html);
  const preview = req.query?.preview === '1' ||
    new URL(req.url,'https://vishant.me').searchParams.get('preview') === '1';
  const signal = AbortSignal.timeout(6000);
  try {
    if (page === 'portfolio') {
      if (preview) res.setHeader('X-Robots-Tag','noindex');
      const result = preview ? null : await readPublicPortfolio(req.headers.host, demo, !!demo, signal);
      return send(portfolioHTML(result));
    }
    if (page !== 'home' && page !== 'projects') {
      res.statusCode = 404;
      return res.end();
    }
    const isProjects = page === 'projects';
    const [apps,studio,projects] = await Promise.all([
      read('/api/apps',{},signal), read('/api/studio',{},signal),
      isProjects ? read('/api/projects',{},signal) : undefined
    ]);
    const html = isProjects ? explorer : desktop;
    const position = studio.settings.position;
    return send(html
      .replace('data-position="bottom"', 'data-position="' + escapeHTML(position) + '"')
      .replace('<!--desktop-state-->', () => state({apps,studio,projects})));
  } catch {
    // Never substitute the sample biography for a failed database request.
    res.statusCode = 503;
    res.setHeader('Retry-After','30');
    if (page !== 'portfolio') return send(page === 'projects' ? explorer : desktop);
    return send('<!doctype html><html lang="en"><meta name="viewport" content="width=device-width"><title>Portfolio unavailable</title><p>The portfolio is temporarily unavailable. <a href="/portfolio/">Try again</a> or <a href="/">return to Vishant OS</a>.</p></html>');
  }
}
