import { cp, mkdir, copyFile, readFile, rm, writeFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { checkFile, checkTree, maintenance } from '../server/secret-check.mjs';
import {buildWallpapers} from '../server/build-wallpapers.mjs';

for (const dir of ['api', 'server', 'scripts', 'portfolio', 'projects', 'learnings']) {
  await checkTree(dir, false);
}

await mkdir('dist', { recursive: true });
await copyFile('404.html', 'dist/404.html');
// Static index files would take precedence over the Vercel page rewrites.
for (const file of ['index.html', 'portfolio/index.html', 'admin/index.html']) checkFile(file, await readFile(file), true);
const dynamic = new Set(['index.html', join('admin','index.html'), join('projects','index.html'), join('portfolio','index.html')]);
for (const file of dynamic) await rm(join('dist',file), {force:true});
await checkTree('desktop', false);
execFileSync(process.execPath, ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.json'], { stdio: 'inherit' });
await cp('desktop', 'dist/desktop', { recursive: true, filter: path => !path.endsWith('.ts') });
for (const dir of ['admin', 'portfolio', 'projects', 'learnings']) {
  await cp(dir, 'dist/' + dir, { recursive: true, filter: path => !dynamic.has(path) && !path.endsWith('.d.mts') && !maintenance.has(basename(path)) });
}
await buildWallpapers();

const origin = 'https://vishant.me';
const pages = ['/', '/portfolio/', '/projects/'];
await writeFile('dist/robots.txt', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
await writeFile('dist/sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${pages.map(path => `  <url><loc>${origin}${path}</loc></url>`).join('\n')}
</urlset>
`);
await checkTree('dist', true);
console.log('Public build passed credential and maintenance file checks.');
