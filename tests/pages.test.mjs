import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { renderPage } from '../server/pages.mjs';
import handler from '../api/pages/render.mjs';

const config = JSON.parse(readFileSync('vercel.json','utf8'));
const defaults = JSON.parse(readFileSync('portfolio/defaults.json','utf8'));
const request = (url,method='GET') => ({url,method,headers:{host:'vishant.me'}});
const response = () => ({
  statusCode:200, headers:{},
  setHeader(k,v){this.headers[k]=v;},
  end(body){this.html=body;}
});
const state = html => JSON.parse(html.match(/id="page-state">([^<]*)<\/script>/)[1]);

test('portfolio sends each latest publication in the first HTML and encodes text safely', async () => {
  const doc=structuredClone(defaults);
  doc.social.github='';
  doc.intro.image='/api/portfolio-image?id=1234abcd';
  doc.intro.name='Vishant & friends';
  const demo={load(owner){
    assert.equal(owner,false);
    return {data:doc,letters:[],revision:'never include this'};
  }};
  for(const line of ['First publication', 'Published <again> </script><script>bad()</script> {{state}} $&']){
    doc.intro.line2=line;
    const res=response();
    await renderPage(request('/portfolio/'),res,'portfolio',{demo});
    assert.equal(res.statusCode,200);
    assert.equal(res.headers['Cache-Control'],'private, no-store');
    assert.match(res.html,/<title>Vishant &amp; friends — Portfolio<\/title>/);
    assert.match(res.html,/<a id="github"[^>]* hidden>/);
    assert.match(res.html,/<img src="\/api\/portfolio-image\?id=1234abcd"/);
    assert.doesNotMatch(res.html,/never include this|<script>bad|teach programming|Vishant Kataria/);
    assert.ok(res.html.includes(line.startsWith('First') ? 'First publication</p>' : 'Published &lt;again&gt;'));
    assert.equal(state(res.html).data.intro.line2,line);
  }
});

test('preview never reads the live portfolio and a failed read never displays defaults',async()=>{
  let reads=0;
  const demo={load(){reads++;throw Error('private detail')}};
  const preview=response(), failure=response();
  await renderPage(request('/portfolio/?preview=1'),preview,'portfolio',{demo});
  assert.equal(reads,0);
  assert.equal(preview.headers['X-Robots-Tag'],'noindex');
  assert.doesNotMatch(preview.html,/id="page-state"|Lovely Professional/);
  await renderPage(request('/portfolio/'),failure,'portfolio',{demo});
  assert.equal(reads,1);
  assert.equal(failure.statusCode,503);
  assert.doesNotMatch(failure.html,/private detail|Lovely Professional/);
});

test('desktop and Projects send one coherent snapshot with route-specific metadata',async()=>{
  for(const page of ['home','projects']){
    const calls=[];
    const res=response();
    await renderPage(request('/'),res,page,{read(path){
      calls.push(path);
      if(path==='/api/studio')return {settings:{wall:'island',position:'left'},wallpapers:[]};
      if(path==='/api/apps')return [{name:'Portfolio',pinned:true}];
      return [{name:'Coffee </script> $&'}];
    }});
    const data=state(res.html);
    assert.deepEqual(calls,page==='home'?['/api/apps','/api/studio']:['/api/apps','/api/studio','/api/projects']);
    assert.equal(data.apps[0].name,'Portfolio');
    assert.equal(data.studio.settings.wall,'island');
    assert.match(res.html,/data-position="left"/);
    assert.ok(res.html.indexOf('id="page-state"') < res.html.indexOf('/desktop/wall-start.js'));
    assert.match(res.html,/Hi, I’m Vishant!<\/h1>Welcome to my desktop\./);
    if(page==='projects'){
      assert.equal(data.projects[0].name,'Coffee </script> $&');
      assert.match(res.html,/rel="canonical" href="https:\/\/vishant.me\/projects\/"/);
      assert.doesNotMatch(res.html,/ld\+json/);
    }else assert.match(res.html,/<title>Vishant — Vishant OS<\/title>/);
  }
});

test('the first wallpaper uses published settings or device preferences without a second Studio request',()=>{
  const startup=readFileSync('desktop/wall-start.js','utf8')
    .replace('/*base*/null','"/desktop/wallpapers/"')
    .replace('/*previews*/{}','{"island":"island","meadow":"meadow"}');
  for(const [saved,search,expected] of [
    [null,'','island'], ['meadow','','meadow'], ['meadow','?preview=defaults','island'],
    ['local:photo','',null]
  ]){
    const snapshot={studio:{settings:{wall:'island'}},apps:[]};
    const styles=[];
    const window={};
    runInNewContext(startup,{
      window, URLSearchParams, location:{search,pathname:'/'},
      document:{getElementById:()=>({textContent:JSON.stringify(snapshot)}),
        documentElement:{style:{setProperty:(_,v)=>styles.push(v)}}},
      matchMedia:()=>({matches:true}), Image:class {},
      localStorage:{getItem:key=>key==='vishant-os-v1'?JSON.stringify({wall:saved}):'meadow'},
      fetch:()=>assert.fail('unexpected Studio request')
    });
    assert.equal(window.desktopState.studio.settings.wall,'island');
    assert.deepEqual(styles,expected?['url("'+expected+'")']:[]);
  }
});

test('Vercel routes cover all page aliases, leave API routes alone and accept HEAD only alongside GET',async()=>{
  for(const page of ['home','projects','portfolio']){
    for(const suffix of page==='home'?['/','/index.html']:['','/','/index.html']){
      const path=page==='home'?suffix:'/'+page+suffix;
      const rule=config.rewrites.find(r=>r.source===path);
      assert.equal(rule.destination,'/api/pages/render?page='+page);
    }
  }
  const res=response();
  await handler({...request('/portfolio/?preview=1','HEAD'),query:{page:'portfolio'}},res);
  assert.equal(res.statusCode,200);
  assert.equal(res.html,undefined);
  await handler({...request('/','POST'),query:{page:'home'}},res);
  assert.equal(res.statusCode,405);
  assert.ok(config.rewrites.find(r=>r.source==='/api/:action').destination.startsWith('/api/website'));
});
