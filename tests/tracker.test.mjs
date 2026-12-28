import test from 'node:test';
import assert from 'node:assert/strict';
import handler from '../api/website.mjs';
import {createVerifier} from '../server/auth/verifier.mjs';

test('hosted tracker keeps history public and gates every edit on a separate fixed session', async t=>{
  process.env.DATABASE_URL='https://fixture.neon.tech';
  const password='only a test fixture';
  const measurement={date:'2025-06-19',field:'drinks',value:'0.5'};
  let key,allowed=true,edits=0;
  t.mock.method(globalThis,'fetch',async (url,options)=>{
    const {query,params}=JSON.parse(options.body);
    let rows=[];
    if(query.includes('tracker_reserve')) rows=[{allowed}];
    else if(query.includes('INSERT INTO public.tracker_sessions')) key=params[0];
    else if(query.includes('DELETE FROM public.tracker_sessions')) key=null;
    else if(query.includes('tracker_edit')) {
      if(key===params[0]) edits++;
      rows=[{saved:key===params[0]}];
    } else if(query.includes('AS seconds') && key===params[0]) rows=[{seconds:123}];
    return {ok:true,json:async()=>({rows})};
  });
  async function call(action,body={},cookie='',extra={}) {
    const headers={host:'vishant.me',origin:'https://vishant.me','content-type':'application/json',
      'x-tracker':'1','x-vercel-forwarded-for':'192.0.2.1',cookie,...extra};
    const res={setHeader(k,v){this[k]=v;},status(n){this.statusCode=n;return this;},
      end(s){this.body=s&&JSON.parse(s);},json(data){this.body=data;}};
    await handler({query:{action},method:'POST',headers,body},res);
    return res;
  }
  delete process.env.TRACKER_SCRYPT;
  assert.equal((await call('days')).statusCode,200);
  assert.equal((await call('day',measurement)).statusCode,503);
  process.env.TRACKER_SCRYPT=await createVerifier(password);
  assert.equal((await call('day',measurement)).statusCode,401);
  assert.equal((await call('tracker-unlock',{password:'wrong'})).statusCode,401);
  allowed=false;
  assert.equal((await call('tracker-unlock',{password})).statusCode,429);
  allowed=true;
  const auth=await call('tracker-unlock',{password});
  assert.equal(auth.statusCode,200);
  assert.match(auth['Set-Cookie'],/^__Host-tracker=[a-f0-9]{64}; Path=\/; HttpOnly; SameSite=Strict; Max-Age=1800; Secure$/);
  const cookie=auth['Set-Cookie'].split(';')[0];
  assert.ok(key && !cookie.includes(key));
  const status=await call('tracker-status',{},cookie);
  assert.equal(status.body.seconds,123);
  assert.equal(status['Set-Cookie'],undefined);
  assert.equal((await call('day',measurement,cookie,{origin:'https://other.example'})).statusCode,403);
  assert.equal((await call('day',measurement,cookie,{'x-tracker':''})).statusCode,403);
  for(const change of [{field:'other'},{date:'2025-02-31'},{value:'-3'},{clear:'true'}])
    assert.equal((await call('day',{...measurement,...change},cookie)).statusCode,400);
  assert.equal((await call('day',measurement,cookie)).statusCode,200);
  assert.equal((await call('day',{...measurement,field:'weights',clear:true,value:null},cookie)).statusCode,200);
  assert.equal((await call('tracker-lock',{},cookie)).statusCode,200);
  assert.equal((await call('day',measurement,cookie)).statusCode,401);
  assert.equal(edits,2);
  const second=await call('tracker-unlock',{password});
  const expired=second['Set-Cookie'].split(';')[0];
  // Simulate the database no longer returning an active session after 30 minutes.
  key=null;
  assert.equal((await call('tracker-status',{},expired)).body.seconds,0);
  assert.equal((await call('day',measurement,expired)).statusCode,401);
  assert.equal(edits,2);
});
