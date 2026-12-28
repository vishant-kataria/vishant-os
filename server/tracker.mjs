import {createHash, createHmac, randomBytes} from 'node:crypto';
import {isIP} from 'node:net';
import {verifyPassword} from './auth/verifier.mjs';
import {queryDatabase} from './database.mjs';

let busy = 0;
const sql = (query, params) => queryDatabase(process.env.DATABASE_URL, query, params);

function validEdit({date,field,value,clear}) {
  if (typeof date !== 'string' || !/^\d{4}-\d\d-\d\d$/.test(date) ||
      date < '2025-06-19' || date > new Date(Date.now()+19800000).toISOString().slice(0,10) ||
      !Number.isFinite(Date.parse(date)) || new Date(date).toISOString().slice(0,10)!==date ||
      !['weights','drinks'].includes(field)) return false;
  if (clear === true) return value == null;
  if (clear !== undefined && clear !== false) return false;
  if (typeof value !== 'string' || value.length > 32 || !(parseFloat(value)>0)) return false;
  return (field==='weights' ? /^\d{1,3}(?:\.\d{1,3})?\s*(?:kg)?$/i : /^\d{1,2}(?:\.\d{1,3})?$/).test(value);
}

export async function tracker(req,res,action,local=false) {
  function send(status,body={}) {
    res.statusCode=status;
    res.setHeader('Content-Type','application/json');
    res.setHeader('Cache-Control','private, no-store');
    res.end(JSON.stringify(body));
  }
  const origin=local?'http://127.0.0.1:4173':'https://vishant.me';
  const {headers,body}=req;
  if (req.method!=='POST' || headers.origin!==origin || headers.host!==new URL(origin).host ||
      headers['content-type']!=='application/json' || headers['x-tracker']!=='1' ||
      (headers['sec-fetch-site'] && headers['sec-fetch-site']!=='same-origin')) return send(403);
  if (!body || typeof body!=='object' || Array.isArray(body) ||
      Buffer.byteLength(JSON.stringify(body))>2048) return send(400);
  const verifier=process.env.TRACKER_SCRYPT?.trim();
  if (!verifier) return send(503);
  const name=local?'tracker_local':'__Host-tracker';
  const cookie=(value,age)=>res.setHeader('Set-Cookie',name+'='+value+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+age+(local?'':'; Secure'));
  const digest=token=>createHash('sha256').update(name+':'+verifier+':'+token).digest('hex');
  const token=headers.cookie?.split(/;\s*/).find(c=>c.startsWith(name+'='))?.slice(name.length+1);
  const key=token && /^[a-f0-9]{64}$/.test(token) ? digest(token) : null;
  try {
    if (action==='tracker-unlock') {
      const {password}=body;
      if (typeof password!=='string'||!password.length||password.length>200) return send(400);
      const ip=local?'127.0.0.1':headers['x-vercel-forwarded-for'];
      if (!isIP(ip)) return send(503);
      if (busy>=2) return send(429);
      busy++;
      try {
        // Normalize IPv6 networks in Postgres, then key the bounded rate bucket.
        const network=isIP(ip)===6 ? (await sql('SELECT network(set_masklen($1::inet,64))::text AS prefix',[ip]))[0].prefix : ip;
        const bucket=createHmac('sha256',verifier).update(network).digest().readUInt16BE();
        const [reservation]=await sql('SELECT public.tracker_reserve($1) AS allowed',[bucket]);
        if (reservation?.allowed!==true) return send(429);
        const valid=await verifyPassword(password,verifier);
        if (!valid) return send(valid===null?503:401);
      } finally { busy--; }
      const fresh=randomBytes(32).toString('hex');
      await sql('WITH cleanup AS (DELETE FROM public.tracker_sessions WHERE expires_at<=now() OR digest=$2) INSERT INTO public.tracker_sessions(digest) VALUES ($1)',[digest(fresh),key]);
      cookie(fresh,1800);
      return send(200,{seconds:1800});
    }
    if (action==='tracker-lock') {
      if (key) await sql('DELETE FROM public.tracker_sessions WHERE digest=$1',[key]);
      cookie('',0);
      return send(200);
    }
    if (action==='tracker-status') {
      const [row]=key ? await sql('SELECT ceil(extract(epoch FROM expires_at-now()))::int AS seconds FROM public.tracker_sessions WHERE digest=$1 AND expires_at>now()',[key]) : [];
      return send(200,{seconds:Number(row?.seconds)||0});
    }
    if (action!=='day' || !key) return send(401);
    if (!validEdit(body)) return send(400);
    const [result]=await sql('SELECT public.tracker_edit($1,$2,$3,$4) AS saved',[key,body.date,body.field,body.clear?null:body.value]);
    return result?.saved===true ? send(200,{saved:true}) : send(401);
  } catch { return send(503); }
}
