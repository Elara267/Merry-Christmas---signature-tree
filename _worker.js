// Northpost shared trees · Cloudflare Pages advanced mode. Binding: NORTHPOST_DB (D1).
// All private keys and letter contents are encrypted by the browser before upload.
const PREFIX = '/api/wish/v1/';
const MAX_BODY = 18 * 1024;
const LIFETIME = 30 * 24 * 60 * 60 * 1000;
const ACTIVE_LIMIT = 1000;
const NOTE_LIMIT = 50;
const schema = [
  `CREATE TABLE IF NOT EXISTS np_trees (
     id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, theme TEXT NOT NULL,
     language TEXT NOT NULL, pub TEXT NOT NULL, vault TEXT NOT NULL, verifier TEXT NOT NULL,
     lookup_hash TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL
   )`,
  'CREATE INDEX IF NOT EXISTS np_deadline ON np_trees(expires)',
  `CREATE TABLE IF NOT EXISTS np_notes (
     seq INTEGER PRIMARY KEY AUTOINCREMENT,
     tree TEXT NOT NULL REFERENCES np_trees(id) ON DELETE CASCADE,
     nid TEXT NOT NULL, box TEXT NOT NULL, UNIQUE(tree,nid)
   )`,
  'CREATE INDEX IF NOT EXISTS np_stream ON np_notes(tree,seq)',
  'CREATE TABLE IF NOT EXISTS np_rate (bucket TEXT PRIMARY KEY NOT NULL, until_ms INTEGER NOT NULL, n INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS np_expiry ON np_rate(until_ms)'
];
// Never share a binding, request data, or pending I/O between requests.
let initialized = false;
const encoder = new TextEncoder();
function reply(body, status = 200) {
  return Response.json(body, { status, headers: {
    'Cache-Control':'private, no-store, max-age=0',
    'X-Content-Type-Options':'nosniff',
    'Cross-Origin-Resource-Policy':'same-origin',
    'Referrer-Policy':'no-referrer'
  }});
}
const fail = (error, status) => reply({ok:false, error}, status);
const ok = data => reply({ok:true, ...data});
const missing = () => fail('missing',404);
const invalid = () => fail('invalid',400);
const limited = () => fail('limited',429);
const unavailable = () => fail('unavailable',503);
const bytes64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const from64 = text => Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
function b64(value, min, max=min) {
  if(typeof value!=='string' || value.length<min || value.length>max || /[^A-Za-z0-9_-]/.test(value))return false;
  // Require canonical unpadded base64url, including the unused bits.
  const tail = value.length % 4;
  return !tail || (tail===2 && /[AQgw]$/.test(value)) || (tail===3 && /[AEIMQUYcgkosw048]$/.test(value));
}
const digest = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
const verifier = async token => bytes64(await digest(from64(token)));
async function validPublicKey(id, pub) {
  if(!b64(pub,392))return false;
  try {
    const der = from64(pub);
    if(bytes64((await digest(der)).slice(0,18))!==id)return false;
    const key = await crypto.subtle.importKey('spki',der,{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
    return key.algorithm.modulusLength===2048 && bytes64(key.algorithm.publicExponent)==='AQAB';
  }catch{return false;}
}
async function body(request) {
  if(!request.body || Number(request.headers.get('content-length'))>MAX_BODY)return null;
  const reader=request.body.getReader(), bytes=new Uint8Array(MAX_BODY);
  let total=0;
  for(;;) {
    const {value,done}=await reader.read();
    if(done)break;
    if(value.byteLength>MAX_BODY-total){await reader.cancel();return null;}
    bytes.set(value,total);total+=value.byteLength;
  }
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,total)));
}
function shape(o, fields) {
  return !!o && typeof o==='object' && !Array.isArray(o) &&
    Object.keys(o).length===fields.length && fields.every(f=>Object.hasOwn(o,f));
}
const keys = {
  create:['id','name','theme','language','pub','vault','auth','lookup'], resolve:['lookup'],
  info:['id'],post:['id','noteId','box'],read:['id','auth','since'],
  remove:['id','auth','noteId'],close:['id','auth']
};

// Purge a bounded number of expired trees per request. The FK removes all
// their notes. Every query independently enforces its deadline, even if a
// backlog exists or another isolate is performing cleanup simultaneously.
function sweep(db,now){
  return [
    db.prepare(`DELETE FROM np_trees WHERE rowid IN (
      SELECT rowid FROM np_trees WHERE expires<=? ORDER BY expires LIMIT 2)`).bind(now),
    db.prepare(`DELETE FROM np_rate WHERE rowid IN (
      SELECT rowid FROM np_rate WHERE until_ms<=? ORDER BY until_ms LIMIT 64)`).bind(now)
  ];
}
async function checked(db,now,...queries){
  // An indexed probe in the same round trip keeps steady-state polling
  // free of writes and avoids sending empty DELETEs on every refresh.
  const results=await db.batch([...queries,db.prepare(`SELECT 1
    WHERE EXISTS(SELECT 1 FROM np_trees WHERE expires<=?)
       OR EXISTS(SELECT 1 FROM np_rate WHERE until_ms<=?)`).bind(now,now)]);
  if(results[queries.length].results.length)await db.batch(sweep(db,now));
  return results;
}

// Time-bucketed digests only. Use an independent budget for room-number guesses.
async function allowed(db,request,kind,limit,seconds) {
  const now=Date.now(), span=seconds*1000, expiry=(Math.floor(now/span)+1)*span;
  const ip=request.headers.get('CF-Connecting-IP') || 'local';
  const key=bytes64(await digest(encoder.encode(kind+'|'+expiry+'|'+ip)));
  const [,,result]=await db.batch([
    ...sweep(db,now),
    db.prepare(`INSERT INTO np_rate(bucket,until_ms,n) VALUES(?,?,1)
        ON CONFLICT(bucket) DO UPDATE SET n=n+1 WHERE n<?`).bind(key,expiry,limit)
  ]);
  return result.meta.changes===1;
}

async function run(request,db,op,p) {
  const {id}=p;
  const sql=(s,...args)=>db.prepare(s).bind(...args);
  if(op==='resolve'){
    if(!b64(p.lookup,43))return missing();
    if(!await allowed(db,request,'lookup',20,60))return limited();
    const token=await verifier(p.lookup);
    const row=await sql('SELECT id,expires FROM np_trees WHERE lookup_hash=? AND expires>?',token,Date.now()).first();
    return row && row.expires>Date.now() ? ok({id:row.id}) : missing();
  }
  if(op==='info') {
    const now=Date.now();
    const [result]=await checked(db,now,
      sql('SELECT name,theme,language,pub,expires FROM np_trees WHERE id=? AND expires>?',id,now));
    const info=result.results[0];
    return info && info.expires>Date.now() ? ok(info) : missing();
  }
  if(op==='create') {
    const {theme,language,pub,vault,auth,lookup}=p;
    if(typeof p.name!=='string' || !p.name.trim() || [...p.name].length>24 ||
       /[\x00-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(p.name) ||
       !['purple','green','pink'].includes(theme) || !['zh','de','en'].includes(language) ||
       !b64(auth,43) || !b64(lookup,43) || auth===lookup ||
       !b64(vault,1500,3000) || !await validPublicKey(id,pub))return invalid();
    if(!await allowed(db,request,'new',20,600))return limited();
    const [proof,room]=await Promise.all([verifier(auth),verifier(lookup)]);
    const args=[id,p.name.trim(),theme,language,pub,vault,proof,room];
    const now=Date.now();
    const [,check,collision]=await db.batch([
      // One atomic statement for the last available slot. A retry must never
      // overwrite credentials, restore deleted messages or extend a deadline.
      sql(`INSERT INTO np_trees(id,name,theme,language,pub,vault,verifier,lookup_hash,expires)
        SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM np_trees WHERE expires>?)<?
        ON CONFLICT DO NOTHING`,...args,now+LIFETIME,now,ACTIVE_LIMIT),
      sql(`SELECT expires FROM np_trees WHERE id=? AND name=? AND theme=? AND language=?
        AND pub=? AND vault=? AND verifier=? AND lookup_hash=? AND expires>?`,...args,now),
      sql('SELECT 1 FROM np_trees WHERE id=? OR lookup_hash=? LIMIT 1',id,room)
    ]);
    if(check.results.length){
      const {expires}=check.results[0];
      return expires>Date.now() ? ok({id,expires}) : missing();
    }
    return fail(collision.results.length?'conflict':'capacity',409);
  }
  if(op==='post') {
    // v1 packet = 256 wrapped key + 12 IV + 2560 padded message + 16 tag bytes.
    if(!b64(p.noteId,22) || !b64(p.box,3792))return invalid();
    if(!await allowed(db,request,'send',120,60))return limited();
    const now=Date.now();
    const [,check]=await db.batch([
      sql(`INSERT INTO np_notes(tree,nid,box)
        SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM np_trees WHERE id=? AND expires>?)
        AND (SELECT COUNT(*) FROM np_notes WHERE tree=?)<?
        AND NOT EXISTS(SELECT 1 FROM np_notes WHERE tree=? AND nid=?)
        ON CONFLICT(tree,nid) DO NOTHING`,id,p.noteId,p.box,id,now,id,NOTE_LIMIT,id,p.noteId),
      sql(`SELECT t.expires, CASE WHEN n.nid IS NULL THEN 'full'
              WHEN n.box=? THEN 'stored' ELSE 'conflict' END AS state
           FROM np_trees t LEFT JOIN np_notes n ON n.tree=t.id AND n.nid=? WHERE t.id=? AND t.expires>?`,p.box,p.noteId,id,now)
    ]);
    const row=check.results[0];
    if(!row||row.expires<=Date.now())return missing();
    return row.state==='stored' ? ok() : fail(row.state,409);
  }
  if(!b64(p.auth,43) || (op==='remove'&&!b64(p.noteId,22)) ||
      (op==='read'&&(!Number.isSafeInteger(p.since)||p.since<0)))return invalid();
  const v=await verifier(p.auth),now=Date.now();
  const gate='EXISTS(SELECT 1 FROM np_trees WHERE id=? AND verifier=? AND expires>?)';
  const query=op==='read'
    ? sql(`SELECT seq,nid AS noteId,box FROM np_notes WHERE tree=? AND seq>? AND ${gate} ORDER BY seq LIMIT 51`,id,p.since,id,v,now)
    : op==='remove'
    ? sql(`DELETE FROM np_notes WHERE tree=? AND nid=? AND ${gate}`,id,p.noteId,id,v,now)
    : sql('DELETE FROM np_trees WHERE id=? AND verifier=? AND expires>?',id,v,now);
  const initial=op==='read'&&p.since===0;
  const [access,data]=await checked(db,now,
    sql(initial ? 'SELECT expires,vault FROM np_trees WHERE id=? AND verifier=? AND expires>?'
                : 'SELECT expires FROM np_trees WHERE id=? AND verifier=? AND expires>?',id,v,now),
    query
  );
  if(!access.results.length){
    const exists=await sql('SELECT 1 FROM np_trees WHERE id=? AND expires>?',id,Date.now()).first();
    if(!exists)return missing();
    if(!await allowed(db,request,'failed',30,60))return limited();
    return fail('denied',403);
  }
  if(op!=='read')return ok();
  const {expires}=access.results[0];
  if(expires<=Date.now())return missing();
  const result={expires,items:data.results.slice(0,50),more:data.results.length>50};
  if(initial)result.vault=access.results[0].vault;
  return ok(result);
}

export default {
  async fetch(request,env) {
    const url=new URL(request.url);
    if(!url.pathname.startsWith('/api/'))return env.ASSETS.fetch(request);
    const op=url.pathname.slice(PREFIX.length);
    if(!url.pathname.startsWith(PREFIX)||!Object.hasOwn(keys,op))return missing();
    if(request.method!=='POST')return fail('invalid',405);
    const origin=request.headers.get('Origin'),site=request.headers.get('Sec-Fetch-Site');
    if((origin!==null&&origin!==url.origin)||(site&&site!=='same-origin'&&site!=='none'))return fail('denied',403);
    if(url.search||!/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type')||''))return invalid();
    let payload;
    try{payload=await body(request);}catch{return invalid();}
    if(!shape(payload,keys[op]) || (op!=='resolve'&&!b64(payload.id,24)))return invalid();
    const db=env.NORTHPOST_DB;
    if(!db)return unavailable();
    try {
      if(!initialized) {
        await db.batch(schema.map(s=>db.prepare(s)));
        initialized=true;
      }
      return await run(request,db,op,payload);
    }catch{
      // A failed migration, transient error or missing binding must never expose data.
      initialized=false;
      return unavailable();
    }
  }
};
