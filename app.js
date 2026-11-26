'use strict';
process.umask(0o077);
// WOLF TRAVEL CRM server. No npm dependencies. Needs Node 22+.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),zlib=require('zlib'),tls=require('tls'),net=require('net');
const {DatabaseSync}=require('node:sqlite');
const E=process.env,PORT=+E.PORT||8080,DATA=E.DATA_DIR||E.RAILWAY_VOLUME_MOUNT_PATH||path.join(__dirname,'data');
const OWNER_EMAIL=(E.OWNER_EMAIL||'mmohameddiabb@gmail.com').toLowerCase();
const BASE=(E.BASE_URL||(E.RAILWAY_PUBLIC_DOMAIN?'https://'+E.RAILWAY_PUBLIC_DOMAIN:'http://localhost:'+PORT)).replace(/\/$/,''),SECURE=BASE.startsWith('https'),PROXY=E.TRUST_PROXY=='1'||!!E.RAILWAY_ENVIRONMENT;
fs.mkdirSync(DATA,{recursive:true});
const db=new DatabaseSync(path.join(DATA,'crm.db'));
db.exec(`PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE COLLATE NOCASE,email TEXT UNIQUE COLLATE NOCASE,salt TEXT,hash TEXT,role TEXT DEFAULT 'staff',created INTEGER,off INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(tok TEXT PRIMARY KEY,uid INTEGER,exp INTEGER);
CREATE TABLE IF NOT EXISTS pending(tok TEXT PRIMARY KEY,kind TEXT,uid INTEGER,username TEXT COLLATE NOCASE,email TEXT COLLATE NOCASE,salt TEXT,hash TEXT,ip TEXT,created INTEGER,exp INTEGER);
CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY,data TEXT,ver INTEGER,del INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS docs_ver ON docs(ver);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v INTEGER);`);
// ---- automatic daily backup (consistent snapshot) kept next to the database
const BK=path.join(DATA,'backups');fs.mkdirSync(BK,{recursive:true});
function backup(){try{const f=path.join(BK,'crm-'+new Date().toISOString().slice(0,10)+'.db'),t=f+'.tmp';try{fs.unlinkSync(t)}catch(e){}db.exec("VACUUM INTO '"+t.replace(/'/g,"''")+"'");fs.renameSync(t,f);
const sz=fs.statSync(f).size,keep=sz<10e6?14:sz<30e6?7:3,all=fs.readdirSync(BK).filter(x=>/^crm-\d{4}-\d{2}-\d{2}\.db$/.test(x)).sort();while(all.length>keep)fs.unlinkSync(path.join(BK,all.shift()))}catch(e){console.error('backup failed',e.message)}}
const CSP="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const now=()=>Date.now(),sha=s=>crypto.createHash('sha256').update(s).digest('hex'),newTok=()=>crypto.randomBytes(32).toString('base64url');
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const err=(status,m)=>Object.assign(new Error(m),{status});
const q={
 uid:db.prepare('SELECT id,username,email,role,off FROM users WHERE id=?'),
 uname:db.prepare('SELECT * FROM users WHERE username=?'),listU:db.prepare('SELECT username,role,off FROM users ORDER BY id'),
 setOff:db.prepare('UPDATE users SET off=? WHERE id=?'),delU:db.prepare("DELETE FROM users WHERE id=? AND role!='owner'"),setPass:db.prepare('UPDATE users SET salt=?,hash=? WHERE id=?'),
 login:db.prepare('SELECT * FROM users WHERE username=? OR email=?'),
 byEmail:db.prepare('SELECT * FROM users WHERE email=?'),
 taken:db.prepare('SELECT 1 FROM users WHERE (username=? OR email=?) AND id!=?'),
 ptaken:db.prepare("SELECT 1 FROM pending WHERE kind='signup' AND exp>? AND (username=? OR email=?)"),
 insUser:db.prepare('INSERT INTO users(username,email,salt,hash,role,created) VALUES(?,?,?,?,?,?)'),
 updUser:db.prepare('UPDATE users SET username=COALESCE(?,username),salt=COALESCE(?,salt),hash=COALESCE(?,hash) WHERE id=?'),
 insSess:db.prepare('INSERT INTO sessions(tok,uid,exp) VALUES(?,?,?)'),
 sess:db.prepare('SELECT uid FROM sessions WHERE tok=? AND exp>?'),
 delSess:db.prepare('DELETE FROM sessions WHERE tok=?'),delUserSess:db.prepare('DELETE FROM sessions WHERE uid=?'),
 insPend:db.prepare('INSERT INTO pending(tok,kind,uid,username,email,salt,hash,ip,created,exp) VALUES(?,?,?,?,?,?,?,?,?,?)'),
 getPend:db.prepare('SELECT * FROM pending WHERE tok=?'),delPend:db.prepare('DELETE FROM pending WHERE tok=?'),
 ver:db.prepare("SELECT v FROM meta WHERE k='ver'"),setVer:db.prepare("INSERT INTO meta(k,v) VALUES('ver',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v"),
 up:db.prepare('INSERT INTO docs(path,data,ver,del) VALUES(?,?,?,0) ON CONFLICT(path) DO UPDATE SET data=excluded.data,ver=excluded.ver,del=0'),
 rm:db.prepare('INSERT INTO docs(path,data,ver,del) VALUES(?,NULL,?,1) ON CONFLICT(path) DO UPDATE SET data=NULL,ver=excluded.ver,del=1'),
 ch:db.prepare('SELECT path,data,ver,del FROM docs WHERE ver>? ORDER BY ver LIMIT 1000'),
 maxv:db.prepare('SELECT MAX(ver) AS m FROM docs')
};
function write(fn){db.exec('BEGIN IMMEDIATE');try{const v=((q.ver.get()||{}).v||0)+1;q.setVer.run(v);fn(v);db.exec('COMMIT')}catch(e){db.exec('ROLLBACK');throw e}}
// ---- passwords
const scrypt=(pw,salt)=>new Promise((r,j)=>crypto.scrypt(pw,salt,64,{N:16384,r:8,p:1},(e,k)=>e?j(e):r(k.toString('hex'))));
const mkHash=async pw=>{const salt=crypto.randomBytes(16).toString('hex');return{salt,hash:await scrypt(pw,salt)}};
const verify=async(pw,salt,hash)=>{const h=await scrypt(pw,salt);return crypto.timingSafeEqual(Buffer.from(h,'hex'),Buffer.from(hash,'hex'))};
const okUser=u=>typeof u=='string'&&/^[\p{L}\p{N}._-]{3,32}$/u.test(u);
const okMail=e=>typeof e=='string'&&e.length<=120&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const okPassStaff=p=>typeof p=='string'&&p.length>=6&&p.length<=200;
const okPass=p=>typeof p=='string'&&p.length>=8&&p.length<=200;
// ---- bootstrap owner
(async()=>{if(db.prepare("SELECT 1 FROM users WHERE role='owner'").get())return;
const pw=E.OWNER_PASS||crypto.randomBytes(9).toString('base64url'),un=E.OWNER_USER||'admin',{salt,hash}=await mkHash(pw);
q.insUser.run(un,OWNER_EMAIL,salt,hash,'owner',now());
console.log('=== Owner account created: username='+un+(E.OWNER_PASS?'':' password='+pw+'  (save it now, shown once)')+' email='+OWNER_EMAIL)})();
// ---- rate limit
const rlm=new Map();
function rl(k,max,ms){const n=now(),a=(rlm.get(k)||[]).filter(t=>n-t<ms);if(a.length>=max){rlm.set(k,a);return false}a.push(n);rlm.set(k,a);return true}
setInterval(()=>{const n=now();for(const[k,a]of rlm)if(!a.length||n-a[a.length-1]>3600000)rlm.delete(k);
db.prepare('DELETE FROM sessions WHERE exp<?').run(n);db.prepare('DELETE FROM pending WHERE exp<?').run(n)},600000).unref();
const ip=r=>(PROXY&&(r.headers['x-forwarded-for']||'').split(',')[0].trim())||r.socket.remoteAddress||'?';
// ---- mail (owner approvals)
function smtp(to,subject,html){return new Promise((res,rej)=>{const port=+E.SMTP_PORT||465,host=E.SMTP_HOST,from=E.SMTP_FROM||E.SMTP_USER;
const s=E.SMTP_SECURE=='false'?net.connect(port,host):tls.connect(port,host,{servername:host});s.setTimeout(20000,()=>{s.destroy();rej(new Error('SMTP timeout'))});s.on('error',rej);
const b64=t=>Buffer.from(t).toString('base64'),msg=['From: WOLF TRAVEL <'+from+'>','To: '+to,'Subject: =?UTF-8?B?'+b64(subject)+'?=','MIME-Version: 1.0','Content-Type: text/html; charset=UTF-8','Content-Transfer-Encoding: base64','',b64(html).replace(/(.{76})/g,'$1\r\n')].join('\r\n');
const cmds=['EHLO wolf','AUTH LOGIN',b64(E.SMTP_USER),b64(E.SMTP_PASS),'MAIL FROM:<'+from+'>','RCPT TO:<'+to+'>','DATA',msg+'\r\n.','QUIT'],exp=[220,250,334,334,235,250,250,354,250,221];let buf='',i=0;
s.on('data',d=>{buf+=d;let m;while((m=buf.match(/^(?:\d{3}-.*\r?\n)*(\d{3}) .*\r?\n/))){buf=buf.slice(m[0].length);if(+m[1]!=exp[i]){s.destroy();return rej(new Error('SMTP '+m[1]))}i++;if(i>=exp.length){s.end();return res()}s.write(cmds[i-1]+'\r\n')}})})}
async function sendMail(to,subject,html){
if(E.SMTP_HOST)return smtp(to,subject,html);
if(E.MAIL_WEBHOOK_URL){const r=await fetch(E.MAIL_WEBHOOK_URL,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:E.MAIL_WEBHOOK_SECRET,to,subject,html})});if(!r.ok)throw new Error('webhook '+r.status);return}
console.log('[MAIL not configured]',to,subject,(html.match(/https?:\/\/[^"]+decide[^"]+/g)||[]).join(' '))}
const mailHtml=(title,rows,a,r)=>`<div dir="rtl" style="font-family:Tahoma,Arial,sans-serif;max-width:520px;margin:auto;border:1px solid #ddd;border-radius:12px;overflow:hidden"><div style="background:#0B1F33;color:#fff;padding:16px"><b style="font-size:20px;letter-spacing:3px">WOLF TRAVEL</b></div><div style="padding:18px"><h3>${title}</h3>${rows}<p style="margin-top:20px"><a href="${a}" style="background:#16a34a;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">موافقة ✓</a> &nbsp; <a href="${r}" style="background:#dc2626;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">رفض ✕</a></p><p style="color:#888;font-size:12px">الرابط صالح 3 أيام ويُستخدم مرة واحدة. لو لم تتعرف على هذا الطلب فارفضه أو تجاهله.</p></div></div>`;
async function askOwner(kind,tok,rows,ipa){const t=kind=='signup'?'طلب إنشاء حساب جديد':'طلب تغيير بيانات دخول';
await sendMail(OWNER_EMAIL,t+' – WOLF TRAVEL CRM',mailHtml(t,rows+'<p style="color:#666">IP: '+esc(ipa)+'</p>',BASE+'/decide?a=1&t='+tok,BASE+'/decide?a=0&t='+tok))}
// ---- accounts
const taken=(u,e,id)=>q.taken.get(u,e,id||0)||q.ptaken.get(now(),u,e);
async function forgot(b,ipa){
if(!okMail(b.email)||(!b.newUsername&&!b.newPassword)||(b.newUsername&&!okUser(b.newUsername))||(b.newPassword&&!okPass(b.newPassword)))throw err(400,'اكتب البريد المسجل، وأدخل اسم مستخدم جديدًا (3 أحرف على الأقل) أو كلمة مرور جديدة (8 أحرف على الأقل).');
const u=q.byEmail.get(b.email);if(!u||u.off)return;
if(b.newUsername&&taken(b.newUsername,'\u0000none',u.id))throw err(409,'اسم المستخدم مستخدم بالفعل. اختر اسمًا مختلفًا.');
let salt=null,hash=null;if(b.newPassword)({salt,hash}=await mkHash(b.newPassword));
const tok=newTok();q.insPend.run(sha(tok),'reset',u.id,b.newUsername||null,u.email,salt,hash,ipa,now(),now()+3*864e5);
await askOwner('reset',tok,'<p>الحساب: <b>'+esc(u.username)+'</b> ('+esc(u.email)+')'+(u.role=='owner'?' <b>(حساب المدير)</b>':'')+'<br>'+(b.newUsername?'الاسم الجديد: <b>'+esc(b.newUsername)+'</b><br>':'')+(b.newPassword?'كلمة مرور جديدة: مطلوبة':'')+'</p>',ipa)}
function decide(tok,ok){const p=q.getPend.get(sha(tok));if(!p||p.exp<now())return'expired';q.delPend.run(sha(tok));if(!ok)return'rejected';
if(p.kind=='signup'){if(q.taken.get(p.username,p.email,0))return'conflict';q.insUser.run(p.username,p.email,p.salt,p.hash,'staff',now())}
else{if(p.username&&q.taken.get(p.username,'\u0000none',p.uid))return'conflict';q.updUser.run(p.username,p.salt,p.hash,p.uid);q.delUserSess.run(p.uid)}
return'approved'}
const MSG={expired:'انتهت صلاحية الرابط أو استُخدم من قبل.',rejected:'تم رفض الطلب.',conflict:'تعذر التنفيذ لأن الاسم أو البريد أصبح مستخدمًا. ارفض الطلب واطلب من الموظف اختيار اسم مختلف.',approved:'تمت الموافقة بنجاح ✓'};
// ---- http helpers
const page=t=>`<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WOLF TRAVEL</title><body style="font-family:Tahoma,Arial,sans-serif;background:#eef3f4;display:grid;place-items:center;min-height:100vh;margin:0"><div style="background:#fff;padding:28px;border-radius:14px;max-width:420px;text-align:center"><b style="font-size:22px;letter-spacing:3px">WOLF TRAVEL</b><div style="margin-top:14px">${t}</div></div></body></html>`;
function hdrs(res){res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');if(SECURE)res.setHeader('Strict-Transport-Security','max-age=31536000')}
function json(res,c,o,h){const b=JSON.stringify(o);res.writeHead(c,Object.assign({'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'},h));res.end(b)}
function body(r,lim){return new Promise((ok,no)=>{let n=0;const a=[];r.on('data',c=>{n+=c.length;if(n>lim){no(err(413,'الطلب كبير جدًا'));r.destroy()}else a.push(c)});r.on('end',()=>ok(Buffer.concat(a).toString()));r.on('error',no)})}
const jbody=async(r,lim)=>{try{const o=JSON.parse(await body(r,lim));if(!o||typeof o!='object')throw 0;return o}catch(e){if(e&&e.status)throw e;throw err(400,'طلب غير صالح')}};
const me=r=>{const m=(r.headers.cookie||'').match(/(?:^|;\s*)sid=([^;]+)/);if(!m)return null;const s=q.sess.get(sha(m[1]),now()),u=s?q.uid.get(s.uid):null;return u&&!u.off?u:null};
const COLS=new Set(['clients','leads','bookings','hotels','tours','transfers','flights','tasks','programs','meta']),PATH=/^([a-z]+)\/[A-Za-z0-9_-]{1,64}$/;
let INDEX=null;const loadIndex=()=>{const b=fs.readFileSync(path.join(__dirname,'public','index.html'));INDEX={raw:b,gz:zlib.gzipSync(b),etag:'"'+sha(b.toString('latin1')).slice(0,20)+'"'}};
async function route(req,res){const u=new URL(req.url,'http://x'),p=u.pathname,m=req.method;hdrs(res);
if(p=='/healthz')return json(res,200,{ok:1});
if(m=='GET'&&(p=='/'||p=='/index.html')){if(!INDEX)loadIndex();if(req.headers['if-none-match']==INDEX.etag){res.writeHead(304,{ETag:INDEX.etag});return res.end()}const gz=/gzip/.test(req.headers['accept-encoding']||'');res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','Content-Security-Policy':CSP,ETag:INDEX.etag,Vary:'Accept-Encoding','Content-Encoding':gz?'gzip':'identity'});return res.end(gz?INDEX.gz:INDEX.raw)}
if(p=='/decide'){res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','text/html; charset=utf-8');
if(m=='GET'){const t=u.searchParams.get('t')||'',a=u.searchParams.get('a')=='1',pd=q.getPend.get(sha(t));
if(!pd||pd.exp<now())return res.end(page(MSG.expired));
return res.end(page('<p>'+(pd.kind=='signup'?'طلب إنشاء حساب جديد':'طلب تغيير بيانات دخول')+'</p><p><b>'+esc(pd.username||'')+'</b> '+esc(pd.email)+'</p><form method="post" action="/decide"><input type="hidden" name="t" value="'+esc(t)+'"><input type="hidden" name="a" value="'+(a?1:0)+'"><button style="padding:10px 22px;border:0;border-radius:8px;color:#fff;background:'+(a?'#16a34a':'#dc2626')+';font-size:16px">'+(a?'تأكيد الموافقة ✓':'تأكيد الرفض ✕')+'</button></form>'))}
if(m=='POST'){const f=new URLSearchParams(await body(req,2000));return res.end(page(MSG[decide(f.get('t')||'',f.get('a')=='1')]))}}
if(!p.startsWith('/api/'))return json(res,404,{error:'غير موجود'});
const ipa=ip(req);
if(m=='GET'&&p=='/api/me'){const x=me(req);return x?json(res,200,{user:x}):json(res,401,{error:'غير مسجل'})}
if(m=='GET'&&p=='/api/changes'){if(!me(req))return json(res,401,{error:'غير مسجل'});const since=Math.max(0,+u.searchParams.get('since')||0),rows=q.ch.all(since);
const last=rows.length?rows[rows.length-1].ver:since,top=(q.maxv.get()||{}).m||0;
return json(res,200,{ver:rows.length?last:top,more:rows.length==1000,changes:rows.map(r=>({p:r.path,v:r.ver,x:r.del?1:0,d:r.del?null:JSON.parse(r.data)}))})}
if(m=='GET'&&p=='/api/users'){const x=me(req);if(!x||x.role!='owner')return json(res,403,{error:'للمدير فقط'});return json(res,200,{users:q.listU.all().map(r=>({username:r.username,role:r.role,off:!!r.off}))})}
if(m!='POST')return json(res,405,{error:'غير مسموح'});
if(!/application\/json/.test(req.headers['content-type']||''))throw err(415,'نوع الطلب غير مدعوم');
if(p=='/api/logout'){const c=(req.headers.cookie||'').match(/(?:^|;\s*)sid=([^;]+)/);if(c)q.delSess.run(sha(c[1]));return json(res,200,{ok:1},{'Set-Cookie':'sid=; Path=/; Max-Age=0; HttpOnly'+(SECURE?'; Secure':'')})}
if(p=='/api/set'||p=='/api/del'){if(!me(req))return json(res,401,{error:'غير مسجل'});const b=await jbody(req,300000),mm=PATH.exec(b.p||'');if(!mm||!COLS.has(mm[1]))throw err(400,'مسار غير صالح');
if(p=='/api/set'){if(!b.d||typeof b.d!='object'||Array.isArray(b.d))throw err(400,'بيانات غير صالحة');const s=JSON.stringify(b.d);write(v=>q.up.run(b.p,s,v))}else write(v=>q.rm.run(b.p,v));return json(res,200,{ok:1})}
const b=await jbody(req,20000);
if(p.startsWith('/api/users/')){const x=me(req);if(!x||x.role!='owner')throw err(403,'للمدير فقط');const nm=String(b.username||'').trim();
if(p=='/api/users/create'){if(!okUser(nm)||!okPassStaff(b.password))throw err(400,'اسم المستخدم 3 أحرف على الأقل (حروف وأرقام بدون مسافات) وكلمة المرور 6 أحرف على الأقل.');if(taken(nm,'\u0000none',0))throw err(409,'اسم المستخدم مستخدم بالفعل.');const{salt,hash}=await mkHash(b.password);q.insUser.run(nm,null,salt,hash,'staff',now());return json(res,200,{ok:1})}
const t=q.uname.get(nm);if(!t)throw err(404,'الحساب غير موجود');
if(p=='/api/users/pass'){if(!okPassStaff(b.password))throw err(400,'كلمة المرور 6 أحرف على الأقل.');const{salt,hash}=await mkHash(b.password);q.setPass.run(salt,hash,t.id);q.delUserSess.run(t.id);return json(res,200,{ok:1})}
if(t.role=='owner')throw err(400,'لا يمكن تعديل حساب المدير هنا.');
if(p=='/api/users/off'){q.setOff.run(t.off?0:1,t.id);if(!t.off)q.delUserSess.run(t.id);return json(res,200,{ok:1})}
if(p=='/api/users/del'){q.delU.run(t.id);q.delUserSess.run(t.id);return json(res,200,{ok:1})}
return json(res,404,{error:'غير موجود'})}
if(p=='/api/login'){const id=String(b.id||'').trim(),pw=String(b.password||'');
if(!rl('l:'+ipa,30,600000)||!rl('lu:'+id.toLowerCase(),8,600000))throw err(429,'محاولات كثيرة. حاول بعد قليل.');
const u=id&&q.login.get(id,id);if(!u||u.off||!(await verify(pw,u.salt,u.hash)))throw err(401,'اسم المستخدم أو كلمة المرور غير صحيحة.');
const tok=newTok();q.insSess.run(sha(tok),u.id,now()+30*864e5);
return json(res,200,{user:{username:u.username,role:u.role}},{'Set-Cookie':'sid='+tok+'; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax'+(SECURE?'; Secure':'')})}
if(p=='/api/forgot'){if(!rl('r:'+ipa,6,3600000)||!rl('rg',60,3600000))throw err(429,'طلبات كثيرة. حاول لاحقًا.');
await forgot(b,ipa);return json(res,200,{msg:'إذا كان البريد مسجلًا فقد أُرسل طلبك للمدير للموافقة، وبعدها تدخل بالبيانات الجديدة.'})}
return json(res,404,{error:'غير موجود'})}
const srv=http.createServer((req,res)=>route(req,res).catch(e=>{const c=e.status||500;if(c==500)console.error(e);if(!res.headersSent)json(res,c,{error:c==500?'خطأ في السيرفر':e.message});else res.end()}));
srv.keepAliveTimeout=65000;srv.headersTimeout=66000;srv.requestTimeout=30000;
srv.listen(PORT,'0.0.0.0',()=>{console.log('WOLF TRAVEL CRM on '+BASE+' (port '+PORT+', data in '+DATA+')');backup();setInterval(backup,3600e3).unref()});
function bye(){try{srv.close()}catch(e){}backup();try{db.exec('PRAGMA wal_checkpoint(TRUNCATE)');db.close()}catch(e){}process.exit(0)}
process.on('SIGTERM',bye);process.on('SIGINT',bye);
