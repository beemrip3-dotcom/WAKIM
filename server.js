// KEYVAULT: customer app (CUSTOMER_PORT) + admin app (ADMIN_PORT), one SQLite DB.
const express=require('express'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),Database=require('better-sqlite3'),argon2=require('argon2'),crypto=require('crypto'),path=require('path');
const MK=Buffer.from(process.env.MASTER_KEY||'','hex');
if(MK.length!==32){console.error('MASTER_KEY must be 64 hex chars: node -e "console.log(crypto.randomBytes(32).toString(\'hex\'))"');process.exit(1)}
const db=new Database(process.env.DB||'shop.db');db.pragma('journal_mode=WAL');db.pragma('foreign_keys=ON');
db.exec(`
create table if not exists users(id integer primary key,username text unique not null,display_name text not null,pass_hash text not null,role text not null default 'user',credit integer not null default 0 check(credit>=0),active integer not null default 1,failed integer not null default 0,locked_until integer not null default 0);
create table if not exists sessions(token_hash text primary key,user_id integer not null references users(id) on delete cascade,expires integer not null);
create table if not exists categories(id integer primary key,name text not null,emoji text default '',sort integer default 0,active integer default 1);
create table if not exists products(id integer primary key,category_id integer not null references categories(id) on delete cascade,name text not null,description text default '',emoji text default '',active integer default 1);
create table if not exists product_options(id integer primary key,product_id integer not null references products(id) on delete cascade,label text not null,price integer not null check(price>=0),sale_price integer check(sale_price>=0),sale_until integer,sort integer default 0,active integer default 1);
create table if not exists stock(id integer primary key,option_id integer not null references product_options(id) on delete cascade,key_enc text not null,sold_at integer,order_id integer);
create table if not exists orders(id integer primary key,user_id integer not null references users(id),product_id integer,option_id integer,name text not null,label text not null,price integer not null,status text not null,key_enc text,created integer not null);
create table if not exists settings(k text primary key,v text);`);
// AES-256-GCM: product keys and webhook are encrypted at rest
const enc=t=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',MK,iv),b=Buffer.concat([c.update(t,'utf8'),c.final()]);return Buffer.concat([iv,c.getAuthTag(),b]).toString('base64')};
const dec=s=>{const b=Buffer.from(s,'base64'),d=crypto.createDecipheriv('aes-256-gcm',MK,b.subarray(0,12));d.setAuthTag(b.subarray(12,28));return Buffer.concat([d.update(b.subarray(28)),d.final()]).toString('utf8')};
const H=t=>crypto.createHash('sha256').update(t).digest('hex');
const A2={type:argon2.argon2id,memoryCost:19456,timeCost:2,parallelism:1};
const hash=p=>argon2.hash(p,A2);
const eff=p=>p.sale_price!=null&&(!p.sale_until||p.sale_until>Date.now())?p.sale_price:p.price;
const getS=()=>Object.fromEntries(db.prepare('select k,v from settings').all().map(x=>[x.k,x.v]));
const setS=(k,v)=>db.prepare('insert into settings values(?,?) on conflict(k) do update set v=excluded.v').run(k,v);

// CLI: node server.js create-admin <username> <password>
if(process.argv[2]==='create-admin'){(async()=>{const [,,,u,p]=process.argv;if(!u||!p||p.length<12){console.error('password >= 12 chars');process.exit(1)}
db.prepare("insert into users(username,display_name,pass_hash,role) values(?,?,?,'admin')").run(u.toLowerCase(),u,await hash(p));console.log('admin created');process.exit(0)})();return}

const mk=dir=>{const a=express();a.disable('x-powered-by');a.set('trust proxy',1);
a.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'","https://fonts.googleapis.com"],fontSrc:["https://fonts.gstatic.com"],scriptSrc:["'self'","'unsafe-inline'"],imgSrc:["'self'","data:"],frameAncestors:["'none'"],formAction:["'self'"]}},hsts:{maxAge:31536000}}));
a.use(rateLimit({windowMs:6e4,limit:120,standardHeaders:true,legacyHeaders:false}));
a.use(express.json({limit:'200kb'}));
a.use((q,r,n)=>{ // CSRF: custom header + same-origin check (cookies are SameSite=Strict too)
 if(q.method!=='GET'&&(q.get('x-requested-with')!=='fetch'||(q.get('origin')&&new URL(q.get('origin')).host!==q.get('host'))))return r.status(403).json({error:'forbidden'});n()});
a.use(express.static(path.join(__dirname,dir),{index:'index.html'}));return a};
const cookie=q=>Object.fromEntries((q.headers.cookie||'').split(';').map(s=>s.trim().split('=')).filter(x=>x[0]));
const auth=role=>(q,r,n)=>{const t=cookie(q).sid;const s=t&&db.prepare('select s.user_id,u.role,u.active from sessions s join users u on u.id=s.user_id where s.token_hash=? and s.expires>?').get(H(t),Date.now());
 if(!s||!s.active||s.role!==role)return r.status(401).json({error:'unauthorized'});q.uid=s.user_id;n()};
const DUMMY=hash('dummy-password');
const loginLimit=rateLimit({windowMs:9e5,limit:10,standardHeaders:true,legacyHeaders:false,message:{error:'too_many'}});
const login=role=>async(q,r)=>{const {username,password}=q.body||{};
 if(typeof username!=='string'||typeof password!=='string'||password.length>200||username.length>64)return r.status(400).json({error:'invalid'});
 const u=db.prepare('select * from users where username=? and role=?').get(username.toLowerCase(),role);
 if(u&&u.locked_until>Date.now())return r.status(429).json({error:'locked'});
 const ok=u&&u.active?await argon2.verify(u.pass_hash,password):(await argon2.verify(await DUMMY,password),false);
 if(!ok){if(u)db.prepare('update users set failed=case when failed+1>=5 then 0 else failed+1 end,locked_until=case when failed+1>=5 then ? else 0 end where id=?').run(Date.now()+9e5,u.id);return r.status(401).json({error:'invalid'})}
 db.prepare('update users set failed=0,locked_until=0 where id=?').run(u.id);
 const t=crypto.randomBytes(32).toString('hex');db.prepare('insert into sessions values(?,?,?)').run(H(t),u.id,Date.now()+864e5);
 r.cookie('sid',t,{httpOnly:true,secure:true,sameSite:'strict',maxAge:864e5,path:'/'});r.json({ok:true})};
const logout=(q,r)=>{const t=cookie(q).sid;if(t)db.prepare('delete from sessions where token_hash=?').run(H(t));r.clearCookie('sid');r.json({ok:true})};
setInterval(()=>db.prepare('delete from sessions where expires<?').run(Date.now()),36e5);

// ---------- customer app ----------
const C=mk('public-customer'),cu=auth('user');
C.post('/api/login',loginLimit,login('user'));C.post('/api/logout',logout);
C.get('/api/me',cu,(q,r)=>r.json(db.prepare('select username,display_name,credit from users where id=?').get(q.uid)));
C.get('/api/catalog',cu,(q,r)=>{const cats=db.prepare('select id,name,emoji from categories where active=1 order by sort,id').all();
 const os=db.prepare('select o.*,(select count(*) from stock s where s.option_id=o.id and s.sold_at is null) as stock from product_options o where o.active=1 order by o.sort,o.price').all();
 const ps=db.prepare('select id,category_id,name,description from products where active=1').all().map(p=>({...p,options:os.filter(o=>o.product_id===p.id).map(o=>({id:o.id,label:o.label,price:o.price,sale_price:eff(o)<o.price?eff(o):null,in_stock:o.stock>0,stock:o.stock}))})).filter(p=>p.options.length);
 r.json({cats,products:ps})});
// buy one option (e.g. "1 hour"): credit is deducted and one key handed out in a single atomic transaction
const buy=db.transaction((uid,oid)=>{const o=db.prepare('select o.*,p.name pname,p.active pa from product_options o join products p on p.id=o.product_id where o.id=? and o.active=1').get(oid);if(!o||!o.pa)throw new Error('notfound');const price=eff(o);
 if(db.prepare('update users set credit=credit-? where id=? and credit>=?').run(price,uid,price).changes!==1)throw new Error('credit');
 const st=db.prepare('select id,key_enc from stock where option_id=? and sold_at is null limit 1').get(oid);
 const ins=(status,k)=>db.prepare('insert into orders(user_id,product_id,option_id,name,label,price,status,key_enc,created) values(?,?,?,?,?,?,?,?,?)').run(uid,o.product_id,oid,o.pname,o.label,price,status,k,Date.now()).lastInsertRowid;
 const info={productId:o.product_id,name:o.pname,label:o.label,price};
 if(!st)return{...info,status:'pending',orderId:ins('pending',null)}; // pre-order: credit is held, refunded if admin rejects
 const id=ins('delivered',st.key_enc);db.prepare('update stock set sold_at=?,order_id=? where id=?').run(Date.now(),id,st.id);return{...info,status:'delivered',orderId:id,key:dec(st.key_enc)}});
C.post('/api/buy',cu,(q,r)=>{try{const x=buy(q.uid,+q.body.optionId);r.json(x);notifyOrder(q.uid,x).catch(()=>{})}catch(e){r.status(e.message==='credit'?402:400).json({error:e.message==='credit'?'insufficient_credit':'failed'})}});
C.get('/api/orders',cu,(q,r)=>r.json(db.prepare('select id,name,label,price,status,key_enc,created from orders where user_id=? order by id desc limit 100').all(q.uid).map(o=>({...o,key:o.key_enc?dec(o.key_enc):null,key_enc:undefined}))));

// ---------- admin app (put behind VPN / IP allowlist / separate domain) ----------
const M=mk('public-admin'),ad=auth('admin');
const allow=(process.env.ADMIN_ALLOW_IPS||'').split(',').filter(Boolean);
if(allow.length)M.use((q,r,n)=>allow.includes(q.ip)?n():r.status(404).end());
M.post('/api/login',loginLimit,login('admin'));M.post('/api/logout',logout);
const pick=(b,cols)=>cols.filter(c=>c in b);
const upd=(t,cols)=>(q,r)=>{const k=pick(q.body,cols);if(!k.length)return r.status(400).json({error:'empty'});db.prepare(`update ${t} set ${k.map(c=>c+'=?').join()} where id=?`).run(...k.map(c=>q.body[c]),q.params.id);r.json({ok:true})};
const ins=(t,cols)=>(q,r)=>{const k=pick(q.body,cols);r.json({id:db.prepare(`insert into ${t}(${k.join()}) values(${k.map(()=>'?').join()})`).run(...k.map(c=>q.body[c])).lastInsertRowid})};
const del=t=>(q,r)=>{db.prepare(`delete from ${t} where id=?`).run(q.params.id);r.json({ok:true})};
// users: username never changes; passwords are write-only
M.get('/api/users',ad,(q,r)=>r.json(db.prepare("select id,username,display_name,credit,active from users where role='user'").all()));
M.post('/api/users',ad,async(q,r)=>{const {username,display_name,password,credit=0}=q.body;
 if(!/^[a-z0-9_]{3,32}$/.test(username||'')||typeof password!=='string'||password.length<10||!display_name)return r.status(400).json({error:'invalid'});
 try{r.json({id:db.prepare("insert into users(username,display_name,pass_hash,credit) values(?,?,?,?)").run(username,display_name,await hash(password),Math.max(0,+credit|0)).lastInsertRowid})}catch{r.status(409).json({error:'exists'})}});
M.patch('/api/users/:id',ad,async(q,r)=>{const b=q.body,id=q.params.id;
 if(typeof b.password==='string'){if(b.password.length<10)return r.status(400).json({error:'weak'});db.prepare("update users set pass_hash=? where id=? and role='user'").run(await hash(b.password),id);db.prepare('delete from sessions where user_id=?').run(id)}
 if(b.display_name)db.prepare("update users set display_name=? where id=? and role='user'").run(String(b.display_name),id);
 if('active' in b){db.prepare("update users set active=? where id=? and role='user'").run(b.active?1:0,id);if(!b.active)db.prepare('delete from sessions where user_id=?').run(id)}
 if(Number.isInteger(b.credit_delta))db.prepare("update users set credit=max(0,credit+?) where id=? and role='user'").run(b.credit_delta,id);
 r.json({ok:true})});
M.get('/api/categories',ad,(q,r)=>r.json(db.prepare('select * from categories order by sort,id').all()));
M.post('/api/categories',ad,ins('categories',['name','emoji','sort','active']));M.patch('/api/categories/:id',ad,upd('categories',['name','emoji','sort','active']));M.delete('/api/categories/:id',ad,del('categories'));
const okn=v=>v===null||(Number.isInteger(v)&&v>=0);
const chkOpt=(q,r,n)=>{const b=q.body||{};if(('price' in b&&(b.price===null||!okn(b.price)))||('sale_price' in b&&!okn(b.sale_price))||('label' in b&&(typeof b.label!=='string'||!b.label.trim())))return r.status(400).json({error:'invalid_input'});n()};
// products have several price options (e.g. 1 hour 100, 6 hours 399, 1 day 699); each option has its own price, sale price and key stock
M.get('/api/products',ad,(q,r)=>{const os=db.prepare('select o.*,(select count(*) from stock s where s.option_id=o.id and s.sold_at is null) stock from product_options o order by o.sort,o.price').all();r.json(db.prepare('select * from products').all().map(p=>({...p,options:os.filter(o=>o.product_id===p.id)})))});
M.post('/api/products',ad,(q,r)=>{const b=q.body||{},os=Array.isArray(b.options)?b.options:[];
 if(typeof b.name!=='string'||!b.name.trim()||!os.length||os.length>20||!os.every(o=>typeof o.label==='string'&&o.label.trim()&&Number.isInteger(o.price)&&o.price>=0))return r.status(400).json({error:'invalid_input'});
 try{r.json({id:db.transaction(()=>{const pid=db.prepare('insert into products(category_id,name,description,emoji) values(?,?,?,?)').run(+b.category_id,b.name.trim(),String(b.description||''),String(b.emoji||'')).lastInsertRowid;os.forEach((o,i)=>db.prepare('insert into product_options(product_id,label,price,sort) values(?,?,?,?)').run(pid,o.label.trim(),o.price,i));return pid})()})}catch{r.status(400).json({error:'invalid_input'})}});
M.patch('/api/products/:id',ad,upd('products',['category_id','name','description','emoji','active']));M.delete('/api/products/:id',ad,del('products'));
M.post('/api/products/:id/options',ad,chkOpt,(q,r)=>{const b=q.body;if(typeof b.label!=='string'||!Number.isInteger(b.price))return r.status(400).json({error:'invalid_input'});
 r.json({id:db.prepare('insert into product_options(product_id,label,price,sale_price,sale_until,sort) values(?,?,?,?,?,?)').run(q.params.id,b.label.trim(),b.price,b.sale_price??null,b.sale_until??null,b.sort|0).lastInsertRowid})});
M.patch('/api/options/:id',ad,chkOpt,upd('product_options',['label','price','sale_price','sale_until','sort','active']));M.delete('/api/options/:id',ad,del('product_options'));
M.post('/api/options/:id/stock',ad,(q,r)=>{const keys=(Array.isArray(q.body.keys)?q.body.keys:[]).map(String).map(s=>s.trim()).filter(Boolean).slice(0,5000);
 db.transaction(()=>keys.forEach(k=>db.prepare('insert into stock(option_id,key_enc) values(?,?)').run(q.params.id,enc(k))))();r.json({added:keys.length})});
M.get('/api/orders',ad,(q,r)=>r.json(db.prepare('select o.id,u.username,o.name,o.label,o.price,o.status,o.created from orders o join users u on u.id=o.user_id order by o.id desc limit 500').all()));
const fulfill=db.transaction(id=>{const o=db.prepare("select * from orders where id=? and status='pending'").get(id);if(!o)throw new Error('notfound');
 const st=db.prepare('select id,key_enc from stock where option_id=? and sold_at is null limit 1').get(o.option_id);if(!st)throw new Error('nostock');
 db.prepare("update orders set status='delivered',key_enc=? where id=?").run(st.key_enc,id);db.prepare('update stock set sold_at=?,order_id=? where id=?').run(Date.now(),id,st.id)});
M.post('/api/orders/:id/fulfill',ad,(q,r)=>{try{fulfill(+q.params.id);r.json({ok:true})}catch(e){r.status(400).json({error:e.message})}});
const reject=db.transaction(id=>{const o=db.prepare("select * from orders where id=? and status='pending'").get(id);if(!o)throw new Error('notfound');
 db.prepare('update users set credit=credit+? where id=?').run(o.price,o.user_id);db.prepare("update orders set status='rejected' where id=?").run(id)});
M.post('/api/orders/:id/reject',ad,(q,r)=>{try{reject(+q.params.id);r.json({ok:true})}catch(e){r.status(400).json({error:e.message})}});
// Discord: alert on every new customer order (webhook URL stored encrypted; the product key is never sent)
M.get('/api/settings',ad,(q,r)=>{const s=getS();r.json({webhook_set:!!s.webhook,enabled:s.enabled==='1'})});
M.put('/api/settings',ad,(q,r)=>{const b=q.body;
 if(b.webhook){if(!/^https:\/\/(discord|discordapp)\.com\/api\/webhooks\/\d+\/[\w-]+$/.test(b.webhook))return r.status(400).json({error:'bad_webhook'});setS('webhook',enc(b.webhook))}
 if('enabled' in b)setS('enabled',b.enabled?'1':'0');r.json({ok:true})});
const notifyOrder=async(uid,res)=>{const s=getS();if(s.enabled!=='1'||!s.webhook)return;
 const u=db.prepare('select username from users where id=?').get(uid),p=db.prepare('select emoji from products where id=?').get(res.productId)||{};
 const t=`${p.emoji||''} ออเดอร์ใหม่ #${res.orderId}\nลูกค้า: ${u.username}\nสินค้า: ${res.name} (${res.label}) ${res.price} บาท\nสถานะ: ${res.status==='delivered'?'ส่งคีย์แล้ว':'สั่งล่วงหน้า รอแอดมิน'}`;
 try{await fetch(dec(s.webhook),{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({content:t.slice(0,1900),allowed_mentions:{parse:[]}})})}catch(e){console.error('discord failed')}};
for(const a of [C,M])a.use((e,q,r,n)=>r.status(400).json({error:'bad_request'}));
const BIND=process.env.BIND||'127.0.0.1';C.listen(process.env.CUSTOMER_PORT||3000,BIND);M.listen(process.env.ADMIN_PORT||3001,BIND);
console.log('customer :'+(process.env.CUSTOMER_PORT||3000)+'  admin :'+(process.env.ADMIN_PORT||3001));
