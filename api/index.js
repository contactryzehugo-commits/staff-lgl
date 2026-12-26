const {neon}=require('@neondatabase/serverless');
const c=require('crypto');
const E=process.env;
const sign=d=>c.createHmac('sha256',E.SECRET).update(d).digest('base64url');
const hash=(p,s=c.randomBytes(16).toString('hex'))=>s+':'+c.scryptSync(p,s,32).toString('hex');
const token=(u,r)=>{const d=Buffer.from(JSON.stringify({u,r,x:Date.now()+288e5})).toString('base64url');return{token:d+'.'+sign(d),user:u,role:r}};
function read(t=''){const [d,s]=t.split('.');if(!d||s!==sign(d))return null;const o=JSON.parse(Buffer.from(d,'base64url'));return o.x>Date.now()?o:null}
const FIXED={LegalTeam:[()=>E.VIEW_PASS,'ver'],AdminReal:[()=>E.ADMIN_PASS,'admin']};
async function ensure(sql){
  await sql`create table if not exists users (name text primary key, pass text not null)`;
  try{await sql`alter table users add column if not exists role text default 'ver'`}catch(_){}
  await sql`create table if not exists store (id int primary key, data jsonb not null default '{}'::jsonb)`;
  await sql`insert into store(id,data) values(1,'{}'::jsonb) on conflict (id) do nothing`;
}
module.exports=async(req,res)=>{
 const out=(code,o)=>res.status(code).json(o);
 if(req.method!=='POST')return out(405,{error:'Método no permitido'});
 try{
  const sql=neon(E.DATABASE_URL);
  await ensure(sql);
  const body=req.body||{};
  const {a,u,p,k,v,t,nu,r}=body;
  const bad=()=>out(401,{error:'Usuario o contraseña incorrectos'});
  if(a==='login'){
   const name=String(u||'');
   if(Object.hasOwn(FIXED,name)){
    const [getPass,role]=FIXED[name];
    return getPass()===p?out(200,token(name,role)):bad();
   }
   const [row]=await sql`select pass, coalesce(role,'ver') as role from users where name=${name}`;
   if(!row)return bad();
   const ok=hash(String(p),row.pass.split(':')[0])===row.pass;
   return ok?out(200,token(name,row.role==='admin'?'admin':'ver')):bad();
  }
  if(a==='register')return out(403,{error:'El registro está desactivado'});
  const sess=read(t);
  if(!sess)return out(401,{error:'Sesión caducada. Vuelve a entrar'});
  if(a==='load'){
   const [row]=await sql`select data from store where id=1`;
   return out(200,{data:(row&&row.data)||{}});
  }
  if(a==='save'){
   if(typeof k!=='string'||!k)return out(400,{error:'Falta clave'});
   if(k==='eventos'){
    /* authenticated users can save events */
   }else if(sess.r!=='admin'){
    return out(403,{error:'Solo admin puede guardar'});
   }
   const [row]=await sql`select data from store where id=1`;
   const data=(row&&row.data&&typeof row.data==='object')?{...row.data}:{};
   data[k]=v;
   await sql`insert into store(id,data) values(1,${data}) on conflict (id) do update set data=${data}`;
   return out(200,{ok:true});
  }
  if(['users_list','users_create','users_update','users_delete'].includes(a)){
   if(sess.r!=='admin')return out(403,{error:'Solo admin puede gestionar usuarios'});
  }
  if(a==='users_list'){
   const rows=await sql`select name, coalesce(role,'ver') as role from users order by name`;
   const fixed=Object.keys(FIXED).map(name=>({name,role:FIXED[name][1],system:true}));
   return out(200,{users:[...fixed,...rows.map(x=>({name:x.name,role:x.role==='admin'?'admin':'ver',system:false}))]});
  }
  if(a==='users_create'){
   const name=String(u||'').trim();
   const pass=String(p||'');
   const role=r==='admin'?'admin':'ver';
   if(role==='admin'&&sess.u!=='AdminReal')return out(403,{error:'Solo AdminReal puede conceder rol administrador'});
   if(!name||name.length>40)return out(400,{error:'Nombre inválido'});
   if(pass.length<4)return out(400,{error:'La contraseña debe tener al menos 4 caracteres'});
   if(Object.hasOwn(FIXED,name))return out(400,{error:'Ese nombre está reservado'});
   try{
    await sql`insert into users(name,pass,role) values(${name},${hash(pass)},${role})`;
   }catch(e){
    return out(400,{error:'Ese usuario ya existe'});
   }
   return out(200,{ok:true});
  }
  if(a==='users_update'){
   const name=String(u||'').trim();
   if(!name||Object.hasOwn(FIXED,name))return out(400,{error:'Usuario no editable'});
   const [row]=await sql`select name, pass, coalesce(role,'ver') as role from users where name=${name}`;
   if(!row)return out(404,{error:'Usuario no encontrado'});
   let newName=name;
   if(nu!=null&&String(nu).trim()&&String(nu).trim()!==name){
    newName=String(nu).trim();
    if(newName.length>40||Object.hasOwn(FIXED,newName))return out(400,{error:'Nombre inválido o reservado'});
    const [clash]=await sql`select name from users where name=${newName}`;
    if(clash)return out(400,{error:'Ese nombre ya está en uso'});
   }
   const newPass=(p!=null&&String(p)!=='')?hash(String(p)):row.pass;
   if(p!=null&&String(p)!==''&&String(p).length<4)return out(400,{error:'La contraseña debe tener al menos 4 caracteres'});
   let newRole=r==='admin'?'admin':r==='ver'?'ver':(row.role==='admin'?'admin':'ver');
   if(newRole==='admin'&&sess.u!=='AdminReal')return out(403,{error:'Solo AdminReal puede conceder rol administrador'});
   if(newName!==name){
    await sql`update users set name=${newName}, pass=${newPass}, role=${newRole} where name=${name}`;
   }else{
    await sql`update users set pass=${newPass}, role=${newRole} where name=${name}`;
   }
   return out(200,{ok:true});
  }
  if(a==='users_delete'){
   const name=String(u||'').trim();
   if(!name||Object.hasOwn(FIXED,name))return out(400,{error:'Usuario no eliminable'});
   await sql`delete from users where name=${name}`;
   return out(200,{ok:true});
  }
  return out(400,{error:'Acción desconocida'});
 }catch(e){
  console.error(e);
  return out(500,{error:'Error del servidor'});
 }
};
