const {app,BrowserWindow,Tray,Menu,Notification,ipcMain,safeStorage,nativeImage,dialog}=require('electron');
const path=require('path'),fs=require('fs'),QR=require('qrcode');
const crypto=require('crypto');
let win,tray,quitting=false,lastCount=null,session=null;
const PTH=n=>path.join(app.getPath('userData'),n);
const rj=(n,d)=>{try{return JSON.parse(fs.readFileSync(PTH(n),'utf8'))}catch(e){return d}};
const wj=(n,o)=>fs.writeFileSync(PTH(n),JSON.stringify(o));
const pub=u=>u&&{email:u.email,name:u.name,title:u.title,role:u.role,disabled:!!u.disabled};
function mk(pw){const salt=crypto.randomBytes(16).toString('hex');return{salt,h:crypto.scryptSync(pw,salt,32).toString('hex')}}
function ok(pw,u){try{return crypto.timingSafeEqual(crypto.scryptSync(pw,u.salt,32),Buffer.from(u.h,'hex'))}catch(e){return false}}
function audit(ev,who,d){const a=rj('audit.json',[]);a.push({t:Date.now(),ev,who:who||(session&&session.email)||'',d:d||''});wj('audit.json',a.slice(-500))}
const need=()=>{if(!session)throw new Error('login required')};
const needAdmin=()=>{need();if(session.role!=='admin')throw new Error('admin only')};
const admins=us=>us.filter(u=>u.role==='admin'&&!u.disabled).length;
const CFG=()=>path.join(app.getPath('userData'),'settings.json'),CACHE=()=>path.join(app.getPath('userData'),'cache.json');
function loadCfg(){let c={url:'',start:'09:00',grace:15,weekend:[5,6],theme:'light',notify:true,demo:false,tok:'',greetDoc:'أهلاً بحضرتك يا دكتور {name}',greetOther:'أهلاً يا {first}',startDoc:'',startOther:'',idle:15};
 try{const j=JSON.parse(fs.readFileSync(CFG(),'utf8'));Object.assign(c,j);if(j.tokEnc&&safeStorage.isEncryptionAvailable())c.tok=safeStorage.decryptString(Buffer.from(j.tokEnc,'base64'));}catch(e){}return c}
function saveCfg(c){const o=Object.assign({},c);if(o.tok&&safeStorage.isEncryptionAvailable()){o.tokEnc=safeStorage.encryptString(o.tok).toString('base64');delete o.tok}fs.writeFileSync(CFG(),JSON.stringify(o))}
async function fetchRecords(c){if(!c.url)throw new Error('أدخل عنوان السيرفر في الإعدادات');const r=await fetch(c.url.replace(/\/$/,'')+'/api/records?day=all&token='+encodeURIComponent(c.tok),{signal:AbortSignal.timeout(15000)});
 if(r.status==403)throw new Error('الرمز غير صحيح');if(!r.ok)throw new Error('خطأ من السيرفر '+r.status);const j=await r.json();if(!j.ok)throw new Error('رد غير متوقع');
 fs.writeFileSync(CACHE(),JSON.stringify({at:Date.now(),data:j}));return j}
ipcMain.handle('cfg:get',()=>{need();const c=loadCfg();if(session.role!=='admin')c.tok=c.tok?'••••••••':'';return c});
ipcMain.handle('cfg:set',(e,c)=>{needAdmin();const old=loadCfg();if(c.tok==='••••••••')c.tok=old.tok;saveCfg(c);audit('settings','',''); return true});
ipcMain.handle('auth:state',()=>({hasUsers:rj('users.json',[]).length>0,user:pub(session)}));
ipcMain.handle('auth:setup',(e,o)=>{const us=rj('users.json',[]);if(us.length)return{error:'الحساب الأول موجود بالفعل'};
 if(!o.email||!/^\S+@\S+$/.test(o.email))return{error:'البريد غير صحيح'};if(!o.password||o.password.length<8)return{error:'كلمة المرور 8 أحرف على الأقل'};
 const u=Object.assign({email:o.email.trim().toLowerCase(),name:(o.name||'').trim()||o.email,title:o.title||'other',role:'admin'},mk(o.password));wj('users.json',[u]);session=u;audit('setup',u.email,'first admin');return{ok:true,user:pub(u)}});
ipcMain.handle('auth:login',(e,o)=>{const us=rj('users.json',[]),em=(o.email||'').trim().toLowerCase(),u=us.find(x=>x.email===em);
 if(!u||u.disabled){audit('login-fail',em,'unknown/disabled');return{error:'البريد أو كلمة المرور غير صحيحة'}}
 if(u.lock&&u.lock>Date.now())return{error:'محاولات كثيرة. حاول بعد دقيقة'};
 if(!ok(o.password||'',u)){u.fails=(u.fails||0)+1;if(u.fails>=5){u.lock=Date.now()+60000;u.fails=0}wj('users.json',us);audit('login-fail',em,'bad password');return{error:'البريد أو كلمة المرور غير صحيحة'}}
 u.fails=0;u.lock=0;wj('users.json',us);session=u;audit('login',em,'');return{ok:true,user:pub(u)}});
ipcMain.handle('auth:logout',()=>{if(session)audit('logout');session=null;return true});
ipcMain.handle('auth:changePw',(e,o)=>{need();const us=rj('users.json',[]),u=us.find(x=>x.email===session.email);
 if(!ok(o.old||'',u))return{error:'كلمة المرور الحالية غير صحيحة'};if(!o.nw||o.nw.length<8)return{error:'كلمة المرور الجديدة 8 أحرف على الأقل'};Object.assign(u,mk(o.nw));wj('users.json',us);session=u;audit('change-password');return{ok:true}});
ipcMain.handle('users:list',()=>{needAdmin();return rj('users.json',[]).map(pub)});
ipcMain.handle('users:save',(e,o)=>{needAdmin();const us=rj('users.json',[]),em=(o.email||'').trim().toLowerCase();if(!/^\S+@\S+$/.test(em))return{error:'البريد غير صحيح'};
 let u=us.find(x=>x.email===em);if(!u){if(!o.password||o.password.length<8)return{error:'كلمة المرور 8 أحرف على الأقل'};u={email:em};us.push(u);audit('user-add','',em)}else audit('user-edit','',em);
 u.name=(o.name||'').trim()||em;u.title=o.title||'other';
 if(o.role!==u.role&&u.role==='admin'&&admins(us)<=1)return{error:'لازم يفضل مسؤول واحد على الأقل'};u.role=o.role==='admin'?'admin':'viewer';
 if(o.password){if(o.password.length<8)return{error:'كلمة المرور 8 أحرف على الأقل'};Object.assign(u,mk(o.password));audit('user-password','',em)}wj('users.json',us);return{ok:true}});
ipcMain.handle('users:toggle',(e,em)=>{needAdmin();const us=rj('users.json',[]),u=us.find(x=>x.email===em);if(!u)return{error:'غير موجود'};
 if(!u.disabled&&u.role==='admin'&&admins(us)<=1)return{error:'لا يمكن تعطيل آخر مسؤول'};if(u.email===session.email)return{error:'لا يمكنك تعطيل حسابك'};u.disabled=!u.disabled;wj('users.json',us);audit(u.disabled?'user-disable':'user-enable','',em);return{ok:true}});
ipcMain.handle('audit:list',()=>{needAdmin();return rj('audit.json',[]).slice(-100).reverse()});
ipcMain.handle('roster:get',()=>{need();return rj('roster.json',[])});
ipcMain.handle('roster:set',(e,r)=>{needAdmin();wj('roster.json',r);audit('roster','',String(r.length));return true});
ipcMain.handle('roster:import',async()=>{needAdmin();const r=await dialog.showOpenDialog(win,{filters:[{name:'CSV',extensions:['csv','txt']}],properties:['openFile']});if(r.canceled)return null;return fs.readFileSync(r.filePaths[0],'utf8')});
ipcMain.handle('excuse:get',()=>{need();return rj('excuses.json',{})});
ipcMain.handle('excuse:set',(e,o)=>{needAdmin();const x=rj('excuses.json',{});if(o.on)x[o.key]=1;else delete x[o.key];wj('excuses.json',x);audit('excuse','',o.key);return true});
ipcMain.handle('backup:export',async()=>{needAdmin();const b={v:3,at:Date.now(),users:rj('users.json',[]),roster:rj('roster.json',[]),excuses:rj('excuses.json',{}),settings:(()=>{const c=loadCfg();delete c.tok;return c})()};
 const r=await dialog.showSaveDialog(win,{defaultPath:'attendance-backup.json'});if(r.canceled)return false;fs.writeFileSync(r.filePath,JSON.stringify(b,null,1));audit('backup-export');return r.filePath});
ipcMain.handle('backup:import',async()=>{needAdmin();const r=await dialog.showOpenDialog(win,{filters:[{name:'JSON',extensions:['json']}],properties:['openFile']});if(r.canceled)return null;
 try{const b=JSON.parse(fs.readFileSync(r.filePaths[0],'utf8'));if(b.v!==3||!Array.isArray(b.users)||!b.users.some(u=>u.role==='admin'))return{error:'ملف غير صالح'};
 wj('users.json',b.users);wj('roster.json',b.roster||[]);wj('excuses.json',b.excuses||{});const c=loadCfg();saveCfg(Object.assign({},b.settings||{},{tok:c.tok}));audit('backup-import');return{ok:true}}catch(err){return{error:'ملف غير صالح'}}});
ipcMain.handle('data:get',async()=>{need();const c=loadCfg();if(!c.tok)return{error:'لم يتم إدخال رمز القراءة'};
 try{const j=await fetchRecords(c);notifyNew(j,c);return{data:j,at:Date.now()}}catch(e){try{const k=JSON.parse(fs.readFileSync(CACHE(),'utf8'));return{data:k.data,at:k.at,offline:true,error:e.message}}catch(_){return{error:e.message}}}});
ipcMain.handle('qr',async(e,t)=>{need();return QR.toDataURL(t,{width:640,margin:2,errorCorrectionLevel:'M'})});
ipcMain.handle('save',async(e,{name,text,bom})=>{need();const r=await dialog.showSaveDialog(win,{defaultPath:name});if(r.canceled)return false;fs.writeFileSync(r.filePath,(bom?'\ufeff':'')+text,'utf8');return r.filePath});
ipcMain.handle('pdf',async()=>{need();const r=await dialog.showSaveDialog(win,{defaultPath:'attendance-report.pdf',filters:[{name:'PDF',extensions:['pdf']}]});if(r.canceled)return false;
 const b=await win.webContents.printToPDF({printBackground:true,pageSize:'A4',landscape:true});fs.writeFileSync(r.filePath,b);return r.filePath});
function notifyNew(j,c){const n=(j.records||[]).length;if(lastCount!=null&&n>lastCount&&c.notify&&Notification.isSupported()){
 const nw=j.records.slice().sort((a,b)=>a.ts-b.ts).slice(lastCount>n?0:-(n-lastCount));nw.slice(-3).forEach(r=>new Notification({title:r.kind=='arrival'?'وصل':'غادر',body:r.name+' · '+r.time}).show())}lastCount=n}
function create(){win=new BrowserWindow({width:1360,height:900,minWidth:1000,minHeight:640,title:'لوحة الحضور',backgroundColor:'#f4f6fa',autoHideMenuBar:true,
 webPreferences:{preload:path.join(__dirname,'preload.js'),contextIsolation:true,nodeIntegration:false}});
 win.loadFile('index.html');win.on('close',e=>{if(!quitting&&process.platform=='win32'&&loadCfg().notify){e.preventDefault();win.hide()}})}
app.whenReady().then(()=>{create();
 try{const img=(fs.existsSync(path.join(__dirname,'icon.png'))?nativeImage.createFromPath(path.join(__dirname,'icon.png')):nativeImage.createFromBuffer(Buffer.from(fs.readFileSync(path.join(__dirname,'icon.b64'),'utf8').trim(),'base64'))).resize({width:16,height:16});tray=new Tray(img);tray.setToolTip('لوحة الحضور');
 tray.setContextMenu(Menu.buildFromTemplate([{label:'فتح اللوحة',click:()=>{win.show();win.focus()}},{label:'خروج',click:()=>{quitting=true;app.quit()}}]));tray.on('click',()=>{win.show();win.focus()})}catch(e){}
 setInterval(async()=>{const c=loadCfg();if(session&&c.tok&&!c.demo){try{notifyNew(await fetchRecords(c),c)}catch(e){}}},45000)});
const lock=app.requestSingleInstanceLock();if(!lock)app.quit();else app.on('second-instance',()=>{if(win){win.show();win.focus()}});
app.on('before-quit',()=>quitting=true);
