'use strict';
// Launcher: on Railway, refuse to run without a persistent Volume (so data is never lost silently).
const http=require('http'),E=process.env;
if(E.RAILWAY_ENVIRONMENT&&!E.DATA_DIR&&!E.RAILWAY_VOLUME_MOUNT_PATH){
  http.createServer((q,r)=>{r.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
  r.end('<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><body dir=rtl style="font-family:Tahoma,Arial;max-width:520px;margin:40px auto;padding:0 16px"><h2>WOLF TRAVEL CRM</h2><p><b>⚠️ لم يتم ربط مساحة تخزين دائمة (Volume).</b></p><p>حتى لا تضيع بياناتك لن يعمل البرنامج قبل ذلك. في Railway: أضف Volume لهذه الخدمة بمسار <code>/data</code> ثم اضغط Redeploy.</p>')
  }).listen(+E.PORT||8080,'0.0.0.0',()=>console.log('Waiting for a Volume to be attached.'));
}else require('./app.js');
