const C='rago-v87';
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(['/','/manifest.json'])));self.skipWaiting()});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x))))));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.pathname.startsWith('/api/'))return;
 e.respondWith(fetch(e.request).then(r=>{const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r}).catch(()=>caches.match(e.request)))});

self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){}
 e.waitUntil(self.registration.showNotification(d.title||'Rago',{body:d.body||'',icon:'/icon-192.png',badge:'/icon-192.png',vibrate:[200,100,200],silent:false,tag:d.tag||('gz-'+(d.sid||'')),renotify:true,requireInteraction:!!d.todo,data:{url:d.url||'/',sid:d.sid,todo:d.todo,att:d.att,chat:d.chat}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const d=e.notification.data||{},url=new URL(d.url||'/',self.location.origin).href,msg={sid:d.sid,todo:d.todo,att:d.att,chat:d.chat};
 const ask=c=>new Promise(res=>{try{const ch=new MessageChannel(),t=setTimeout(()=>res(false),1500);ch.port1.onmessage=()=>{clearTimeout(t);res(true)};c.postMessage({...msg,ack:1},[ch.port2])}catch(x){res(false)}});
 const open=async()=>{try{const w=await clients.openWindow(url);if(w)return w}catch(x){}try{return await clients.openWindow('/')}catch(x){}};
 e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(async l=>{
  const mine=l.filter(x=>x.url&&x.url.startsWith(self.location.origin));
  const c=mine.find(x=>x.focused)||mine.find(x=>x.visibilityState=='visible')||mine[0];
  if(!c)return open();
  let fc=c;try{fc=(await c.focus())||c}catch(x){}
  if(await ask(fc))return;
  if('navigate' in fc)try{const n=await fc.navigate(url);if(n){try{await n.focus()}catch(x){}return}}catch(x){}
  return open()}).catch(()=>clients.openWindow(url)))});
