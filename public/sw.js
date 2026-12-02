const C='rago-v82';
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(['/','/manifest.json'])));self.skipWaiting()});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x))))));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.pathname.startsWith('/api/'))return;
 e.respondWith(fetch(e.request).then(r=>{const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r}).catch(()=>caches.match(e.request)))});

self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){}
 e.waitUntil(self.registration.showNotification(d.title||'Rago',{body:d.body||'',icon:'/icon-192.png',badge:'/icon-192.png',vibrate:[200,100,200],silent:false,tag:d.tag||('gz-'+(d.sid||'')),renotify:true,requireInteraction:!!d.todo,data:{url:d.url||'/',sid:d.sid,todo:d.todo,att:d.att,chat:d.chat}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const d=e.notification.data||{},url=d.url||'/',msg={sid:d.sid,todo:d.todo,att:d.att,chat:d.chat};
 // an open app gets the message and must answer within 2.5 s; if it does not (asleep / still loading), the app is reloaded at the exact place
 const ask=c=>new Promise(res=>{try{const ch=new MessageChannel(),t=setTimeout(()=>res(false),2500);ch.port1.onmessage=()=>{clearTimeout(t);res(true)};c.postMessage({...msg,ack:1},[ch.port2])}catch(x){res(false)}});
 e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(async l=>{const c=l.find(x=>'focus' in x);
  if(!c)return clients.openWindow(url);try{await c.focus()}catch(x){}if(await ask(c))return;if('navigate' in c)try{return await c.navigate(url)}catch(x){}return clients.openWindow(url)}))});
