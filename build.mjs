const feeds=["awesome-vpn/awesome-vpn/master/all", "Pawdroid/Free-servers/main/sub", "roosterkid/openproxylist/main/V2RAY_RAW.txt", "V2RayRoot/V2RayConfig/main/Config/vless.txt", "igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt", "zieng2/wl/main/vless_universal.txt", "liketolivefree/kobabi/main/sub.txt", "ALIILAPRO/v2rayNG-Config/main/sub.txt", "igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt", "Everyday-VPN/Everyday-VPN/main/subscription/main.txt", "shabane/kamaji/master/hub/merged.txt", "zieng2/wl/main/vless_lite.txt", "MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt", "mheidari98/.proxy/main/all", "Surfboardv2ray/TGParse/main/splitted/vless", "Surfboardv2ray/TGParse/main/splitted/mixed", "igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt", "MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt", "youfoundamin/V2rayCollector/main/mixed_iran.txt", "SoliSpirit/v2ray-configs/main/all_configs.txt"]
const names={197207:'mci',44244:'irancell',57218:'rightel',58224:'tci',31549:'shatel'}
const valid=/^(mci|irancell|rightel|tci|shatel|as\d{1,10}|other)$/
const day=86400000
function code(line){
 let h=2166136261,j=31
 for(let i=0;i<line.length;i++){h=Math.imul(h^line.charCodeAt(i),16777619);j=Math.imul(j,33)^line.charCodeAt(i)}
 return (h>>>0).toString(36)+'-'+(j>>>0).toString(36)
}
function clean(line,i){
 if(line.length>1800||!/^[a-z0-9:/?%&=._+~@*!,()-]+$/i.test(line)||/insecure|skipverify/i.test(line))return
 const a=new URL(line),h=a.hostname,q=a.searchParams,t=q.get('type')||'tcp',s=q.get('security'),sn=q.get('sni')||q.get('host')||''
 if(!/^[a-f\d]{8}(-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(a.username)||a.password||a.port!=='443'||!/^\d+\.\d+\.\d+\.\d+$/.test(h)||h.split('.').some(p=>String(+p)!==p||+p>255)||+h.split('.')[0]>=224||/^(0|10|127|192\.168|169\.254|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|198\.1[89])\./.test(h))return
 if(!/^[a-z0-9.-]{1,253}$/i.test(sn)||!sn.includes('.')||!['tls','reality'].includes(s)||!['ws','tcp','raw','grpc'].includes(t))return
 const opt=new URLSearchParams({security:s,type:t,sni:sn,encryption:'none',fp:'chrome'})
 if(s==='reality'){
 if(t==='ws'||!/^[a-z0-9_-]{43}$/i.test(q.get('pbk')||'')||!/^([a-f0-9]{2}){0,8}$/i.test(q.get('sid')||''))return
 opt.set('pbk',q.get('pbk'));opt.set('sid',q.get('sid')||'')
 }
 if(['raw','tcp'].includes(t)&&q.get('flow')==='xtls-rprx-vision')opt.set('flow',q.get('flow'))
 for(const field of t==='ws'?['path','host']:t==='grpc'?['serviceName']:[]){
 const v=q.get(field)||''
 if(!/^[!-~]{0,256}$/.test(v)||field==='host'&&!/^[a-z0-9.-]*$/i.test(v))return
 if(v)opt.set(field,v)
 }
 const uri='vless://'+a.username+'@'+h+':443?'+opt
 return {id:code(uri),h,s,t,uri,source:feeds[i].split('/')[0]}
}
export function parse(body,i){
 if(!body.includes('vless://')){body=body.replace(/\s/g,'');try{body=atob(body.slice(0,body.length-body.length%4))}catch{return []}}
 const seen=new Set(),rows=[]
 let attempts=0
 for(const m of body.matchAll(/^vless:\/\/[^\r\n# ]+/gm)){
 if(++attempts>100)break
 try{const x=clean(m[0],i);if(x&&!seen.has(x.h)){seen.add(x.h);rows.push(x)}}catch{}
 if(rows.length===12)break
 }
 return rows
}
import fs from 'node:fs'
async function load(path,i){
 try{
 let body
 if(process.argv.includes('--fixture'))body=fs.readFileSync('../feed'+i+'.raw','utf8')
 else{
 const r=await fetch('https://raw.githubusercontent.com/'+path,{signal:AbortSignal.timeout(18000),redirect:'error'})
 if(!r.ok)return []
 const reader=r.body.getReader(),dec=new TextDecoder()
 body=''
 while(body.length<1500000){const {value,done}=await reader.read();if(done)break;body+=dec.decode(value,{stream:true})}
 await reader.cancel()
 }
 return parse(body,i)
 }catch{return []}
}
const groups=[]
for(let i=0;i<feeds.length;i+=5)groups.push(...await Promise.all(feeds.slice(i,i+5).map((p,j)=>load(p,i+j))))
const active=groups.filter(g=>g.length).length,hosts=new Set(),rows=[]
for(let n=0;n<12;n++)for(const g of groups){
 const x=g[n]
 if(!x||hosts.has(x.h))continue
 hosts.add(x.h)
 rows.push({...x,v:0,at:0,uri:x.uri+'#'+encodeURIComponent([x.source,x.s,x.t,x.id].join(' '))})
}
if(rows.length<8||active<2)throw Error('Insufficient data; keeping previous deployment')
fs.mkdirSync('dist',{recursive:true})
const html=fs.readFileSync('dashboard.html','utf8').replace('__SNAPSHOT__',()=>JSON.stringify({rows,active,last:Date.now()}).replaceAll('<','\\u003c'))
fs.writeFileSync('dist/index.html',html)
for(let i=0;i+8<=rows.length;i+=8){
 const sub=Buffer.from(rows.slice(i,i+8).map(x=>x.uri).join('\n')).toString('base64')
 fs.writeFileSync('dist/sub'+(i?i/8+1:'')+'.txt',sub)
}
console.log(active,'feeds',rows.length,'unique addresses')
