const feeds=["awesome-vpn/awesome-vpn/master/all", "Pawdroid/Free-servers/main/sub", "roosterkid/openproxylist/main/V2RAY_RAW.txt", "V2RayRoot/V2RayConfig/main/Config/vless.txt", "liketolivefree/kobabi/main/sub.txt", "ALIILAPRO/v2rayNG-Config/main/sub.txt", "Everyday-VPN/Everyday-VPN/main/subscription/main.txt", "shabane/kamaji/master/hub/merged.txt", "MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt", "mheidari98/.proxy/main/all", "Surfboardv2ray/TGParse/main/splitted/vless", "Surfboardv2ray/TGParse/main/splitted/mixed", "MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt", "youfoundamin/V2rayCollector/main/mixed_iran.txt", "SoliSpirit/v2ray-configs/main/all_configs.txt"]
function code(line){
 let h=2166136261,j=31
 for(let i=0;i<line.length;i++){h=Math.imul(h^line.charCodeAt(i),16777619);j=Math.imul(j,33)^line.charCodeAt(i)}
 return (h>>>0).toString(36)+'-'+(j>>>0).toString(36)
}
import {gunzipSync} from 'node:zlib'
import {isIPv4} from 'node:net'
const slots=['reality','ws','grpc','xhttp','trojan','ss','reality','ws']
const hour=Math.floor(Date.now()/3600000)
const num=h=>h.split('.').reduce((n,v)=>n*256+Number(v),0)
async function networks(){
 try{
 const buf=process.argv.includes('--fixture')?fs.readFileSync('../asn.gz'):Buffer.from(await (await fetch('https://iptoasn.com/data/ip2asn-v4.tsv.gz',{signal:AbortSignal.timeout(25000)})).arrayBuffer())
 const ips=[...new Set(candidates.filter(x=>isIPv4(x.h)).map(x=>num(x.h)))].sort((a,b)=>a-b)
 const info=new Map()
 let j=0
 for(const line of gunzipSync(buf,{maxOutputLength:220000000}).toString().split('\n')){
 const [a,b,asn,country]=line.split('\t',4)
 if(!b||j===ips.length)break
 const end=num(b)
 while(j<ips.length&&ips[j]<=end){
 if(ips[j]>=num(a)&&+asn)info.set(ips[j],{asn,country})
 j++
 }
 }
 for(const x of candidates)if(isIPv4(x.h))Object.assign(x,info.get(num(x.h)))
 }catch{console.log('ASN data unavailable; using prefix diversity')}
}
function clean(uri,i){
 if(uri.length>1900||!/^[!-~]+$/.test(uri)||uri.includes('\\'))return
 const a=new URL(uri),h=a.hostname.toLowerCase(),q=a.searchParams
 if(!a.username||!+a.port||!h.includes('.')||!/^[a-z0-9.-]+$/.test(h)||h.endsWith('.')||/\.(local|lan|localhost|internal|test|invalid|ru)$/.test(h))return
 if(isIPv4(h)){
 if(+h.split('.')[0]>=224||/^(0|10|127|192\.168|169\.254|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|198\.1[89])\./.test(h))return
 }else if(!/\.[a-z]{2,}$/.test(h))return
 for(const [k,v] of q)if(/insecure|skipverify|allowinvalid/i.test(k)&&!['0','false'].includes(v.toLowerCase())||/^(plugin|dialerProxy|proxySettings|sockopt|fragment)$/i.test(k)||/[\x00-\x1f]/.test(v))return
 if(q.get('sni')?.endsWith('.ru')||q.get('host')?.endsWith('.ru'))return
 const t=q.get('type')||'tcp',s=q.get('security')||'tls'
 let kind
 if(a.protocol==='ss:'){
 const auth=Buffer.from(decodeURIComponent(a.username),'base64url').toString()
 if(!/^(aes-(128|256)-gcm|chacha20-ietf-poly1305):.+$/.test(auth)||a.password)return
 kind='ss'
 }else{
 if(q.get('flow')&& !['raw','tcp'].includes(t))return
 if(!['tcp','raw','grpc','xhttp','ws'].includes(t)||!['tls','reality'].includes(s))return
 if(s==='reality'&&(!/^[\w-]{43}$/.test(q.get('pbk')||'')||!q.get('sni')||t==='ws'||!/^([a-f0-9]{2}){0,8}$/i.test(q.get('sid')||'')))return
 if(a.protocol==='trojan:'&&s==='tls')kind='trojan'
 else if(a.protocol==='vless:'&&q.has('security')&&/^[a-f\d]{8}(-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(a.username)){
 kind=['tcp','raw'].includes(t)?s:t
 if(!slots.includes(kind))return
 }else return
 }
 return {id:code(uri),h,port:a.port,s:kind==='ss'?'ss':s,t:kind==='ss'?'AEAD':t,kind,uri,source:feeds[i].split('/')[0],priority:feeds[i].includes('mixed_iran')}
}
export function parse(body,i){
 if(!/^(vless|ss|trojan):\/\//m.test(body))body=Buffer.from(body,'base64').toString()
 const out=[],counts={}
 for(const m of body.matchAll(/^(?:vless|trojan|ss):\/\/[^\r\n# ]+/gm)){
 try{const x=clean(m[0],i)
 if(!x||(counts[x.kind]||0)>=80)continue
 counts[x.kind]=(counts[x.kind]||0)+1;out.push(x)
 }catch{}
 }
 return out
}
import fs from 'node:fs'
async function load(path,i){

 try{
 let body
 if(process.argv.includes('--fixture'))body=fs.readFileSync('../feed'+[0, 1, 2, 3, 6, 7, 9, 10, 12, 13, 14, 15, 17, 18, 19][i]+'.raw','utf8')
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
const candidates=groups.flat()
await networks()
const active=groups.filter(g=>g.length).length,rows=[],hosts=new Set(),prefixes=new Set(),used=new Set()
for(const x of candidates){
 x.prefix=isIPv4(x.h)?x.h.split('.').slice(0,3).join('.'):x.h.split('.').slice(-2).join('.')
 x.tie=parseInt(code(hour+':'+x.id).split('-')[0],36)
}
for(let i=0;i<128;i++){
 const desired=slots[i%8]
 let best,score=-Infinity
 for(const x of candidates){
 if(hosts.has(x.h)||x.country==='RU'||prefixes.has(x.prefix))continue
 const fresh=k=>x[k]&&!used.has(k+x[k])?1:0
 const v=100*(x.kind===desired)+10*fresh('asn')+6*fresh('country')+6*fresh('source')+4*fresh('port')+5*x.priority+x.tie/4294967296
 if(v>score){best=x;score=v}
 }
 if(!best)break
 const x=best
 hosts.add(x.h);prefixes.add(x.prefix)
 for(const k of ['asn','country','source','port'])used.add(k+x[k])
 rows.push({...x,v:0,at:0,uri:x.uri+'#'+encodeURIComponent([x.kind,x.country||'',x.source,x.id].join(' '))})
}
console.log(rows.slice(0,16).map(x=>[x.kind,x.port,x.country,x.asn].join('/')))
if(rows.length<16||active<2)throw Error('Insufficient data; keeping previous deployment')
fs.mkdirSync('dist',{recursive:true})
const html=fs.readFileSync('dashboard.html','utf8').replace('__SNAPSHOT__',()=>JSON.stringify({rows,active,last:Date.now()}).replaceAll('<','\\u003c'))
fs.writeFileSync('dist/index.html',html)
const sub=Buffer.from(rows.slice(0,16).map(x=>x.uri).join('\n')).toString('base64')
fs.writeFileSync('dist/sub.txt',sub)
console.log(active,'feeds',rows.length,'unique addresses')
