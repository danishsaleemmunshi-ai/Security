import fs from 'node:fs'
import https from 'node:https'
import {lookup} from 'node:dns/promises'
import {isIP} from 'node:net'
import {pathToFileURL} from 'node:url'

function read(file) {
  if (!fs.existsSync(file)) return {}
  return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''))
}

export function target(input) {
  const u = new URL(input)
  if (u.protocol !== 'https:' || !u.hostname.includes('.') || isIP(u.hostname) ||
      u.hostname.includes(':') || u.port || u.username || u.password ||
      u.pathname !== '/' || u.search || u.hash) throw Error()
  return u
}

export function publicIP(address) {
  if (isIP(address)!==4) return false
  const [a,b] = address.split('.').map(Number)
  return !(a===0 || a===10 || a===127 || a>=224 || a===169 && b===254 ||
    a===100 && b>=64 && b<=127 || a===172 && b>=16 && b<=31 ||
    a===192 && [0,168,88].includes(b) || a===198 && [18,19,51].includes(b) ||
    a===203 && b===0)
}

function homepage(u) {
  return new Promise((resolve,reject)=>{
    const req=https.get(u,{
      family:4, agent:false, rejectUnauthorized:true,
      signal:AbortSignal.timeout(10000),
      headers:{'user-agent':'SecurityChecklist/1.0',accept:'text/html'},
      lookup(host,opts,cb){
        lookup(host,{family:4}).then(({address})=>{
          if (!publicIP(address)) return cb(Error())
          cb(null,address,4)
        },cb)
      }
    },res=>{
      resolve({status:res.statusCode,h:res.headers})
      res.destroy()
    })
    req.on('error',reject)
  })
}

export function headers(h) {
  const csp=h['content-security-policy'] || ''
  const age=h['strict-transport-security']?.match(/(?:^|;)\s*max-age=(\d+)\s*(?:;|$)/i)
  return [
    ['HSTS positive max-age',age && Number(age[1])>0,'After confirming HTTPS support, enable HSTS gradually and recheck max-age.'],
    ['Enforced CSP header present',csp.trim(),'Test a restrictive Content-Security-Policy in report-only mode, then enforce it and check browser errors.'],
    ['Frame restriction signal',/(^|;)\s*frame-ancestors\s+(?!\*)[^;]+/i.test(csp) || /^(DENY|SAMEORIGIN)$/i.test(h['x-frame-options'] || ''),'Restrict frame-ancestors to intended parents and verify legitimate embeds.'],
    ['MIME sniffing disabled',h['x-content-type-options']?.toLowerCase()==='nosniff','Send X-Content-Type-Options nosniff and verify asset MIME types.'],
    ['Explicit conservative referrer policy',['no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'].includes(h['referrer-policy']),'Consider strict-origin-when-cross-origin and verify the response header.']
  ]
}

export function review(e,now=Date.now()){
  const days=(now-Date.parse(e?.date+'T00:00:00Z'))/86400000
  if (!(days>=0 && days<30) || !/^\d{4}-\d{2}-\d{2}$/.test(e?.date) ||
      !e?.basis?.trim?.()) return 'Unknown'
  return ({yes:'Reported in place',no:'Reported gap',na:'Reported N/A'})[e.state] || 'Unknown'
}

async function main(){
  const cfg=read('config.local.json')
  const rows=[]
  const add=(p,name,state,action)=>rows.push({p,name,state,action})
  let scope='No homepage configured'
  let response
  if(process.argv.includes('--offline')) scope='Offline mode'
  else if(cfg.homepage){
    scope='Invalid homepage, blocked address or connection failed'
    try {
      const u=target(cfg.homepage)
      response=await homepage(u)
      scope=u.origin+' returned HTTP '+response.status
    } catch {}
  }
  const html=response?.status===200 && /^text\/html\b/i.test(response.h['content-type'])
  add(2,'HTTPS response',response?'Observed':'Unknown',response?'Certificate validation succeeded for this request.':'Check configuration and network access. No conclusion about TLS.')
  for(const [name,ok,fix] of headers(html?response.h:{}))
    add(3,name,!html?'Unknown':ok?'Observed':'Review',!html?'Requires a direct 200 HTML homepage response.':ok?'Header signal only. Review policy scope.':fix)
  const source=cfg.source
  const directory=source && fs.statSync(source,{throwIfNoEntry:false})?.isDirectory()
  for(const [label,paths,action] of [
    ['Dependency updates',['.github/dependabot.yml','.github/dependabot.yaml','renovate.json'],'Check for an equivalent update service or configure one.'],
    ['CI directory',['.github/workflows'],'Verify required security jobs in your CI provider.'],
    ['Lockfile',['package-lock.json','pnpm-lock.yaml','yarn.lock','bun.lock','poetry.lock','uv.lock','Cargo.lock','composer.lock','Gemfile.lock'],'Check the package manager and pin reproducible builds where applicable.'],
    ['Security reporting policy',['SECURITY.md','.github/SECURITY.md'],'Document a private disclosure channel.']
  ]){
    const found=directory && paths.some(path=>fs.existsSync(source+'/'+path))
    add(3,label,found?'Observed':directory?'Review':'Unknown',found?'Recognized path exists. Verify actual use.':directory?'No recognized path at source root. '+action:'Set source to a local project directory.')
  }
  const evidence=read('evidence.local.json')
  const matches=cfg.homepage && evidence.homepage===cfg.homepage && (cfg.source||'')===(evidence.source||'')
  for(const [id,p,name,fix] of read('controls.json')){
    const state=review(matches?evidence.controls?.[id]:null)
    add(p,name,state,fix)
  }
  const order=['Reported gap','Review','Unknown','Reported in place','Reported N/A','Observed']
  rows.sort((a,b)=>a.p-b.p || order.indexOf(a.state)-order.indexOf(b.state))
  const lines=['# Security review','',new Date().toISOString()+'  ',scope+'  ',
    'Source directory '+(directory?'available':'unavailable'), '',
    order.map(s=>s+' **'+rows.filter(r=>r.state===s).length+'**').join(' / '),'',
    'P1 comes first. Unknown means evidence is missing or stale. Review indicates a missing baseline signal, which may have an alternative. Reported items are self-assessed. Observations do not establish overall safety.','']
  for(const s of order){
    const items=rows.filter(r=>r.state===s)
    if(items.length) lines.push('## '+s,'',...items.map(r=>'- **P'+r.p+' '+r.name+'** - '+r.action),'')
  }
  fs.mkdirSync('reports',{recursive:true})
  fs.writeFileSync('reports/latest.md',lines.join('\n'))
  console.log(lines.slice(0,6).join('\n'),'\nSee reports/latest.md')
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)
  main().catch(()=>{console.error('Review failed. Check JSON files and output permissions. Disregard previous reports.');process.exitCode=1})
