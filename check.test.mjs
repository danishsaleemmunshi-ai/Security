import test from 'node:test'
import assert from 'node:assert/strict'
import {target,publicIP,headers,review} from './check.mjs'
import {readFileSync} from 'node:fs'

test('only bare HTTPS homepages',()=>{
  assert.equal(target('https://example.org').hostname,'example.org')
  for(const s of ['http://example.org','https://user@example.org','https://example.org/admin','https://localhost','https://127.0.0.1','https://example.org?x=1'])assert.throws(()=>target(s))
})
test('exclude local addresses',()=>{
  for(const ip of ['127.0.0.1','192.168.1.1','10.1.1.1','169.254.169.254','172.16.0.1','::1'])assert.equal(publicIP(ip),false)
  assert.ok(publicIP('1.1.1.1'))
})
test('report-only and disabled headers are insufficient',()=>{
  assert.ok(headers({'strict-transport-security':'max-age=0','content-security-policy-report-only':"default-src 'self'"}).every(r=>!r[1]))
})
test('recognize baseline signals',()=>{
  assert.ok(headers({'strict-transport-security':'max-age=3600; includeSubDomains','content-security-policy':"frame-ancestors 'none'",'referrer-policy':'same-origin','x-content-type-options':'nosniff'}).every(r=>r[1]))
})
test('fresh attestations only',()=>{
  const entry={date:'2026-01-02',state:'no',basis:'restore exercise'}
  assert.equal(review(entry,Date.parse('2026-01-03')),'Reported gap')
  for(const date of ['2026-02-02','2026-01-01']) assert.equal(review(entry,Date.parse(date)),'Unknown')
})
test('controls have unique IDs',()=>{
  const list=JSON.parse(readFileSync('controls.json'))
  assert.equal(new Set(list.map(r=>r[0])).size,18)
})
