import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {filename,snapshot} from '../src/policy.js'

// Exercise TOML and policy decisions on a deterministic virtual tree. Real
// filesystem integration is covered separately in policy.test.js.
function model(t) {
  const home=path.resolve('virtual-home')
  const profileDir=path.join(home,'profiles','sample')
  const workspaceRoot=path.join(home,'workspace')
  const temp=path.join(home,'temp')
  const global=path.join(profileDir,filename)
  const local=path.join(workspaceRoot,'.dsh',filename)
  const data=new Map([[global,''],[local,'']])
  const aliases=new Map()
  const blocked=new Set()
  const originalRead=fs.readFileSync
  const originalStat=fs.statSync
  const originalReal=fs.realpathSync.native
  t.mock.method(fs,'readFileSync',(name,...args)=>data.has(name)?data.get(name):originalRead(name,...args))
  t.mock.method(fs,'statSync',(name,...args)=>data.has(name)?{isFile:()=>true,size:data.get(name).length}:originalStat(name,...args))
  t.mock.method(fs.realpathSync,'native',(name,...args)=>{
    if (blocked.has(name)) throw Object.assign(new Error('unresolvable fixture'),{code:'EPERM'})
    if (name===home || name.startsWith(home+path.sep)) return aliases.get(name) ?? name
    return originalReal(name,...args)
  })
  const make=(mode='workspace-write')=>snapshot({workspaceRoot,mode},{home,profileDir,temp,minimal:[path.join(home,'bin')]})
  return {data,aliases,blocked,make,home,workspaceRoot,temp,global,local}
}

test('profile and workspace rules apply in the specified order',t=>{
  const {make,data,global,local}=model(t)
  data.set(global,`[sandbox.common.filesystem]
"~" = "deny"
".." = "read"
":minimal" = "read"
"private" = "secret"
[sandbox.workspace-write.filesystem]
"a" = "deny"
"b/sub" = "deny"`)
  data.set(local,`[sandbox.common.filesystem]
"a/sub" = "write"
[sandbox.workspace-write.filesystem]
"private/key" = "write"
"b" = "write"
"b/log" = "read"
"./b/log" = "write"`)
  const state=make()
  for(const [target,expected] of Object.entries({
    '../bin/app':'read','../outside':'deny','a/sub':'deny','b/sub':'write',
    'b/log':'read','private/key':'secret','private-other':'write'
  })) assert.equal(state.access(target),expected,target)
  assert.equal(make('read-only').access('a/sub'),'read')
})

test('temporary root, implicit protections and explicit file override',t=>{
  const {make,data,global,local,temp}=model(t)
  data.set(global,'[sandbox.workspace-write.filesystem]\n":slash_tmp"="deny"')
  const state=make()
  assert.equal(state.access(path.join(process.platform==='win32'?temp:'/tmp','item')),'deny')
  assert.equal(state.access(global),'read')
  assert.equal(state.access(local),'read')
  data.set(local,`[sandbox.workspace-write.filesystem]\n"./.dsh/${filename}"="write"`)
  assert.equal(make().access(local),'write')
  assert.equal(state.access(local),'read')
})

test('network changes apply only to the next snapshot, full access skips parsing',t=>{
  const {make,data,global,local}=model(t)
  data.set(global,'[sandbox.common.network]\nenabled=false')
  const previous=make()
  data.set(local,'[sandbox.workspace-write.network]\nenabled=true')
  assert.equal(previous.offline,true)
  assert.equal(make().offline,false)
  assert.equal(make('read-only').offline,true)
  data.set(local,'[sandbox.common.network]\nenabled="false"')
  assert.throws(()=>make(),/Invalid sandbox configuration/)
  assert.equal(make('danger-full-access'),null)
})

test('aliases preserve secrets and unresolved paths fail closed',t=>{
  const {make,data,global,workspaceRoot,blocked,aliases}=model(t)
  data.set(global,'[sandbox.common.filesystem]\n"hidden"="secret"')
  const state=make()
  const link=path.join(workspaceRoot,'link')
  aliases.set(link,path.join(workspaceRoot,'hidden'))
  assert.equal(state.access(link),'secret')
  blocked.add(link)
  assert.throws(()=>state.access(link),{code:'EPERM'})
})
